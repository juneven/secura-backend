from time import perf_counter

from app.core.url_validator import (
    validate_url,
    URLValidationError
)

from app.services.ai_service import AIService

from app.services.threat_intelligence_service import (
    ThreatIntelligenceService
)

from app.services.heuristic_service import (
    HeuristicService
)


DECISION_VERSION = "1.0.0"

STATUS_LABELS = {
    "safe": "Looks Safe",
    "careful": "Be Careful",
    "avoid": "Avoid This Link"
}

GOOGLE_ADVISORY_URL = (
    "https://www.google.com/safebrowsing/"
)


class RiskDecisionService:

    def __init__(
        self,
        ai_service=None,
        threat_service=None,
        heuristic_service=None
    ):

        self.version = DECISION_VERSION

        self.ai_service = (
            ai_service
            if ai_service is not None
            else AIService()
        )

        self.threat_service = (
            threat_service
            if threat_service is not None
            else ThreatIntelligenceService()
        )

        self.heuristic_service = (
            heuristic_service
            if heuristic_service is not None
            else HeuristicService()
        )

    # ======================================
    # 1. SERVICE INITIALIZATION
    # ======================================

    def initialize(self):

        try:
            self.ai_service.load()

        except Exception:
            # AI failure must not disable active layers.
            return False

        return self.ai_service.ready

    # ======================================
    # 2. FALLBACK RESPONSES
    # ======================================

    @staticmethod
    def ai_unavailable():

        return {
            "available": False,
            "risk_signal": "unknown",
            "malicious_score": None,
            "shadow_mode": True,
            "affects_final_decision": False,
            "approved_for_production": False,
            "reason": "service_failed"
        }

    @staticmethod
    def threat_unavailable():

        return {
            "available": False,
            "provider": None,
            "status": "unavailable",
            "threat_types": [],
            "cached": False,
            "reason": "service_failed"
        }

    @staticmethod
    def heuristic_unavailable():

        return {
            "available": False,
            "risk_score": None,
            "risk_signal": "unknown",
            "indicators": [],
            "reason": "service_failed"
        }

    # ======================================
    # 3. EXECUTE INDIVIDUAL LAYERS
    # ======================================

    @staticmethod
    def execute_layer(service, url, fallback):

        try:
            result = service.analyze(url)

            if not isinstance(result, dict):
                return fallback()

            return result

        except Exception:
            return fallback()

    # ======================================
    # 4. VALIDATE LAYER RESPONSES
    # ======================================

    def normalize_threat_result(self, result):

        if result.get("available") is not True:
            return result

        status = result.get("status")

        threat_types = result.get("threat_types")

        if not isinstance(threat_types, list):
            return self.threat_unavailable()

        if not all(
            isinstance(item, str) and item.strip()
            for item in threat_types
        ):
            return self.threat_unavailable()

        if status == "threat_detected" and threat_types:
            return result

        if status == "no_match" and not threat_types:
            return result

        return self.threat_unavailable()

    def normalize_heuristic_result(self, result):

        if result.get("available") is not True:
            return result

        signal = result.get("risk_signal")

        score = result.get("risk_score")

        threshold = result.get("threshold")

        indicators = result.get("indicators")

        if type(score) is not int:
            return self.heuristic_unavailable()

        if not 0 <= score <= 100:
            return self.heuristic_unavailable()

        if type(threshold) is not int:
            return self.heuristic_unavailable()

        if not 1 <= threshold <= 100:
            return self.heuristic_unavailable()

        if not isinstance(indicators, list):
            return self.heuristic_unavailable()

        expected_signal = (
            "suspicious"
            if score >= threshold
            else "normal"
        )

        if signal != expected_signal:
            return self.heuristic_unavailable()

        return result

    # ======================================
    # 5. BUILD FINAL DECISION
    # ======================================

    @staticmethod
    def build_decision(
        status,
        reason_code,
        message,
        source
    ):

        return {
            "status": status,
            "label": STATUS_LABELS[status],
            "reason_code": reason_code,
            "message": message,
            "decision_source": source
        }

    # ======================================
    # 6. PRIORITY-BASED RISK DECISION
    # ======================================

    def decide(
        self,
        threat_result,
        heuristic_result
    ):

        threat_result = (
            self.normalize_threat_result(threat_result)
        )

        heuristic_result = (
            self.normalize_heuristic_result(heuristic_result)
        )

        threat_available = (
            threat_result.get("available") is True
        )

        heuristic_available = (
            heuristic_result.get("available") is True
        )

        threat_status = threat_result.get("status")

        heuristic_signal = heuristic_result.get(
            "risk_signal"
        )

        # Priority 1:
        # Known threat overrides all other signals.

        if (
            threat_available
            and threat_status == "threat_detected"
        ):

            return self.build_decision(
                status="avoid",
                reason_code="known_threat_detected",
                message=(
                    "This link may be associated with "
                    "a security threat. Avoid opening it."
                ),
                source="threat_intelligence"
            )

        # Priority 2:
        # Incomplete threat intelligence check.

        if (
            not threat_available
            or threat_status != "no_match"
        ):

            return self.build_decision(
                status="careful",
                reason_code="threat_check_unavailable",
                message=(
                    "We could not complete the threat "
                    "database check. Proceed with caution."
                ),
                source="incomplete_check"
            )

        # Priority 3:
        # Incomplete heuristic check.

        if (
            not heuristic_available
            or heuristic_signal not in {
                "normal",
                "suspicious"
            }
        ):

            return self.build_decision(
                status="careful",
                reason_code="heuristic_check_unavailable",
                message=(
                    "We could not complete the URL risk "
                    "analysis. Proceed with caution."
                ),
                source="incomplete_check"
            )

        # Priority 4:
        # Suspicious heuristic characteristics.

        if heuristic_signal == "suspicious":

            return self.build_decision(
                status="careful",
                reason_code="suspicious_characteristics",
                message=(
                    "This link contains suspicious "
                    "characteristics. Check it carefully "
                    "before opening."
                ),
                source="heuristic"
            )

        # Priority 5:
        # Both active checks completed successfully.

        return self.build_decision(
            status="safe",
            reason_code="no_significant_risk_detected",
            message=(
                "No known threats or significant suspicious "
                "characteristics were detected by the "
                "completed checks. This does not guarantee "
                "the link is safe."
            ),
            source="combined_active_checks"
        )

    # ======================================
    # 7. INVALID INPUT RESPONSE
    # ======================================

    def invalid_input_result(self):

        return {
            "success": False,
            "decision_version": self.version,
            "status": None,
            "label": None,
            "reason_code": "invalid_input",
            "message": (
                "Please enter a valid HTTP or HTTPS URL."
            ),
            "decision_source": "url_validation",
            "checks_complete": False,
            "threat_types": [],
            "heuristic_score": None,
            "indicators": [],
            "attribution": None,
            "ai_affects_final_decision": False,
            "response_time_ms": None,
            "checks": None
        }

    # ======================================
    # 8. MAIN HYBRID DETECTION
    # ======================================

    def analyze(self, url):

        start = perf_counter()

        # Validate before executing any layer.

        try:
            validated = validate_url(url)

        except URLValidationError:
            return self.invalid_input_result()

        normalized_url = validated["normalized_url"]

        # Layer 2: Threat Intelligence

        threat_result = self.execute_layer(
            self.threat_service,
            normalized_url,
            self.threat_unavailable
        )

        threat_result = self.normalize_threat_result(
            threat_result
        )

        # Layer 3: Heuristic Analyzer

        heuristic_result = self.execute_layer(
            self.heuristic_service,
            normalized_url,
            self.heuristic_unavailable
        )

        heuristic_result = (
            self.normalize_heuristic_result(
                heuristic_result
            )
        )

        # Calculate decision using active layers only.

        decision = self.decide(
            threat_result,
            heuristic_result
        )

        # Layer 1: AI runs in shadow mode.
        # Its output cannot change the decision.

        ai_result = self.execute_layer(
            self.ai_service,
            normalized_url,
            self.ai_unavailable
        )

        ai_result = dict(ai_result)

        ai_result["shadow_mode"] = True

        ai_result["affects_final_decision"] = False

        ai_result["approved_for_production"] = False

        # Google advisory attribution.

        attribution = None

        if (
            decision["status"] == "avoid"
            and threat_result.get("provider")
            == "google_safe_browsing"
        ):

            attribution = {
                "text": "Advisory provided by Google",
                "url": GOOGLE_ADVISORY_URL
            }

        checks_complete = (
            threat_result.get("available") is True
            and heuristic_result.get("available") is True
        )

        elapsed_ms = (
            perf_counter() - start
        ) * 1000

        return {
            "success": True,
            "decision_version": self.version,
            **decision,
            "checks_complete": checks_complete,

            "threat_types": (
                threat_result.get("threat_types", [])
                if threat_result.get("available") is True
                else []
            ),

            "heuristic_score": (
                heuristic_result.get("risk_score")
                if heuristic_result.get("available") is True
                else None
            ),

            "indicators": (
                heuristic_result.get("indicators", [])
                if heuristic_result.get("available") is True
                else []
            ),

            "attribution": attribution,

            "ai_affects_final_decision": False,

            "response_time_ms": elapsed_ms,

            "checks": {
                "ai": ai_result,
                "threat_intelligence": threat_result,
                "heuristic": heuristic_result
            }
        }

    # ======================================
    # 9. SERVICE STATUS
    # ======================================

    def status(self):

        return {
            "decision_version": self.version,
            "decision_strategy": "priority_based",
            "ai_shadow_mode": True,
            "ai_affects_final_decision": False,
            "supported_statuses": [
                "safe",
                "careful",
                "avoid"
            ],
            "active_decision_layers": [
                "threat_intelligence",
                "heuristic"
            ],
            "layers": {
                "ai": self.ai_service.status(),
                "threat_intelligence": (
                    self.threat_service.status()
                ),
                "heuristic": (
                    self.heuristic_service.status()
                )
            }
        }