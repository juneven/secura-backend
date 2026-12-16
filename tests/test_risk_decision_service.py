import unittest

from unittest.mock import Mock

from app.services.risk_decision_service import (
    RiskDecisionService
)


class TestRiskDecisionService(unittest.TestCase):

    def setUp(self):

        self.ai = Mock()

        self.threat = Mock()

        self.heuristic = Mock()

        self.service = RiskDecisionService(
            ai_service=self.ai,
            threat_service=self.threat,
            heuristic_service=self.heuristic
        )

        self.url = "https://example.com"

        self.ai.analyze.return_value = (
            self.create_ai_result("low")
        )

        self.threat.analyze.return_value = (
            self.create_threat_result("no_match")
        )

        self.heuristic.analyze.return_value = (
            self.create_heuristic_result("normal")
        )

    # ======================================
    # MOCK RESPONSE GENERATORS
    # ======================================

    @staticmethod
    def create_ai_result(signal):

        scores = {
            "low": 0.1,
            "elevated": 0.9,
            "unknown": None
        }

        return {
            "available": signal != "unknown",
            "risk_signal": signal,
            "malicious_score": scores[signal],
            "shadow_mode": True,
            "affects_final_decision": False,
            "approved_for_production": False
        }

    @staticmethod
    def create_threat_result(status):

        return {
            "available": status != "unavailable",
            "provider": "google_safe_browsing",
            "status": status,

            "threat_types": (
                ["SOCIAL_ENGINEERING"]
                if status == "threat_detected"
                else []
            ),

            "cached": False,

            "reason": (
                "request_timeout"
                if status == "unavailable"
                else None
            )
        }

    @staticmethod
    def create_heuristic_result(signal):

        scores = {
            "normal": 0,
            "suspicious": 40,
            "unknown": None
        }

        return {
            "available": signal != "unknown",
            "risk_signal": signal,
            "risk_score": scores[signal],
            "threshold": 40,

            "indicators": (
                [
                    {
                        "code": (
                            "possible_brand_impersonation"
                        ),
                        "weight": 40,
                        "description": (
                            "Possible brand impersonation."
                        )
                    }
                ]
                if signal == "suspicious"
                else []
            ),

            "reason": (
                "analysis_failed"
                if signal == "unknown"
                else None
            )
        }

    # ======================================
    # 1. SAFE STATUS
    # ======================================

    def test_safe_status(self):

        result = self.service.analyze(self.url)

        self.assertTrue(result["success"])

        self.assertEqual(result["status"], "safe")

        self.assertEqual(
            result["label"],
            "Looks Safe"
        )

        self.assertTrue(result["checks_complete"])

    # ======================================
    # 2. KNOWN THREAT
    # ======================================

    def test_known_threat(self):

        self.threat.analyze.return_value = (
            self.create_threat_result("threat_detected")
        )

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "avoid")

        self.assertEqual(
            result["reason_code"],
            "known_threat_detected"
        )

    # ======================================
    # 3. SUSPICIOUS HEURISTIC
    # ======================================

    def test_suspicious_heuristic(self):

        self.heuristic.analyze.return_value = (
            self.create_heuristic_result("suspicious")
        )

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "careful")

        self.assertEqual(
            result["heuristic_score"],
            40
        )

    # ======================================
    # 4. THREAT SERVICE UNAVAILABLE
    # ======================================

    def test_threat_unavailable(self):

        self.threat.analyze.return_value = (
            self.create_threat_result("unavailable")
        )

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "careful")

        self.assertFalse(result["checks_complete"])

        self.assertEqual(
            result["reason_code"],
            "threat_check_unavailable"
        )

    # ======================================
    # 5. HEURISTIC SERVICE UNAVAILABLE
    # ======================================

    def test_heuristic_unavailable(self):

        self.heuristic.analyze.return_value = (
            self.create_heuristic_result("unknown")
        )

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "careful")

        self.assertFalse(result["checks_complete"])

        self.assertEqual(
            result["reason_code"],
            "heuristic_check_unavailable"
        )

    # ======================================
    # 6. THREAT PRIORITY
    # ======================================

    def test_known_threat_overrides_heuristic(self):

        self.threat.analyze.return_value = (
            self.create_threat_result("threat_detected")
        )

        for signal in [
            "normal",
            "suspicious",
            "unknown"
        ]:

            with self.subTest(signal=signal):

                self.heuristic.analyze.return_value = (
                    self.create_heuristic_result(signal)
                )

                result = self.service.analyze(self.url)

                self.assertEqual(
                    result["status"],
                    "avoid"
                )

    # ======================================
    # 7. AI ELEVATED SHADOW MODE
    # ======================================

    def test_ai_elevated_does_not_change_status(self):

        self.ai.analyze.return_value = (
            self.create_ai_result("elevated")
        )

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "safe")

        self.assertFalse(
            result["ai_affects_final_decision"]
        )

    # ======================================
    # 8. AI UNAVAILABLE SHADOW MODE
    # ======================================

    def test_ai_unavailable_does_not_change_status(self):

        self.ai.analyze.return_value = (
            self.create_ai_result("unknown")
        )

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "safe")

    # ======================================
    # 9. INVALID URL
    # ======================================

    def test_invalid_input(self):

        result = self.service.analyze("invalid-url")

        self.assertFalse(result["success"])

        self.assertIsNone(result["status"])

        self.assertEqual(
            result["reason_code"],
            "invalid_input"
        )

        self.ai.analyze.assert_not_called()

        self.threat.analyze.assert_not_called()

        self.heuristic.analyze.assert_not_called()

    # ======================================
    # 10. THREAT SERVICE EXCEPTION
    # ======================================

    def test_threat_exception(self):

        self.threat.analyze.side_effect = (
            RuntimeError("Test failure")
        )

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "careful")

    # ======================================
    # 11. HEURISTIC SERVICE EXCEPTION
    # ======================================

    def test_heuristic_exception(self):

        self.heuristic.analyze.side_effect = (
            RuntimeError("Test failure")
        )

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "careful")

    # ======================================
    # 12. AI SERVICE EXCEPTION
    # ======================================

    def test_ai_exception(self):

        self.ai.analyze.side_effect = (
            RuntimeError("Test failure")
        )

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "safe")

        self.assertFalse(
            result["checks"]["ai"]["available"]
        )

    # ======================================
    # 13. ALL SERVICES UNAVAILABLE
    # ======================================

    def test_all_services_unavailable(self):

        self.ai.analyze.return_value = (
            self.create_ai_result("unknown")
        )

        self.threat.analyze.return_value = (
            self.create_threat_result("unavailable")
        )

        self.heuristic.analyze.return_value = (
            self.create_heuristic_result("unknown")
        )

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "careful")

        self.assertFalse(result["checks_complete"])

    # ======================================
    # 14. MALFORMED THREAT RESPONSE
    # ======================================

    def test_malformed_threat_response(self):

        self.threat.analyze.return_value = {
            "available": True,
            "status": "unexpected"
        }

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "careful")

    # ======================================
    # 15. MALFORMED HEURISTIC RESPONSE
    # ======================================

    def test_malformed_heuristic_response(self):

        self.heuristic.analyze.return_value = {
            "available": True,
            "risk_signal": "normal",
            "risk_score": 100,
            "threshold": 40,
            "indicators": []
        }

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "careful")

    # ======================================
    # 16. GOOGLE ATTRIBUTION
    # ======================================

    def test_google_attribution(self):

        self.threat.analyze.return_value = (
            self.create_threat_result("threat_detected")
        )

        result = self.service.analyze(self.url)

        self.assertEqual(
            result["attribution"]["text"],
            "Advisory provided by Google"
        )

        self.assertEqual(
            result["attribution"]["url"],
            "https://www.google.com/safebrowsing/"
        )

    # ======================================
    # 17. NO THREAT ATTRIBUTION
    # ======================================

    def test_no_match_attribution(self):

        result = self.service.analyze(self.url)

        self.assertIsNone(result["attribution"])

    # ======================================
    # 18. NORMALIZED URL CONSISTENCY
    # ======================================

    def test_normalized_url_consistency(self):

        self.service.analyze(
            "HTTPS://EXAMPLE.COM"
        )

        self.ai.analyze.assert_called_once_with(
            "https://example.com"
        )

        self.threat.analyze.assert_called_once_with(
            "https://example.com"
        )

        self.heuristic.analyze.assert_called_once_with(
            "https://example.com"
        )

    # ======================================
    # 19. SHADOW MODE ENFORCEMENT
    # ======================================

    def test_shadow_mode_enforcement(self):

        self.ai.analyze.return_value = {
            "available": True,
            "risk_signal": "elevated",
            "malicious_score": 0.99,
            "shadow_mode": False,
            "affects_final_decision": True,
            "approved_for_production": True
        }

        result = self.service.analyze(self.url)

        self.assertEqual(result["status"], "safe")

        self.assertTrue(
            result["checks"]["ai"]["shadow_mode"]
        )

        self.assertFalse(
            result["checks"]["ai"][
                "affects_final_decision"
            ]
        )

    # ======================================
    # 20. COMPLETE DECISION MATRIX
    # ======================================

    def test_complete_decision_matrix(self):

        expected_matrix = {
            ("threat_detected", "normal"): "avoid",
            ("threat_detected", "suspicious"): "avoid",
            ("threat_detected", "unknown"): "avoid",

            ("no_match", "normal"): "safe",
            ("no_match", "suspicious"): "careful",
            ("no_match", "unknown"): "careful",

            ("unavailable", "normal"): "careful",
            ("unavailable", "suspicious"): "careful",
            ("unavailable", "unknown"): "careful"
        }

        for (
            threat_status,
            heuristic_signal
        ), expected in expected_matrix.items():

            for ai_signal in [
                "low",
                "elevated",
                "unknown"
            ]:

                with self.subTest(
                    threat=threat_status,
                    heuristic=heuristic_signal,
                    ai=ai_signal
                ):

                    self.threat.analyze.return_value = (
                        self.create_threat_result(
                            threat_status
                        )
                    )

                    self.heuristic.analyze.return_value = (
                        self.create_heuristic_result(
                            heuristic_signal
                        )
                    )

                    self.ai.analyze.return_value = (
                        self.create_ai_result(ai_signal)
                    )

                    result = self.service.analyze(self.url)

                    self.assertEqual(
                        result["status"],
                        expected
                    )

                    self.assertFalse(
                        result["ai_affects_final_decision"]
                    )

    # ======================================
    # 21. INITIALIZATION FAILURE
    # ======================================

    def test_initialization_failure(self):

        self.ai.load.side_effect = (
            RuntimeError("Model loading failed")
        )

        initialized = self.service.initialize()

        self.assertFalse(initialized)

    # ======================================
    # 22. SERVICE STATUS
    # ======================================

    def test_service_status(self):

        status = self.service.status()

        self.assertTrue(status["ai_shadow_mode"])

        self.assertFalse(
            status["ai_affects_final_decision"]
        )

        self.assertEqual(
            status["supported_statuses"],
            ["safe", "careful", "avoid"]
        )


if __name__ == "__main__":
    unittest.main()