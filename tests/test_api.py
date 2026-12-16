import unittest

from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

from app.main import app


class TestSecuraAPI(unittest.TestCase):

    def setUp(self):

        self.api_key = "mock-development-key"

        self.headers = {
            "X-Secura-Key": self.api_key
        }

        self.service = Mock()

        self.service.initialize.return_value = True

        self.service.status.return_value = {
            "layers": {
                "ai": {
                    "ready": True
                },
                "threat_intelligence": {
                    "configured": True,
                    "supported": True
                },
                "heuristic": {
                    "ready": True
                }
            }
        }

        self.service.analyze.return_value = (
            self.create_result("safe")
        )

        service_patch = patch(
            "app.main.RiskDecisionService",
            return_value=self.service
        )

        key_patch = patch(
            "app.main.SECURA_DEV_API_KEY",
            self.api_key
        )

        service_patch.start()

        key_patch.start()

        self.addCleanup(service_patch.stop)

        self.addCleanup(key_patch.stop)

        self.client = TestClient(
            app,
            raise_server_exceptions=False
        )

        self.client.__enter__()

        self.addCleanup(
            self.client.__exit__,
            None,
            None,
            None
        )

    # ======================================
    # MOCK RESULT
    # ======================================

    @staticmethod
    def create_result(status):

        labels = {
            "safe": "Looks Safe",
            "careful": "Be Careful",
            "avoid": "Avoid This Link"
        }

        reasons = {
            "safe": "no_significant_risk_detected",
            "careful": "suspicious_characteristics",
            "avoid": "known_threat_detected"
        }

        sources = {
            "safe": "combined_active_checks",
            "careful": "heuristic",
            "avoid": "threat_intelligence"
        }

        return {
            "success": True,
            "decision_version": "1.0.0",
            "status": status,
            "label": labels[status],
            "reason_code": reasons[status],
            "message": "Test result.",
            "decision_source": sources[status],
            "checks_complete": True,

            "threat_types": (
                ["SOCIAL_ENGINEERING"]
                if status == "avoid"
                else []
            ),

            "heuristic_score": (
                40 if status == "careful" else 0
            ),

            "indicators": (
                [
                    {
                        "code": "possible_brand_impersonation",
                        "weight": 40,
                        "description": "Possible impersonation."
                    }
                ]
                if status == "careful"
                else []
            ),

            "attribution": (
                {
                    "text": "Advisory provided by Google",
                    "url": "https://www.google.com/safebrowsing/"
                }
                if status == "avoid"
                else None
            ),

            "response_time_ms": 100.0,

            "ai_affects_final_decision": False,

            "checks": {
                "ai": {
                    "malicious_score": 0.9
                }
            }
        }

    def analyze(self, url="https://example.com"):

        return self.client.post(
            "/api/v1/analyze",
            json={"url": url},
            headers=self.headers
        )

    # ======================================
    # 1. ROOT ENDPOINT
    # ======================================

    def test_root_endpoint(self):

        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.json()["status"],
            "running"
        )

    # ======================================
    # 2. HEALTH ENDPOINT
    # ======================================

    def test_health_endpoint(self):

        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.json()["status"],
            "ready"
        )

        self.assertTrue(
            response.json()["ai_shadow_mode"]
        )

    # ======================================
    # 3. DEGRADED HEALTH
    # ======================================

    def test_degraded_health(self):

        self.service.status.return_value[
            "layers"
        ]["threat_intelligence"]["configured"] = False

        response = self.client.get("/health")

        self.assertEqual(
            response.json()["status"],
            "degraded"
        )

    # ======================================
    # 4. SAFE RESPONSE
    # ======================================

    def test_safe_response(self):

        response = self.analyze()

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.json()["status"],
            "safe"
        )

    # ======================================
    # 5. CAREFUL RESPONSE
    # ======================================

    def test_careful_response(self):

        self.service.analyze.return_value = (
            self.create_result("careful")
        )

        response = self.analyze()

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.json()["status"],
            "careful"
        )

    # ======================================
    # 6. AVOID RESPONSE
    # ======================================

    def test_avoid_response(self):

        self.service.analyze.return_value = (
            self.create_result("avoid")
        )

        response = self.analyze()

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.json()["status"],
            "avoid"
        )

    # ======================================
    # 7. INVALID URL
    # ======================================

    def test_invalid_url(self):

        self.service.analyze.return_value = {
            "success": False,
            "reason_code": "invalid_input",
            "message": "Please enter a valid URL."
        }

        response = self.analyze("invalid-url")

        self.assertEqual(response.status_code, 422)

        self.assertEqual(
            response.json()["detail"]["code"],
            "invalid_input"
        )

    # ======================================
    # 8. MISSING REQUEST FIELD
    # ======================================

    def test_missing_url(self):

        response = self.client.post(
            "/api/v1/analyze",
            json={},
            headers=self.headers
        )

        self.assertEqual(response.status_code, 422)

        self.service.analyze.assert_not_called()

    # ======================================
    # 9. INVALID REQUEST TYPE
    # ======================================

    def test_invalid_url_type(self):

        response = self.client.post(
            "/api/v1/analyze",
            json={"url": 123},
            headers=self.headers
        )

        self.assertEqual(response.status_code, 422)

    # ======================================
    # 10. EMPTY URL
    # ======================================

    def test_empty_url(self):

        response = self.analyze("")

        self.assertEqual(response.status_code, 422)

    # ======================================
    # 11. URL LENGTH
    # ======================================

    def test_url_too_long(self):

        response = self.analyze(
            "https://example.com/" + "a" * 8192
        )

        self.assertEqual(response.status_code, 422)

    # ======================================
    # 12. MISSING DEVELOPMENT KEY
    # ======================================

    def test_missing_api_key(self):

        response = self.client.post(
            "/api/v1/analyze",
            json={"url": "https://example.com"}
        )

        self.assertEqual(response.status_code, 401)

        self.service.analyze.assert_not_called()

    # ======================================
    # 13. INVALID DEVELOPMENT KEY
    # ======================================

    def test_invalid_api_key(self):

        response = self.client.post(
            "/api/v1/analyze",
            json={"url": "https://example.com"},
            headers={
                "X-Secura-Key": "incorrect-key"
            }
        )

        self.assertEqual(response.status_code, 401)

    # ======================================
    # 14. UNCONFIGURED DEVELOPMENT KEY
    # ======================================

    def test_access_not_configured(self):

        with patch(
            "app.main.SECURA_DEV_API_KEY",
            ""
        ):

            response = self.analyze()

        self.assertEqual(response.status_code, 503)

    # ======================================
    # 15. INTERNAL DATA PROTECTION
    # ======================================

    def test_internal_diagnostics_hidden(self):

        response = self.analyze()

        data = response.json()

        self.assertNotIn("checks", data)

        self.assertNotIn(
            "ai_affects_final_decision",
            data
        )

        self.assertNotIn(
            "malicious_score",
            response.text
        )

    # ======================================
    # 16. GOOGLE ATTRIBUTION
    # ======================================

    def test_google_attribution(self):

        self.service.analyze.return_value = (
            self.create_result("avoid")
        )

        response = self.analyze()

        self.assertEqual(
            response.json()["attribution"]["text"],
            "Advisory provided by Google"
        )

    # ======================================
    # 17. INTERNAL SERVER ERROR
    # ======================================

    def test_internal_server_error(self):

        self.service.analyze.side_effect = (
            RuntimeError("Internal test failure")
        )

        response = self.analyze()

        self.assertEqual(response.status_code, 500)

        self.assertNotIn(
            "Internal test failure",
            response.text
        )

    # ======================================
    # 18. INCOMPLETE CHECK
    # ======================================

    def test_incomplete_check(self):

        result = self.create_result("careful")

        result["checks_complete"] = False

        result["heuristic_score"] = None

        self.service.analyze.return_value = result

        response = self.analyze()

        self.assertEqual(response.status_code, 200)

        self.assertFalse(
            response.json()["checks_complete"]
        )

    # ======================================
    # 19. RESPONSE CACHE CONTROL
    # ======================================

    def test_cache_control(self):

        response = self.analyze()

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store"
        )

    # ======================================
    # 20. CONCURRENCY LIMIT
    # ======================================

    def test_concurrency_limit(self):

        slots = app.state.analysis_slots

        acquired = 0

        try:

            while slots.acquire(blocking=False):

                acquired += 1

            response = self.analyze()

            self.assertEqual(
                response.status_code,
                429
            )

            self.service.analyze.assert_not_called()

        finally:

            for _ in range(acquired):

                slots.release()

    # ======================================
    # 21. SERVICE INITIALIZATION
    # ======================================

    def test_service_initialized_once(self):

        self.analyze()

        self.analyze()

        self.service.initialize.assert_called_once()

    # ======================================
    # 22. UNEXPECTED REQUEST FIELD
    # ======================================

    def test_unexpected_request_field(self):

        response = self.client.post(
            "/api/v1/analyze",
            json={
                "url": "https://example.com",
                "unknown": True
            },
            headers=self.headers
        )

        self.assertEqual(response.status_code, 422)


if __name__ == "__main__":

    unittest.main()