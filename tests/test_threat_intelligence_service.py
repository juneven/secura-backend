import unittest
import requests

from unittest.mock import patch, Mock

from app.services.threat_intelligence_service import (
    ThreatIntelligenceService
)

from app.core.safe_browsing_proto import (
    SearchUrlsResponse
)


class TestThreatIntelligenceService(unittest.TestCase):

    def setUp(self):

        self.service = ThreatIntelligenceService()

        self.service.provider = "google_safe_browsing"

        self.service.api_key = "mock-api-key"

        self.url = "https://example.com"

    # ======================================
    # RESPONSE GENERATOR
    # ======================================

    def create_response(
        self,
        threat_types=None,
        duration=300,
        status_code=200
    ):

        message = SearchUrlsResponse()

        message.cache_duration.seconds = duration

        if threat_types:

            threat = message.threats.add()

            threat.url = "example.com/test"

            threat.threat_types.extend(
                threat_types
            )

        response = Mock()

        response.status_code = status_code

        response.headers = {
            "Content-Type": "application/x-protobuf"
        }

        response.content = (
            message.SerializeToString()
        )

        return response

    # ======================================
    # 1. NORMAL URL
    # ======================================

    @patch("requests.get")
    def test_no_match(self, mock_get):

        mock_get.return_value = self.create_response()

        result = self.service.analyze(self.url)

        self.assertTrue(result["available"])

        self.assertEqual(
            result["status"],
            "no_match"
        )

        self.assertEqual(
            result["threat_types"],
            []
        )

        self.assertFalse(result["cached"])

        self.assertIsNone(result["reason"])

    # ======================================
    # 2. PHISHING DETECTION
    # ======================================

    @patch("requests.get")
    def test_phishing_detection(self, mock_get):

        mock_get.return_value = self.create_response(
            threat_types=[2]
        )

        result = self.service.analyze(self.url)

        self.assertTrue(result["available"])

        self.assertEqual(
            result["status"],
            "threat_detected"
        )

        self.assertIn(
            "SOCIAL_ENGINEERING",
            result["threat_types"]
        )

    # ======================================
    # 3. MALWARE DETECTION
    # ======================================

    @patch("requests.get")
    def test_malware_detection(self, mock_get):

        mock_get.return_value = self.create_response(
            threat_types=[1]
        )

        result = self.service.analyze(self.url)

        self.assertEqual(
            result["status"],
            "threat_detected"
        )

        self.assertIn(
            "MALWARE",
            result["threat_types"]
        )

    # ======================================
    # 4. MULTIPLE THREATS
    # ======================================

    @patch("requests.get")
    def test_multiple_threats(self, mock_get):

        mock_get.return_value = self.create_response(
            threat_types=[1, 2, 3]
        )

        result = self.service.analyze(self.url)

        self.assertEqual(
            result["status"],
            "threat_detected"
        )

        self.assertEqual(
            set(result["threat_types"]),
            {
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE"
            }
        )

    # ======================================
    # 5. NEGATIVE CACHE
    # ======================================

    @patch("requests.get")
    def test_no_match_cache(self, mock_get):

        mock_get.return_value = self.create_response()

        first = self.service.analyze(self.url)

        second = self.service.analyze(self.url)

        self.assertFalse(first["cached"])

        self.assertTrue(second["cached"])

        self.assertEqual(
            second["status"],
            "no_match"
        )

        self.assertEqual(mock_get.call_count, 1)

    # ======================================
    # 6. POSITIVE CACHE
    # ======================================

    @patch("requests.get")
    def test_threat_cache(self, mock_get):

        mock_get.return_value = self.create_response(
            threat_types=[2]
        )

        first = self.service.analyze(self.url)

        second = self.service.analyze(self.url)

        self.assertFalse(first["cached"])

        self.assertTrue(second["cached"])

        self.assertEqual(
            second["status"],
            "threat_detected"
        )

        self.assertEqual(mock_get.call_count, 1)

    # ======================================
    # 7. CACHE EXPIRATION
    # ======================================

    @patch(
        "app.services.threat_intelligence_service.monotonic"
    )
    @patch("requests.get")
    def test_cache_expiration(
        self,
        mock_get,
        mock_clock
    ):

        mock_clock.return_value = 1000

        mock_get.return_value = self.create_response(
            duration=300
        )

        self.service.analyze(self.url)

        mock_clock.return_value = 1301

        result = self.service.analyze(self.url)

        self.assertFalse(result["cached"])

        self.assertEqual(mock_get.call_count, 2)

    # ======================================
    # 8. DYNAMIC CACHE DURATION
    # ======================================

    @patch("requests.get")
    def test_dynamic_cache_duration(self, mock_get):

        mock_get.return_value = self.create_response(
            duration=120
        )

        result = self.service.analyze(self.url)

        self.assertEqual(
            result["cache_duration_seconds"],
            120.0
        )

    # ======================================
    # 9. REQUEST TIMEOUT
    # ======================================

    @patch("requests.get")
    def test_request_timeout(self, mock_get):

        mock_get.side_effect = requests.Timeout()

        result = self.service.analyze(self.url)

        self.assertFalse(result["available"])

        self.assertEqual(
            result["status"],
            "unavailable"
        )

        self.assertEqual(
            result["reason"],
            "request_timeout"
        )

    # ======================================
    # 10. CONNECTION FAILURE
    # ======================================

    @patch("requests.get")
    def test_connection_failure(self, mock_get):

        mock_get.side_effect = (
            requests.ConnectionError()
        )

        result = self.service.analyze(self.url)

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "connection_failed"
        )

    # ======================================
    # 11. ACCESS DENIED
    # ======================================

    @patch("requests.get")
    def test_access_denied(self, mock_get):

        mock_get.return_value = self.create_response(
            status_code=403
        )

        result = self.service.analyze(self.url)

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "access_denied"
        )

    # ======================================
    # 12. QUOTA EXCEEDED
    # ======================================

    @patch("requests.get")
    def test_quota_exceeded(self, mock_get):

        mock_get.return_value = self.create_response(
            status_code=429
        )

        result = self.service.analyze(self.url)

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "quota_exceeded"
        )

    # ======================================
    # 13. SERVER ERROR
    # ======================================

    @patch("requests.get")
    def test_server_error(self, mock_get):

        mock_get.return_value = self.create_response(
            status_code=503
        )

        result = self.service.analyze(self.url)

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "provider_server_error"
        )

    # ======================================
    # 14. INVALID PROTOBUF RESPONSE
    # ======================================

    @patch("requests.get")
    def test_invalid_protobuf(self, mock_get):

        response = self.create_response()

        response.content = b""

        mock_get.return_value = response

        result = self.service.analyze(self.url)

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "decoding_failed"
        )

    # ======================================
    # 15. INVALID CONTENT TYPE
    # ======================================

    @patch("requests.get")
    def test_invalid_content_type(self, mock_get):

        response = self.create_response()

        response.headers = {
            "Content-Type": "text/html"
        }

        mock_get.return_value = response

        result = self.service.analyze(self.url)

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "unexpected_content_type"
        )

    # ======================================
    # 16. MISSING API KEY
    # ======================================

    @patch("requests.get")
    def test_missing_api_key(self, mock_get):

        self.service.api_key = ""

        result = self.service.analyze(self.url)

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "missing_api_key"
        )

        mock_get.assert_not_called()

    # ======================================
    # 17. INVALID URL
    # ======================================

    @patch("requests.get")
    def test_invalid_url(self, mock_get):

        invalid_urls = [
            "",
            None,
            "invalid-url",
            "ftp://example.com",
            "https://",
            "https://example.com:99999",
            "https://example.com/a b",
            "https://example.com\\test",
            "https://user:password@example.com"
        ]

        for url in invalid_urls:

            with self.subTest(url=url):

                result = self.service.analyze(url)

                self.assertFalse(result["available"])

                self.assertEqual(
                    result["reason"],
                    "invalid_input"
                )

        mock_get.assert_not_called()

    # ======================================
    # 18. FAILURE MUST NOT BE CACHED
    # ======================================

    @patch("requests.get")
    def test_unavailable_not_cached(
        self,
        mock_get
    ):

        mock_get.side_effect = [
            requests.Timeout(),
            self.create_response()
        ]

        first = self.service.analyze(self.url)

        second = self.service.analyze(self.url)

        self.assertFalse(first["available"])

        self.assertTrue(second["available"])

        self.assertFalse(second["cached"])

        self.assertEqual(mock_get.call_count, 2)

    # ======================================
    # 19. UNSUPPORTED PROVIDER
    # ======================================

    @patch("requests.get")
    def test_unsupported_provider(self, mock_get):

        self.service.provider = "google_web_risk"

        result = self.service.analyze(self.url)

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "unsupported_provider"
        )

        mock_get.assert_not_called()

    # ======================================
    # 20. SERVICE STATUS
    # ======================================

    def test_service_status(self):

        status = self.service.status()

        self.assertTrue(status["configured"])

        self.assertTrue(status["supported"])

        self.assertTrue(status["cache_enabled"])

        self.assertEqual(
            status["provider"],
            "google_safe_browsing"
        )

        self.assertFalse(
            status["commercial_use_supported"]
        )

    # ======================================
    # 21. CACHE CAPACITY
    # ======================================

    @patch("requests.get")
    def test_cache_capacity(self, mock_get):

        self.service.max_cache_entries = 1

        mock_get.return_value = self.create_response()

        self.service.analyze(self.url)

        result = self.service.analyze(
            "https://example.org"
        )

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "cache_capacity_reached"
        )

        self.assertEqual(mock_get.call_count, 1)

    # ======================================
    # 22. FULL URL CACHE SEPARATION
    # ======================================

    @patch("requests.get")
    def test_url_cache_separation(self, mock_get):

        mock_get.return_value = self.create_response()

        self.service.analyze(
            "https://example.com/about"
        )

        self.service.analyze(
            "https://example.com/search?q=test"
        )

        self.assertEqual(mock_get.call_count, 2)

    # ======================================
    # 23. ZERO CACHE DURATION
    # ======================================

    @patch("requests.get")
    def test_zero_cache_duration(self, mock_get):

        mock_get.return_value = self.create_response(
            duration=0
        )

        first = self.service.analyze(self.url)

        second = self.service.analyze(self.url)

        self.assertTrue(first["available"])

        self.assertFalse(second["cached"])

        self.assertEqual(mock_get.call_count, 2)


if __name__ == "__main__":

    unittest.main()