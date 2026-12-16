import unittest

from unittest.mock import patch

from app.services.heuristic_service import (
    HeuristicService
)


class TestHeuristicService(unittest.TestCase):

    def setUp(self):

        self.service = HeuristicService()

    def get_indicator_codes(self, result):

        return {
            item["code"]
            for item in result["indicators"]
        }

    def test_normal_url(self):

        result = self.service.analyze(
            "https://example.com"
        )

        self.assertTrue(result["available"])

        self.assertEqual(
            result["risk_score"],
            0
        )

        self.assertEqual(
            result["risk_signal"],
            "normal"
        )

    def test_www_consistency(self):

        urls = [
            "https://google.com",
            "https://www.google.com",
            "https://bca.co.id",
            "https://www.bca.co.id"
        ]

        for url in urls:

            with self.subTest(url=url):

                result = self.service.analyze(url)

                self.assertEqual(
                    result["risk_score"],
                    0
                )

    def test_legitimate_login(self):

        result = self.service.analyze(
            "https://example.com/login"
        )

        self.assertEqual(
            result["risk_signal"],
            "normal"
        )

        self.assertEqual(
            result["risk_score"],
            0
        )

    def test_brand_impersonation(self):

        result = self.service.analyze(
            "https://google-login.example.com"
        )

        self.assertIn(
            "possible_brand_impersonation",
            self.get_indicator_codes(result)
        )

        self.assertEqual(
            result["risk_signal"],
            "suspicious"
        )

    def test_official_brand_domain(self):

        result = self.service.analyze(
            "https://accounts.google.com/login"
        )

        self.assertNotIn(
            "possible_brand_impersonation",
            self.get_indicator_codes(result)
        )

    def test_ip_address(self):

        result = self.service.analyze(
            "https://8.8.8.8"
        )

        self.assertIn(
            "ip_address_hostname",
            self.get_indicator_codes(result)
        )

    def test_punycode(self):

        result = self.service.analyze(
            "https://bücher.de"
        )

        self.assertIn(
            "punycode_hostname",
            self.get_indicator_codes(result)
        )

    def test_risky_file_extension(self):

        result = self.service.analyze(
            "https://example.com/app.apk"
        )

        self.assertIn(
            "risky_file_extension",
            self.get_indicator_codes(result)
        )

        self.assertEqual(
            result["risk_score"],
            25
        )

    def test_url_shortener(self):

        result = self.service.analyze(
            "https://bit.ly/test"
        )

        self.assertIn(
            "url_shortener",
            self.get_indicator_codes(result)
        )

    def test_sensitive_keyword_combination(self):

        result = self.service.analyze(
            "https://example.com/login/verify/account"
        )

        self.assertIn(
            "sensitive_keyword_combination",
            self.get_indicator_codes(result)
        )

    def test_unusual_port(self):

        result = self.service.analyze(
            "https://example.com:8443"
        )

        self.assertIn(
            "unusual_port",
            self.get_indicator_codes(result)
        )

    def test_standard_port(self):

        result = self.service.analyze(
            "https://example.com:443"
        )

        self.assertNotIn(
            "unusual_port",
            self.get_indicator_codes(result)
        )

    def test_url_obfuscation(self):

        result = self.service.analyze(
            "https://example.com/%252Ftest"
        )

        self.assertIn(
            "possible_url_obfuscation",
            self.get_indicator_codes(result)
        )

    def test_excessive_subdomains(self):

        result = self.service.analyze(
            "https://a.b.c.d.example.com"
        )

        self.assertIn(
            "excessive_subdomains",
            self.get_indicator_codes(result)
        )

    def test_long_url(self):

        result = self.service.analyze(
            "https://example.com/" + "a" * 220
        )

        self.assertIn(
            "long_url",
            self.get_indicator_codes(result)
        )

    def test_insecure_protocol(self):

        result = self.service.analyze(
            "http://example.com"
        )

        self.assertIn(
            "insecure_protocol",
            self.get_indicator_codes(result)
        )

        self.assertEqual(
            result["risk_score"],
            10
        )

    def test_combined_risk_score(self):

        result = self.service.analyze(
            "http://8.8.8.8"
        )

        self.assertEqual(
            result["risk_score"],
            40
        )

        self.assertEqual(
            result["risk_signal"],
            "suspicious"
        )

    def test_maximum_risk_score(self):

        url = (
            "http://google-login.a.b.c.d.example.com:8080/"
            "verify/account/%252F"
            + "a" * 220
            + ".apk"
        )

        result = self.service.analyze(url)

        self.assertTrue(result["available"])

        self.assertEqual(
            result["risk_score"],
            100
        )

    def test_invalid_input(self):

        result = self.service.analyze(
            "invalid-url"
        )

        self.assertFalse(result["available"])

        self.assertEqual(
            result["risk_signal"],
            "unknown"
        )

        self.assertEqual(
            result["reason"],
            "invalid_input"
        )

    def test_analysis_failure(self):

        with patch.object(
            self.service,
            "extract_domain",
            side_effect=RuntimeError("Test failure")
        ):

            result = self.service.analyze(
                "https://example.com"
            )

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "analysis_failed"
        )

    def test_indicator_count(self):

        result = self.service.analyze(
            "http://8.8.8.8"
        )

        self.assertEqual(
            result["indicator_count"],
            len(result["indicators"])
        )

    def test_service_status(self):

        status = self.service.status()

        self.assertTrue(status["ready"])

        self.assertEqual(
            status["total_rules"],
            11
        )

        self.assertFalse(
            status["network_required"]
        )


if __name__ == "__main__":
    unittest.main()