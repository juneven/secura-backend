import unittest

from unittest.mock import patch

from app.services.ai_service import AIService

from app.core.model_config import (
    MODEL_VERSION,
    FEATURE_VERSION,
    AI_THRESHOLD,
    EXPECTED_FEATURE_COUNT
)


class TestAIService(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.service = AIService()

        cls.service.load()

    # ======================================
    # 1. MODEL READINESS
    # ======================================

    def test_model_ready(self):

        self.assertTrue(self.service.ready)

        self.assertIsNotNone(self.service.model)

    # ======================================
    # 2. MODEL VERSION
    # ======================================

    def test_model_version(self):

        status = self.service.status()

        self.assertEqual(
            status["version"],
            MODEL_VERSION
        )

        self.assertEqual(
            status["feature_version"],
            FEATURE_VERSION
        )

        self.assertEqual(
            status["feature_count"],
            EXPECTED_FEATURE_COUNT
        )

    # ======================================
    # 3. VALID URL
    # ======================================

    def test_valid_url(self):

        result = self.service.analyze(
            "https://example.com"
        )

        self.assertTrue(result["available"])

        self.assertIsNotNone(
            result["malicious_score"]
        )

        self.assertGreaterEqual(
            result["malicious_score"],
            0.0
        )

        self.assertLessEqual(
            result["malicious_score"],
            1.0
        )

        self.assertIn(
            result["risk_signal"],
            ["low", "elevated"]
        )

        self.assertIsNone(result["reason"])

    # ======================================
    # 4. HOSTNAME CONSISTENCY
    # ======================================

    def test_hostname_consistency(self):

        urls = [
            "https://example.com",
            "https://example.com/",
            "https://example.com/about",
            "https://example.com/search?q=test"
        ]

        results = [
            self.service.analyze(url)
            for url in urls
        ]

        for result in results:

            self.assertTrue(result["available"])

            self.assertAlmostEqual(
                result["malicious_score"],
                results[0]["malicious_score"],
                places=10
            )

    # ======================================
    # 5. INVALID INPUTS
    # ======================================

    def test_invalid_inputs(self):

        invalid_urls = [
            "",
            None,
            123,
            "not-a-url",
            "ftp://example.com",
            "https://",
            "https://example.com:99999",
            "https://example.com/a b",
            "https://example.com\\test",
            "https://example.com\n"
        ]

        for url in invalid_urls:

            with self.subTest(url=url):

                result = self.service.analyze(url)

                self.assertFalse(
                    result["available"]
                )

                self.assertEqual(
                    result["risk_signal"],
                    "unknown"
                )

                self.assertEqual(
                    result["reason"],
                    "invalid_input"
                )

                self.assertFalse(
                    result["affects_final_decision"]
                )

    # ======================================
    # 6. UNLOADED MODEL
    # ======================================

    def test_unloaded_model(self):

        service = AIService()

        result = service.analyze(
            "https://example.com"
        )

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "model_not_ready"
        )

    # ======================================
    # 7. THRESHOLD MAPPING
    # ======================================

    def test_threshold_mapping(self):

        result = self.service.analyze(
            "https://example.com"
        )

        self.assertTrue(result["available"])

        expected_signal = (
            "elevated"
            if result["malicious_score"] >= AI_THRESHOLD
            else "low"
        )

        self.assertEqual(
            result["risk_signal"],
            expected_signal
        )

    # ======================================
    # 8. SHADOW MODE
    # ======================================

    def test_shadow_mode(self):

        result = self.service.analyze(
            "https://example.com"
        )

        status = self.service.status()

        self.assertTrue(result["shadow_mode"])

        self.assertFalse(
            result["affects_final_decision"]
        )

        self.assertFalse(
            result["approved_for_production"]
        )

        self.assertTrue(status["shadow_mode"])

        self.assertFalse(
            status["affects_final_decision"]
        )

    # ======================================
    # 9. INFERENCE FAILURE
    # ======================================

    def test_inference_failure(self):

        with patch.object(
            self.service.model,
            "predict_proba",
            side_effect=RuntimeError("Test failure")
        ):

            result = self.service.analyze(
                "https://example.com"
            )

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "inference_failed"
        )

        self.assertEqual(
            result["risk_signal"],
            "unknown"
        )

        self.assertFalse(
            result["affects_final_decision"]
        )

    # ======================================
    # 10. DISABLED AI
    # ======================================

    def test_disabled_ai(self):

        with patch(
            "app.services.ai_service.AI_ENABLED",
            False
        ):

            result = self.service.analyze(
                "https://example.com"
            )

        self.assertFalse(result["available"])

        self.assertEqual(
            result["reason"],
            "ai_disabled"
        )

    # ======================================
    # 11. OFFICIAL DOMAIN REGRESSION
    # ======================================

    def test_official_domain_regression(self):

        domains = [
            "google.com",
            "bca.co.id",
            "github.com",
            "microsoft.com",
            "apple.com",
            "wikipedia.org",
            "tokopedia.com",
            "bankmandiri.co.id",
            "bri.co.id",
            "komdigi.go.id"
        ]

        for domain in domains:

            for prefix in ["", "www."]:

                url = f"https://{prefix}{domain}"

                with self.subTest(url=url):

                    result = self.service.analyze(url)

                    self.assertTrue(
                        result["available"]
                    )

                    self.assertEqual(
                        result["risk_signal"],
                        "low"
                    )

                    self.assertFalse(
                        result["affects_final_decision"]
                    )

    # ======================================
    # 12. SERVICE STATUS
    # ======================================

    def test_service_status(self):

        status = self.service.status()

        self.assertTrue(status["enabled"])

        self.assertTrue(status["ready"])

        self.assertEqual(
            status["feature_count"],
            17
        )

        self.assertFalse(
            status["approved_for_production"]
        )

        print("\nAI Service Status:", status)


if __name__ == "__main__":

    unittest.main()