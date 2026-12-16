import unittest

import numpy as np

from ml.features import (
    HOSTNAME_FEATURES,
    extract_features as extract_v1_features
)

from ml.v2.features import (
    FEATURE_VERSION,
    HOSTNAME_FEATURES_V2,
    extract_features,
    build_feature_matrix
)


class TestFeaturesV2(unittest.TestCase):

    def test_feature_version(self):

        self.assertEqual(
            FEATURE_VERSION,
            "2.0.0"
        )

    def test_feature_count(self):

        features = extract_features(
            "https://example.com"
        )

        self.assertEqual(
            len(features),
            17
        )

        self.assertEqual(
            len(HOSTNAME_FEATURES_V2),
            17
        )

    def test_original_feature_compatibility(self):

        urls = [
            "https://example.com",
            "https://www.example.com",
            "https://mail.example.com",
            "https://www.example.co.id",
            "https://192.0.2.1"
        ]

        for url in urls:

            with self.subTest(url=url):

                v1 = extract_v1_features(url)

                v2 = extract_features(url)

                for feature in HOSTNAME_FEATURES:

                    self.assertEqual(
                        v1[feature],
                        v2[feature]
                    )

    def test_root_domain(self):

        features = extract_features(
            "https://example.com"
        )

        self.assertEqual(
            features["has_www_prefix"],
            0
        )

        self.assertEqual(
            features["non_www_subdomain_count"],
            0
        )

    def test_www_domain(self):

        features = extract_features(
            "https://www.example.com"
        )

        self.assertEqual(
            features["has_www_prefix"],
            1
        )

        self.assertEqual(
            features["subdomain_count"],
            1
        )

        self.assertEqual(
            features["non_www_subdomain_count"],
            0
        )

    def test_other_subdomain(self):

        features = extract_features(
            "https://mail.example.com"
        )

        self.assertEqual(
            features["has_www_prefix"],
            0
        )

        self.assertEqual(
            features["non_www_subdomain_count"],
            1
        )

    def test_multiple_subdomains(self):

        features = extract_features(
            "https://www.login.example.com"
        )

        self.assertEqual(
            features["has_www_prefix"],
            1
        )

        self.assertEqual(
            features["subdomain_count"],
            2
        )

        self.assertEqual(
            features["non_www_subdomain_count"],
            1
        )

    def test_www_not_first_subdomain(self):

        features = extract_features(
            "https://login.www.example.com"
        )

        self.assertEqual(
            features["has_www_prefix"],
            0
        )

        self.assertEqual(
            features["non_www_subdomain_count"],
            1
        )

    def test_indonesian_domain(self):

        features = extract_features(
            "https://www.example.co.id"
        )

        self.assertEqual(
            features["has_www_prefix"],
            1
        )

        self.assertEqual(
            features["non_www_subdomain_count"],
            0
        )

    def test_ip_address(self):

        features = extract_features(
            "https://192.0.2.1"
        )

        self.assertEqual(
            features["hostname_is_ip"],
            1
        )

        self.assertEqual(
            features["has_www_prefix"],
            0
        )

        self.assertEqual(
            features["non_www_subdomain_count"],
            0
        )

    def test_feature_matrix(self):

        urls = [
            "https://example.com",
            "https://www.example.com",
            "https://www.login.example.com"
        ]

        matrix = build_feature_matrix(urls)

        self.assertEqual(
            matrix.shape,
            (3, 17)
        )

        self.assertTrue(
            np.isfinite(matrix).all()
        )

    def test_empty_matrix(self):

        matrix = build_feature_matrix([])

        self.assertEqual(
            matrix.shape,
            (0, 17)
        )

    def test_invalid_url(self):

        with self.assertRaises(ValueError):

            extract_features("invalid-url")


if __name__ == "__main__":

    unittest.main(verbosity=2)