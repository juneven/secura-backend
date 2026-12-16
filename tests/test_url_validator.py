import unittest

from app.core.url_validator import (
    validate_url,
    URLValidationError
)


class TestURLValidator(unittest.TestCase):

    def test_valid_https(self):

        result = validate_url(
            "https://example.com"
        )

        self.assertTrue(result["is_https"])

        self.assertEqual(
            result["hostname"],
            "example.com"
        )

    def test_valid_http(self):

        result = validate_url(
            "http://example.com"
        )

        self.assertFalse(result["is_https"])

    def test_hostname_normalization(self):

        result = validate_url(
            "HTTPS://WWW.GOOGLE.COM"
        )

        self.assertEqual(
            result["normalized_url"],
            "https://www.google.com"
        )

    def test_path_query_fragment_preserved(self):

        url = (
            "https://example.com/login"
            "?account=test#section"
        )

        result = validate_url(url)

        self.assertEqual(
            result["normalized_url"],
            url
        )

    def test_valid_port(self):

        result = validate_url(
            "https://example.com:8443"
        )

        self.assertEqual(
            result["port"],
            8443
        )

    def test_invalid_port(self):

        urls = [
            "https://example.com:99999",
            "https://example.com:abc",
            "https://example.com:0",
            "https://example.com:"
        ]

        for url in urls:

            with self.subTest(url=url):

                with self.assertRaises(
                    URLValidationError
                ):

                    validate_url(url)

    def test_punycode(self):

        result = validate_url(
            "https://bücher.de"
        )

        self.assertTrue(
            result["has_punycode"]
        )

        self.assertEqual(
            result["hostname"],
            "xn--bcher-kva.de"
        )

    def test_indonesian_domain(self):

        result = validate_url(
            "https://www.bca.co.id"
        )

        self.assertEqual(
            result["hostname"],
            "www.bca.co.id"
        )

    def test_public_ipv4(self):

        result = validate_url(
            "http://8.8.8.8"
        )

        self.assertTrue(result["is_ip"])

    def test_public_ipv6(self):

        result = validate_url(
            "https://[2606:4700:4700::1111]"
        )

        self.assertTrue(result["is_ip"])

    def test_non_public_ip(self):

        urls = [
            "http://127.0.0.1",
            "http://192.168.1.1",
            "http://10.0.0.1",
            "http://169.254.169.254",
            "http://[::1]"
        ]

        for url in urls:

            with self.subTest(url=url):

                with self.assertRaises(
                    URLValidationError
                ):

                    validate_url(url)

    def test_local_hostname(self):

        urls = [
            "http://localhost",
            "http://server.local",
            "http://server.internal"
        ]

        for url in urls:

            with self.subTest(url=url):

                with self.assertRaises(
                    URLValidationError
                ):

                    validate_url(url)

    def test_unsupported_scheme(self):

        urls = [
            "ftp://example.com",
            "file:///example.txt",
            "javascript:alert(1)"
        ]

        for url in urls:

            with self.subTest(url=url):

                with self.assertRaises(
                    URLValidationError
                ):

                    validate_url(url)

    def test_embedded_credentials(self):

        with self.assertRaises(
            URLValidationError
        ):

            validate_url(
                "https://user:pass@example.com"
            )

    def test_ambiguous_numeric_hostname(self):

        urls = [
            "http://2130706433",
            "http://127.1",
            "http://0177.0.0.1",
            "http://0x7f000001"
        ]

        for url in urls:

            with self.subTest(url=url):

                with self.assertRaises(
                    URLValidationError
                ):

                    validate_url(url)

    def test_invalid_percent_encoding(self):

        with self.assertRaises(
            URLValidationError
        ):

            validate_url(
                "https://example.com/%ZZ"
            )

    def test_invalid_inputs(self):

        urls = [
            None,
            123,
            "",
            "invalid-url",
            "https://",
            "https://example.com/a b",
            "https://example.com\\test",
            "https://example.com\n",
            "https://bad_domain.com",
            "https://example.com/" + "a" * 8192
        ]

        for url in urls:

            with self.subTest(url=url):

                with self.assertRaises(
                    URLValidationError
                ):

                    validate_url(url)


if __name__ == "__main__":
    unittest.main()