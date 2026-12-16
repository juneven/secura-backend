import re
import tldextract

from time import perf_counter
from urllib.parse import unquote

from app.core.url_validator import (
    validate_url,
    URLValidationError
)


# ======================================
# HEURISTIC CONFIGURATION
# ======================================

HEURISTIC_VERSION = "1.0.0"

SUSPICIOUS_THRESHOLD = 40

MAX_RISK_SCORE = 100


DOMAIN_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    include_psl_private_domains=True
)


URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
    "rebrand.ly",
    "s.id"
}


RISKY_FILE_EXTENSIONS = {
    ".exe",
    ".apk",
    ".scr",
    ".bat",
    ".cmd",
    ".msi",
    ".vbs",
    ".ps1",
    ".jar"
}


SENSITIVE_KEYWORDS = {
    "login",
    "signin",
    "verify",
    "verification",
    "password",
    "credential",
    "account",
    "wallet",
    "secure",
    "update",
    "confirm",
    "recover",
    "unlock",
    "otp",
    "claim",
    "hadiah",
    "verifikasi"
}


PROTECTED_BRANDS = {
    "google": {
        "google.com",
        "google.co.id"
    },
    "microsoft": {
        "microsoft.com",
        "live.com",
        "office.com",
        "microsoftonline.com"
    },
    "apple": {
        "apple.com",
        "icloud.com"
    },
    "github": {
        "github.com"
    },
    "paypal": {
        "paypal.com"
    },
    "tokopedia": {
        "tokopedia.com"
    },
    "shopee": {
        "shopee.com",
        "shopee.co.id"
    },
    "klikbca": {
        "klikbca.com",
        "bca.co.id"
    },
    "bankmandiri": {
        "bankmandiri.co.id"
    },
    "brimo": {
        "bri.co.id"
    },
    "whatsapp": {
        "whatsapp.com",
        "whatsapp.net"
    },
    "telegram": {
        "telegram.org",
        "t.me"
    }
}


class HeuristicService:

    def __init__(self):

        self.version = HEURISTIC_VERSION

        self.threshold = SUSPICIOUS_THRESHOLD

    # ======================================
    # 1. RESPONSE FORMAT
    # ======================================

    def unavailable_result(self, reason):

        return {
            "available": False,
            "version": self.version,
            "risk_score": None,
            "risk_signal": "unknown",
            "threshold": self.threshold,
            "indicators": [],
            "indicator_count": 0,
            "response_time_ms": None,
            "reason": reason
        }

    # ======================================
    # 2. REGISTERED DOMAIN EXTRACTION
    # ======================================

    @staticmethod
    def extract_domain(hostname):

        extracted = DOMAIN_EXTRACTOR(hostname)

        if not extracted.domain or not extracted.suffix:
            return None, []

        registered_domain = (
            f"{extracted.domain}.{extracted.suffix}"
        )

        subdomains = (
            extracted.subdomain.split(".")
            if extracted.subdomain
            else []
        )

        return registered_domain, subdomains

    # ======================================
    # 3. ADD RISK INDICATOR
    # ======================================

    @staticmethod
    def add_indicator(
        indicators,
        code,
        weight,
        description
    ):

        indicators.append({
            "code": code,
            "weight": weight,
            "description": description
        })

    # ======================================
    # 4. BRAND IMPERSONATION
    # ======================================

    @staticmethod
    def detect_brand_impersonation(
        hostname,
        registered_domain
    ):

        tokens = set(
            re.split(r"[^a-z0-9]+", hostname)
        )

        matches = []

        for brand, official_domains in (
            PROTECTED_BRANDS.items()
        ):

            if registered_domain in official_domains:
                continue

            if brand in tokens:

                matches.append(brand)

        return matches

    # ======================================
    # 5. SENSITIVE KEYWORD DETECTION
    # ======================================

    @staticmethod
    def detect_sensitive_keywords(info):

        text = " ".join([
            info["hostname"],
            unquote(info["path"]),
            unquote(info["query"]),
            unquote(info["fragment"])
        ]).lower()

        tokens = set(
            re.split(r"[^a-z0-9]+", text)
        )

        return sorted(
            tokens & SENSITIVE_KEYWORDS
        )

    # ======================================
    # 6. MAIN HEURISTIC ANALYSIS
    # ======================================

    def analyze(self, url):

        start = perf_counter()

        try:

            info = validate_url(url)

        except URLValidationError:

            return self.unavailable_result(
                "invalid_input"
            )

        except Exception:

            return self.unavailable_result(
                "validation_failed"
            )

        try:

            indicators = []

            hostname = info["hostname"]

            normalized_url = info["normalized_url"]

            registered_domain = None

            subdomains = []

            if not info["is_ip"]:

                registered_domain, subdomains = (
                    self.extract_domain(hostname)
                )

            # Rule 1: Brand impersonation

            if registered_domain:

                brands = self.detect_brand_impersonation(
                    hostname,
                    registered_domain
                )

                if brands:

                    self.add_indicator(
                        indicators,
                        "possible_brand_impersonation",
                        40,
                        "The hostname may imitate a "
                        "recognized brand."
                    )

            # Rule 2: IP address

            if info["is_ip"]:

                self.add_indicator(
                    indicators,
                    "ip_address_hostname",
                    30,
                    "The URL uses an IP address "
                    "instead of a domain name."
                )

            # Rule 3: Punycode

            if info["has_punycode"]:

                self.add_indicator(
                    indicators,
                    "punycode_hostname",
                    25,
                    "The hostname uses internationalized "
                    "domain encoding."
                )

            # Rule 4: Risky file extension

            decoded_path = unquote(
                info["path"]
            ).lower()

            if any(
                decoded_path.endswith(extension)
                for extension in RISKY_FILE_EXTENSIONS
            ):

                self.add_indicator(
                    indicators,
                    "risky_file_extension",
                    25,
                    "The URL may point to an executable "
                    "or installable file."
                )

            # Rule 5: URL shortener

            if registered_domain in URL_SHORTENERS:

                self.add_indicator(
                    indicators,
                    "url_shortener",
                    20,
                    "A URL shortening service may "
                    "hide the final destination."
                )

            # Rule 6: Sensitive keyword combination

            keywords = self.detect_sensitive_keywords(
                info
            )

            if len(keywords) >= 3:

                self.add_indicator(
                    indicators,
                    "sensitive_keyword_combination",
                    20,
                    "Multiple sensitive keywords "
                    "were detected."
                )

            # Rule 7: Unusual port

            expected_port = (
                443 if info["is_https"] else 80
            )

            if (
                info["port"] is not None
                and info["port"] != expected_port
            ):

                self.add_indicator(
                    indicators,
                    "unusual_port",
                    15,
                    "The URL uses a non-standard "
                    "port for its protocol."
                )

            # Rule 8: Possible URL obfuscation

            encoded_count = len(
                re.findall(
                    r"%[0-9a-fA-F]{2}",
                    normalized_url
                )
            )

            has_double_encoding = bool(
                re.search(
                    r"%25[0-9a-fA-F]{2}",
                    normalized_url
                )
            )

            if (
                encoded_count >= 10
                or has_double_encoding
            ):

                self.add_indicator(
                    indicators,
                    "possible_url_obfuscation",
                    15,
                    "The URL contains extensive "
                    "or repeated percent encoding."
                )

            # Rule 9: Excessive subdomains

            meaningful_subdomains = [
                label
                for label in subdomains
                if label != "www"
            ]

            if len(meaningful_subdomains) >= 4:

                self.add_indicator(
                    indicators,
                    "excessive_subdomains",
                    10,
                    "The hostname contains multiple "
                    "nested subdomains."
                )

            # Rule 10: Long URL

            if len(normalized_url) >= 200:

                self.add_indicator(
                    indicators,
                    "long_url",
                    10,
                    "The URL is unusually long."
                )

            # Rule 11: Insecure protocol

            if not info["is_https"]:

                self.add_indicator(
                    indicators,
                    "insecure_protocol",
                    10,
                    "The URL uses HTTP without TLS "
                    "encryption."
                )

            # ==================================
            # FINAL HEURISTIC RISK SCORE
            # ==================================

            raw_score = sum(
                item["weight"]
                for item in indicators
            )

            risk_score = min(
                raw_score,
                MAX_RISK_SCORE
            )

            risk_signal = (
                "suspicious"
                if risk_score >= self.threshold
                else "normal"
            )

            elapsed_ms = (
                perf_counter() - start
            ) * 1000

            return {
                "available": True,
                "version": self.version,
                "risk_score": risk_score,
                "risk_signal": risk_signal,
                "threshold": self.threshold,
                "indicators": indicators,
                "indicator_count": len(indicators),
                "response_time_ms": elapsed_ms,
                "reason": None
            }

        except Exception:

            return self.unavailable_result(
                "analysis_failed"
            )

    # ======================================
    # 7. SERVICE STATUS
    # ======================================

    def status(self):

        return {
            "version": self.version,
            "ready": True,
            "threshold": self.threshold,
            "maximum_risk_score": MAX_RISK_SCORE,
            "total_rules": 11,
            "protected_brand_count": len(
                PROTECTED_BRANDS
            ),
            "url_shortener_count": len(
                URL_SHORTENERS
            ),
            "network_required": False
        }