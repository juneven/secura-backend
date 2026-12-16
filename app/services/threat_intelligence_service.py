import hashlib
import math
import requests

from copy import deepcopy
from threading import RLock
from time import perf_counter, monotonic
from app.core.url_validator import validate_url

from google.protobuf.message import DecodeError

from app.core.config import (
    THREAT_INTELLIGENCE_PROVIDER,
    GOOGLE_SAFE_BROWSING_API_KEY,
    GOOGLE_SAFE_BROWSING_ENDPOINT,
    THREAT_INTELLIGENCE_CONNECT_TIMEOUT,
    THREAT_INTELLIGENCE_READ_TIMEOUT
)

from app.core.safe_browsing_proto import (
    decode_safe_browsing_response
)


class ThreatIntelligenceService:

    def __init__(self):

        self.provider = THREAT_INTELLIGENCE_PROVIDER

        self.api_key = GOOGLE_SAFE_BROWSING_API_KEY

        self.endpoint = GOOGLE_SAFE_BROWSING_ENDPOINT

        self.timeout = (
            THREAT_INTELLIGENCE_CONNECT_TIMEOUT,
            THREAT_INTELLIGENCE_READ_TIMEOUT
        )

        self.cache = {}

        self.cache_lock = RLock()

        self.max_cache_entries = 10000

    # ======================================
    # 1. INPUT VALIDATION
    # ======================================

    @staticmethod
    @staticmethod
    def validate_input(url):

        result = validate_url(url)

        return result["normalized_url"].split("#", 1)[0]

    # ======================================
    # 2. CACHE MANAGEMENT
    # ======================================

    def generate_cache_key(self, url):

        value = f"{self.provider}:{url}"

        return hashlib.sha256(
            value.encode("utf-8")
        ).hexdigest()

    def remove_expired_cache(self):

        with self.cache_lock:

            now = monotonic()

            expired_keys = [
                key
                for key, entry in self.cache.items()
                if entry["expires_at"] <= now
            ]

            for key in expired_keys:

                self.cache.pop(key, None)

    def get_cached_result(self, url):

        key = self.generate_cache_key(url)

        with self.cache_lock:

            entry = self.cache.get(key)

            if entry is None:
                return None

            remaining = (
                entry["expires_at"] - monotonic()
            )

            if remaining <= 0:

                self.cache.pop(key, None)

                return None

            result = deepcopy(entry["result"])

            result["cached"] = True

            result["response_time_ms"] = 0.0

            result["cache_duration_seconds"] = remaining

            return result

    def save_cached_result(
        self,
        url,
        result,
        duration
    ):

        if not math.isfinite(duration):
            return False

        if duration <= 0:
            return False

        if not result["available"]:
            return False

        if result["status"] not in {
            "no_match",
            "threat_detected"
        }:
            return False

        key = self.generate_cache_key(url)

        with self.cache_lock:

            self.remove_expired_cache()

            if (
                key not in self.cache
                and len(self.cache) >= self.max_cache_entries
            ):

                # Keep existing valid cache entries.
                return False

            self.cache[key] = {
                "result": deepcopy(result),
                "expires_at": monotonic() + duration
            }

            return True

    def clear_cache(self):

        with self.cache_lock:

            self.cache.clear()

    # ======================================
    # 3. STANDARD RESPONSE FORMAT
    # ======================================

    def unavailable_result(
        self,
        reason,
        response_time_ms=None
    ):

        return {
            "available": False,
            "provider": self.provider,
            "status": "unavailable",
            "threat_types": [],
            "cached": False,
            "cache_duration_seconds": None,
            "response_time_ms": response_time_ms,
            "reason": reason
        }

    # ======================================
    # 4. GOOGLE SAFE BROWSING REQUEST
    # ======================================

    def analyze_google_safe_browsing(self, url):

        start = perf_counter()

        try:

            response = requests.get(
                self.endpoint,
                params={
                    "key": self.api_key,
                    "urls": url
                },
                timeout=self.timeout,
                allow_redirects=False
            )

        except requests.Timeout:

            return self.unavailable_result(
                "request_timeout",
                (perf_counter() - start) * 1000
            )

        except requests.RequestException:

            return self.unavailable_result(
                "connection_failed",
                (perf_counter() - start) * 1000
            )

        elapsed_ms = (
            perf_counter() - start
        ) * 1000

        # Handle HTTP errors.

        if response.status_code != 200:

            reasons = {
                400: "bad_request",
                401: "authentication_failed",
                403: "access_denied",
                429: "quota_exceeded"
            }

            reason = reasons.get(
                response.status_code,
                "http_error"
            )

            if response.status_code >= 500:

                reason = "provider_server_error"

            return self.unavailable_result(
                reason,
                elapsed_ms
            )

        # Verify response format.

        content_type = response.headers.get(
            "Content-Type",
            ""
        ).lower()

        media_type = content_type.split(
            ";", 1
        )[0].strip()

        if media_type != "application/x-protobuf":

            return self.unavailable_result(
                "unexpected_content_type",
                elapsed_ms
            )

        # Decode the Protobuf response.

        try:

            decoded = decode_safe_browsing_response(
                response.content
            )

            duration = float(
                decoded["cache_duration_seconds"]
            )

            if (
                not math.isfinite(duration)
                or duration < 0
            ):

                raise ValueError(
                    "Invalid cache duration."
                )

            status = decoded["status"]

            if status not in {
                "no_match",
                "threat_detected"
            }:

                raise ValueError(
                    "Invalid provider status."
                )

            threat_types = sorted({
                threat_type

                for threat in decoded["threats"]

                for threat_type in threat["threat_types"]
            })

            if (
                status == "threat_detected"
                and not threat_types
            ):

                raise ValueError(
                    "Missing threat types."
                )

        except (
            DecodeError,
            ValueError,
            TypeError,
            KeyError
        ):

            return self.unavailable_result(
                "decoding_failed",
                elapsed_ms
            )

        return {
            "available": True,
            "provider": self.provider,
            "status": status,
            "threat_types": threat_types,
            "cached": False,
            "cache_duration_seconds": duration,
            "response_time_ms": elapsed_ms,
            "reason": None
        }

    # ======================================
    # 5. MAIN ANALYSIS
    # ======================================

    def analyze(self, url):

        try:

            url = self.validate_input(url)

        except (ValueError, UnicodeError):

            return self.unavailable_result(
                "invalid_input"
            )

        if self.provider != "google_safe_browsing":

            return self.unavailable_result(
                "unsupported_provider"
            )

        if not self.api_key:

            return self.unavailable_result(
                "missing_api_key"
            )

        # Check existing cache.

        cached_result = self.get_cached_result(url)

        if cached_result is not None:

            return cached_result

        # Prevent unlimited cache growth.

        self.remove_expired_cache()

        with self.cache_lock:

            if len(self.cache) >= self.max_cache_entries:

                return self.unavailable_result(
                    "cache_capacity_reached"
                )

        # Send URL to the selected provider.

        result = self.analyze_google_safe_browsing(url)

        # Cache only successfully decoded responses.

        if result["available"]:

            self.save_cached_result(
                url,
                result,
                result["cache_duration_seconds"]
            )

        return result

    # ======================================
    # 6. SERVICE STATUS
    # ======================================

    def status(self):

        self.remove_expired_cache()

        with self.cache_lock:

            cache_entries = len(self.cache)

        return {
            "provider": self.provider,

            "configured": bool(self.api_key),

            "supported": (
                self.provider == "google_safe_browsing"
            ),

            "api_version": "5",

            "response_format": "protobuf",

            "cache_enabled": True,

            "cache_entries": cache_entries,

            "max_cache_entries": self.max_cache_entries,

            "connect_timeout_seconds": self.timeout[0],

            "read_timeout_seconds": self.timeout[1],

            "commercial_use_supported": False
        }