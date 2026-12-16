import math
import re
import ipaddress

from collections import Counter
from urllib.parse import urlsplit

import numpy as np
import tldextract


FEATURE_VERSION = "1.0.0"

EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    include_psl_private_domains=True
)


# ==========================================
# 1. FEATURE DEFINITIONS
# ==========================================

HOSTNAME_FEATURES = (
    "hostname_length",
    "hostname_digit_count",
    "hostname_digit_ratio",
    "hostname_dot_count",
    "hostname_hyphen_count",
    "hostname_entropy",
    "hostname_label_count",
    "hostname_max_label_length",
    "hostname_is_ip",
    "hostname_has_punycode",

    "domain_length",
    "domain_digit_count",
    "domain_hyphen_count",
    "subdomain_count",
    "suffix_length",
)

FULL_URL_FEATURES = HOSTNAME_FEATURES + (
    "url_length",
    "is_https",
    "has_userinfo",
    "has_explicit_port",
    "has_fragment",

    "path_length",
    "path_depth",
    "path_digit_ratio",
    "path_entropy",

    "query_length",
    "query_parameter_count",
    "has_query",

    "url_digit_ratio",
    "url_entropy",
    "percent_encoded_count",
    "special_character_count",
    "url_hyphen_count",
)

FEATURE_SETS = {
    "rf_hostname": HOSTNAME_FEATURES,
    "rf_full_url": FULL_URL_FEATURES
}


# ==========================================
# 2. HELPER FUNCTIONS
# ==========================================

def entropy(value):

    if not value:
        return 0.0

    counts = Counter(value)
    length = len(value)

    return float(
        -sum(
            (count / length)
            * math.log2(count / length)
            for count in counts.values()
        )
    )


def digit_count(value):

    return sum(
        char.isdigit()
        for char in value
    )


def digit_ratio(value):

    return (
        digit_count(value) / len(value)
        if value
        else 0.0
    )


def is_ip_address(hostname):

    try:

        ipaddress.ip_address(hostname)

        return True

    except ValueError:

        return False


# ==========================================
# 3. URL FEATURE EXTRACTION
# ==========================================

def extract_features(url):

    url = str(url).strip()

    if not url:

        raise ValueError("Empty URL.")

    if any(
        char.isspace()
        or ord(char) < 32
        or ord(char) == 127
        for char in url
    ):

        raise ValueError(
            "Invalid URL characters."
        )

    parsed = urlsplit(url)

    if parsed.scheme.lower() not in {
        "http", "https"
    }:

        raise ValueError(
            "Unsupported URL scheme."
        )

    if not parsed.hostname:

        raise ValueError(
            "Missing hostname."
        )

    hostname = (
        parsed.hostname
        .lower()
        .rstrip(".")
    )

    has_ip = is_ip_address(hostname)

    if not has_ip:

        hostname = hostname.encode(
            "idna"
        ).decode("ascii")

    # Accessing parsed.port validates
    # the port format and range.
    port = parsed.port

    labels = hostname.split(".")

    if has_ip:

        domain = hostname
        subdomain = ""
        suffix = ""

    else:

        extracted = EXTRACTOR(hostname)

        domain = extracted.domain
        subdomain = extracted.subdomain
        suffix = extracted.suffix

    subdomain_count = (
        len(subdomain.split("."))
        if subdomain
        else 0
    )

    path = parsed.path
    query = parsed.query

    # Treat an empty path and "/" consistently.
    if path == "/":
        path = ""

    features = {
        # Hostname features
        "hostname_length": len(hostname),

        "hostname_digit_count": (
            digit_count(hostname)
        ),

        "hostname_digit_ratio": (
            digit_ratio(hostname)
        ),

        "hostname_dot_count": (
            hostname.count(".")
        ),

        "hostname_hyphen_count": (
            hostname.count("-")
        ),

        "hostname_entropy": (
            entropy(hostname)
        ),

        "hostname_label_count": len(labels),

        "hostname_max_label_length": max(
            map(len, labels),
            default=0
        ),

        "hostname_is_ip": int(has_ip),

        "hostname_has_punycode": int(
            any(
                label.startswith("xn--")
                for label in labels
            )
        ),

        # Domain features
        "domain_length": len(domain),

        "domain_digit_count": (
            digit_count(domain)
        ),

        "domain_hyphen_count": (
            domain.count("-")
        ),

        "subdomain_count": (
            subdomain_count
        ),

        "suffix_length": len(suffix),

        # URL structure
        "url_length": len(url),

        "is_https": int(
            parsed.scheme.lower() == "https"
        ),

        "has_userinfo": int(
            parsed.username is not None
            or parsed.password is not None
        ),

        "has_explicit_port": int(
            port is not None
        ),

        "has_fragment": int(
            bool(parsed.fragment)
        ),

        # Path features
        "path_length": len(path),

        "path_depth": len([
            part
            for part in path.split("/")
            if part
        ]),

        "path_digit_ratio": digit_ratio(path),

        "path_entropy": entropy(path),

        # Query features
        "query_length": len(query),

        "query_parameter_count": len([
            part
            for part in query.split("&")
            if part
        ]),

        "has_query": int(bool(query)),

        # Character and encoding features
        "url_digit_ratio": digit_ratio(url),

        "url_entropy": entropy(url),

        "percent_encoded_count": len(
            re.findall(
                r"%[0-9a-fA-F]{2}",
                url
            )
        ),

        "special_character_count": sum(
            char in "@?!&=%+#"
            for char in url
        ),

        "url_hyphen_count": url.count("-")
    }

    return {
        name: float(value)
        for name, value in features.items()
    }


# ==========================================
# 4. FEATURE MATRIX
# ==========================================

def build_feature_matrix(
    urls,
    feature_names
):

    matrix = []

    for index, url in enumerate(urls):

        try:

            features = extract_features(url)

            matrix.append([
                features[name]
                for name in feature_names
            ])

        except Exception as error:

            # Do not expose raw URL in errors.
            raise ValueError(
                f"Feature extraction failed "
                f"at row {index + 1}: "
                f"{type(error).__name__}"
            ) from None

    matrix = np.asarray(
        matrix,
        dtype=np.float32
    )

    if not np.isfinite(matrix).all():

        raise RuntimeError(
            "Non-finite feature values."
        )

    return matrix