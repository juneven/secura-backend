import ipaddress

from urllib.parse import urlsplit

import numpy as np

from ml.features import (
    EXTRACTOR,
    HOSTNAME_FEATURES,
    extract_features as extract_v1_features
)


# ==========================================
# 1. FEATURE CONFIGURATION
# ==========================================

FEATURE_VERSION = "2.0.0"

HOSTNAME_FEATURES_V2 = HOSTNAME_FEATURES + (
    "has_www_prefix",
    "non_www_subdomain_count"
)

EXPECTED_FEATURE_COUNT = 17


# ==========================================
# 2. SUBDOMAIN FEATURE EXTRACTION
# ==========================================

def extract_subdomain_features(url):

    parsed = urlsplit(url)

    if not parsed.hostname:

        raise ValueError(
            "Missing hostname."
        )

    hostname = (
        parsed.hostname
        .lower()
        .rstrip(".")
    )

    try:

        ipaddress.ip_address(hostname)

        return {
            "has_www_prefix": 0.0,
            "non_www_subdomain_count": 0.0
        }

    except ValueError:

        pass

    hostname = hostname.encode(
        "idna"
    ).decode("ascii")

    extracted = EXTRACTOR(hostname)

    if not extracted.domain or not extracted.suffix:

        return {
            "has_www_prefix": 0.0,

            "non_www_subdomain_count": float(
                len(extracted.subdomain.split("."))
                if extracted.subdomain
                else 0
            )
        }

    subdomain_labels = (
        extracted.subdomain.split(".")
        if extracted.subdomain
        else []
    )

    has_www_prefix = int(
        bool(subdomain_labels)
        and subdomain_labels[0] == "www"
    )

    non_www_subdomain_count = sum(
        label != "www"
        for label in subdomain_labels
    )

    return {
        "has_www_prefix": float(
            has_www_prefix
        ),

        "non_www_subdomain_count": float(
            non_www_subdomain_count
        )
    }


# ==========================================
# 3. COMBINED FEATURE EXTRACTION
# ==========================================

def extract_features(url):

    original_features = extract_v1_features(
        url
    )

    additional_features = (
        extract_subdomain_features(url)
    )

    original_features.update(
        additional_features
    )

    features = {
        name: float(
            original_features[name]
        )
        for name in HOSTNAME_FEATURES_V2
    }

    if len(features) != EXPECTED_FEATURE_COUNT:

        raise RuntimeError(
            "Unexpected V2 feature count."
        )

    return features


# ==========================================
# 4. FEATURE MATRIX
# ==========================================

def build_feature_matrix(
    urls,
    feature_names=HOSTNAME_FEATURES_V2
):

    if tuple(feature_names) != HOSTNAME_FEATURES_V2:

        raise ValueError(
            "Unexpected V2 feature order."
        )

    matrix = []

    for index, url in enumerate(urls):

        try:

            features = extract_features(url)

            matrix.append([
                features[name]
                for name in feature_names
            ])

        except Exception as error:

            raise ValueError(
                f"V2 feature extraction failed "
                f"at row {index + 1}: "
                f"{type(error).__name__}"
            ) from None

    if not matrix:

        return np.empty(
            (0, EXPECTED_FEATURE_COUNT),
            dtype=np.float32
        )

    matrix = np.asarray(
        matrix,
        dtype=np.float32
    )

    if matrix.ndim != 2:

        raise RuntimeError(
            "Invalid feature matrix dimensions."
        )

    if matrix.shape[1] != EXPECTED_FEATURE_COUNT:

        raise RuntimeError(
            "Unexpected feature matrix width."
        )

    if not np.isfinite(matrix).all():

        raise RuntimeError(
            "Non-finite feature values."
        )

    return matrix