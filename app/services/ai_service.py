import hashlib
import math

from importlib.metadata import version
from time import perf_counter
from app.core.url_validator import validate_url

import joblib
import numpy as np

from sklearn.ensemble import RandomForestClassifier

from ml.v2.features import (
    FEATURE_VERSION as EXTRACTOR_VERSION,
    HOSTNAME_FEATURES_V2,
    build_feature_matrix
)

from app.core.model_config import (
    MODEL_NAME,
    MODEL_ARTIFACT_NAME,
    MODEL_VERSION,
    FEATURE_VERSION,
    MODEL_PATH,
    MODEL_SHA256,
    AI_THRESHOLD,
    EXPECTED_FEATURE_COUNT,
    EXPECTED_CLASSES,
    MAX_URL_LENGTH,
    AI_ENABLED,
    AI_SHADOW_MODE,
    MODEL_APPROVED_FOR_PRODUCTION,
    MODEL_ROLE
)


class AIService:

    def __init__(self):

        self.model = None

        self.feature_names = tuple(
            HOSTNAME_FEATURES_V2
        )

        self.threshold = AI_THRESHOLD

        self.ready = False

    # ======================================
    # MODEL INTEGRITY
    # ======================================

    @staticmethod
    def calculate_sha256(path):

        digest = hashlib.sha256()

        with path.open("rb") as file:

            for chunk in iter(
                lambda: file.read(1024 * 1024),
                b""
            ):

                digest.update(chunk)

        return digest.hexdigest()

    # ======================================
    # MODEL LOADING
    # ======================================

    def load(self):

        if self.ready:
            return

        if not AI_ENABLED:
            return

        if not AI_SHADOW_MODE:
            raise RuntimeError(
                "Unapproved AI model requires shadow mode."
            )

        if MODEL_APPROVED_FOR_PRODUCTION:
            raise RuntimeError(
                "Unexpected production approval."
            )

        if not MODEL_PATH.is_file():

            raise FileNotFoundError(
                "AI model artifact not found."
            )

        if self.calculate_sha256(
            MODEL_PATH
        ) != MODEL_SHA256:

            raise RuntimeError(
                "AI model integrity verification failed."
            )

        if EXTRACTOR_VERSION != FEATURE_VERSION:

            raise RuntimeError(
                "Feature extractor version mismatch."
            )

        if len(self.feature_names) != EXPECTED_FEATURE_COUNT:

            raise RuntimeError(
                "Feature configuration mismatch."
            )

        # Load only the trusted local artifact
        # after SHA256 verification.

        artifact = joblib.load(MODEL_PATH)

        if artifact["model_name"] != MODEL_ARTIFACT_NAME:

            raise RuntimeError(
                "Model artifact name mismatch."
            )

        if artifact["model_version"] != MODEL_VERSION:

            raise RuntimeError(
                "Model version mismatch."
            )

        if artifact["feature_version"] != FEATURE_VERSION:

            raise RuntimeError(
                "Artifact feature version mismatch."
            )

        if tuple(
            artifact["feature_names"]
        ) != self.feature_names:

            raise RuntimeError(
                "Feature order mismatch."
            )

        if artifact["diagnostic_threshold"] != self.threshold:

            raise RuntimeError(
                "Model threshold mismatch."
            )

        if artifact.get(
            "approved_for_production"
        ) is not False:

            raise RuntimeError(
                "Invalid production approval status."
            )

        if artifact.get("shadow_mode") is not True:

            raise RuntimeError(
                "Invalid artifact shadow mode."
            )

        if artifact.get("production_threshold") is not None:

            raise RuntimeError(
                "Unexpected production threshold."
            )

        # Verify dependency versions.

        dependencies = {
            "sklearn_version": "scikit-learn",
            "numpy_version": "numpy",
            "joblib_version": "joblib",
            "tldextract_version": "tldextract"
        }

        for key, package in dependencies.items():

            if artifact.get(key) != version(package):

                raise RuntimeError(
                    f"Dependency mismatch: {package}"
                )

        model = artifact["model"]

        if not isinstance(
            model,
            RandomForestClassifier
        ):

            raise RuntimeError(
                "Unexpected model algorithm."
            )

        if list(model.classes_) != EXPECTED_CLASSES:

            raise RuntimeError(
                "Unexpected model classes."
            )

        if model.n_features_in_ != EXPECTED_FEATURE_COUNT:

            raise RuntimeError(
                "Model feature count mismatch."
            )

        model.set_params(n_jobs=1)

        # Warm-up and inference validation.

        matrix = build_feature_matrix([
            "https://example.com"
        ])

        if matrix.shape != (1, EXPECTED_FEATURE_COUNT):

            raise RuntimeError(
                "Unexpected warm-up feature shape."
            )

        scores = model.predict_proba(matrix)

        if not np.isfinite(scores).all():

            raise RuntimeError(
                "Invalid warm-up prediction."
            )

        self.model = model

        self.ready = True

    # ======================================
    # INPUT VALIDATION
    # ======================================

    @staticmethod
    @staticmethod
    def validate_input(url):

        result = validate_url(url)

        return result["normalized_url"]

    # ======================================
    # RESPONSE FORMAT
    # ======================================

    def unavailable_result(self, reason):

        return {
            "available": False,
            "model": MODEL_NAME,
            "version": MODEL_VERSION,
            "feature_version": FEATURE_VERSION,
            "malicious_score": None,
            "risk_signal": "unknown",
            "threshold": self.threshold,
            "inference_time_ms": None,
            "reason": reason,
            "role": MODEL_ROLE,
            "shadow_mode": True,
            "affects_final_decision": False,
            "approved_for_production": False
        }

    # ======================================
    # URL ANALYSIS
    # ======================================

    def analyze(self, url):

        try:

            url = self.validate_input(url)

        except (ValueError, UnicodeError):

            return self.unavailable_result(
                "invalid_input"
            )

        if not AI_ENABLED:

            return self.unavailable_result(
                "ai_disabled"
            )

        if not self.ready or self.model is None:

            return self.unavailable_result(
                "model_not_ready"
            )

        try:

            start = perf_counter()

            matrix = build_feature_matrix([url])

            if matrix.shape != (
                1,
                EXPECTED_FEATURE_COUNT
            ):

                raise RuntimeError(
                    "Invalid feature matrix."
                )

            if not np.isfinite(matrix).all():

                raise RuntimeError(
                    "Invalid numerical features."
                )

            score = float(
                self.model.predict_proba(matrix)[0, 1]
            )

            if not math.isfinite(score):

                raise RuntimeError(
                    "Non-finite model score."
                )

            if not 0.0 <= score <= 1.0:

                raise RuntimeError(
                    "Invalid model score."
                )

            risk_signal = (
                "elevated"
                if score >= self.threshold
                else "low"
            )

            elapsed_ms = (
                perf_counter() - start
            ) * 1000

            return {
                "available": True,
                "model": MODEL_NAME,
                "version": MODEL_VERSION,
                "feature_version": FEATURE_VERSION,
                "malicious_score": score,
                "risk_signal": risk_signal,
                "threshold": self.threshold,
                "inference_time_ms": elapsed_ms,
                "reason": None,
                "role": MODEL_ROLE,
                "shadow_mode": True,
                "affects_final_decision": False,
                "approved_for_production": False
            }

        except Exception:

            return self.unavailable_result(
                "inference_failed"
            )

    # ======================================
    # SERVICE STATUS
    # ======================================

    def status(self):

        return {
            "enabled": AI_ENABLED,
            "ready": self.ready,
            "model": MODEL_NAME,
            "artifact_name": MODEL_ARTIFACT_NAME,
            "version": MODEL_VERSION,
            "feature_version": FEATURE_VERSION,
            "feature_count": len(self.feature_names),
            "threshold": self.threshold,
            "role": MODEL_ROLE,
            "shadow_mode": True,
            "affects_final_decision": False,
            "approved_for_production": False
        }