from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]


# Model identity

MODEL_NAME = "secura_rf_hostname"

MODEL_ARTIFACT_NAME = "rf_hostname_v3"

MODEL_VERSION = "3.0.0"

FEATURE_VERSION = "2.0.0"


# Model artifact

MODEL_PATH = (
    BASE_DIR / "models" / "rf_hostname_v3.joblib"
)

MODEL_SHA256 = (
    "e3081b23f30a86fb696e146d8d8b1920f"
    "42b5423946d4fa065af202e61b68e59"
)


# Inference configuration

AI_THRESHOLD = 0.4988011209924028

EXPECTED_FEATURE_COUNT = 17

EXPECTED_CLASSES = [0, 1]

MAX_URL_LENGTH = 8192


# Operational configuration

AI_ENABLED = True

AI_SHADOW_MODE = True

MODEL_APPROVED_FOR_PRODUCTION = False

MODEL_ROLE = "supporting_risk_signal"