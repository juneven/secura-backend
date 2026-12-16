import os

from pathlib import Path
from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parents[2]

load_dotenv(
    dotenv_path=BASE_DIR / ".env",
    override=False
)


# Threat intelligence provider

THREAT_INTELLIGENCE_PROVIDER = os.getenv(
    "THREAT_INTELLIGENCE_PROVIDER",
    "google_safe_browsing"
).strip().lower()


# Google Safe Browsing configuration

GOOGLE_SAFE_BROWSING_API_KEY = os.getenv(
    "GOOGLE_SAFE_BROWSING_API_KEY",
    ""
).strip()

GOOGLE_SAFE_BROWSING_ENDPOINT = (
    "https://safebrowsing.googleapis.com/v5/urls:search"
)


# Google Web Risk configuration
# Reserved for future migration.

GOOGLE_WEB_RISK_API_KEY = os.getenv(
    "GOOGLE_WEB_RISK_API_KEY",
    ""
).strip()


# Request configuration

THREAT_INTELLIGENCE_CONNECT_TIMEOUT = 3

THREAT_INTELLIGENCE_READ_TIMEOUT = 5

# ======================================
# FASTAPI CONFIGURATION
# ======================================

APP_NAME = "Secura Backend"

APP_VERSION = "1.0.0"

API_PREFIX = "/api/v1"

SECURA_DEV_API_KEY = os.getenv(
    "SECURA_DEV_API_KEY",
    ""
).strip()

MAX_CONCURRENT_ANALYSES = 4