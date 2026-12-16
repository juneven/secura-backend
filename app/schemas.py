from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


# ======================================
# REQUEST SCHEMA
# ======================================

class AnalyzeRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    url: str = Field(
        ...,
        min_length=1,
        max_length=8192,
        strict=True
    )


# ======================================
# RISK INDICATOR SCHEMA
# ======================================

class RiskIndicator(BaseModel):

    code: str

    weight: int = Field(
        ge=0,
        le=100
    )

    description: str


# ======================================
# ATTRIBUTION SCHEMA
# ======================================

class AdvisoryAttribution(BaseModel):

    text: str

    url: str


# ======================================
# PUBLIC ANALYSIS RESPONSE
# ======================================

class AnalyzeResponse(BaseModel):

    success: bool

    decision_version: str

    status: Literal[
        "safe",
        "careful",
        "avoid"
    ]

    label: str

    reason_code: str

    message: str

    decision_source: str

    checks_complete: bool

    threat_types: list[str]

    heuristic_score: int | None = Field(
        default=None,
        ge=0,
        le=100
    )

    indicators: list[RiskIndicator]

    attribution: AdvisoryAttribution | None = None

    response_time_ms: float = Field(
        ge=0
    )


# ======================================
# HEALTH RESPONSE
# ======================================

class HealthResponse(BaseModel):

    status: Literal[
        "ready",
        "degraded"
    ]

    service: str

    version: str

    ai_ready: bool

    ai_shadow_mode: bool

    threat_intelligence_configured: bool

    heuristic_ready: bool