import secrets

from contextlib import asynccontextmanager
from threading import BoundedSemaphore

from fastapi import (
    FastAPI,
    Request,
    HTTPException,
    Security
)

from fastapi.responses import JSONResponse

from fastapi.exceptions import (
    RequestValidationError
)

from fastapi.security import APIKeyHeader

from app.core.config import (
    APP_NAME,
    APP_VERSION,
    API_PREFIX,
    SECURA_DEV_API_KEY,
    MAX_CONCURRENT_ANALYSES
)

from app.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    HealthResponse
)

from app.services.risk_decision_service import (
    RiskDecisionService
)


# ======================================
# APPLICATION LIFESPAN
# ======================================

@asynccontextmanager
async def lifespan(app: FastAPI):

    service = RiskDecisionService()

    ai_ready = service.initialize()

    app.state.risk_service = service

    app.state.ai_ready = ai_ready

    app.state.analysis_slots = BoundedSemaphore(
        MAX_CONCURRENT_ANALYSES
    )

    print("[SECURA] Backend initialized.")

    print("[SECURA] AI Ready:", ai_ready)

    print("[SECURA] AI Shadow Mode: True")

    print(
        "[SECURA] Development access configured:",
        bool(SECURA_DEV_API_KEY)
    )

    yield

    service.threat_service.clear_cache()

    app.state.risk_service = None

    print("[SECURA] Backend stopped.")


# ======================================
# APPLICATION INITIALIZATION
# ======================================

app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description=(
        "Secura Hybrid URL Detection API. "
        "For non-commercial development."
    ),
    lifespan=lifespan
)


# ======================================
# DEVELOPMENT ACCESS CONTROL
# ======================================

api_key_header = APIKeyHeader(
    name="X-Secura-Key",
    auto_error=False
)


def verify_development_key(
    api_key: str | None = Security(api_key_header)
):

    if not SECURA_DEV_API_KEY:

        raise HTTPException(
            status_code=503,
            detail={
                "code": "access_not_configured",
                "message": (
                    "Backend access is not configured."
                )
            }
        )

    if (
        not api_key
        or not secrets.compare_digest(
            api_key.encode("utf-8"),
            SECURA_DEV_API_KEY.encode("utf-8")
        )
    ):

        raise HTTPException(
            status_code=401,
            detail={
                "code": "unauthorized",
                "message": "Unauthorized request."
            }
        )


# ======================================
# RESPONSE PROTECTION
# ======================================

@app.middleware("http")
async def prevent_response_caching(
    request: Request,
    call_next
):

    response = await call_next(request)

    response.headers["Cache-Control"] = "no-store"

    response.headers[
        "X-Content-Type-Options"
    ] = "nosniff"

    return response


# ======================================
# VALIDATION ERROR HANDLING
# ======================================

@app.exception_handler(RequestValidationError)
async def validation_error_handler(
    request: Request,
    exc: RequestValidationError
):

    # Do not return raw input values.

    return JSONResponse(
        status_code=422,
        content={
            "detail": {
                "code": "invalid_request",
                "message": (
                    "Please provide a valid URL request."
                )
            }
        }
    )


@app.exception_handler(Exception)
async def unexpected_error_handler(
    request: Request,
    exc: Exception
):

    return JSONResponse(
        status_code=500,
        content={
            "detail": {
                "code": "internal_server_error",
                "message": (
                    "An unexpected error occurred."
                )
            }
        }
    )


# ======================================
# ROOT ENDPOINT
# ======================================

@app.get("/")
def root():

    return {
        "service": APP_NAME,
        "version": APP_VERSION,
        "status": "running",
        "environment": "development",
        "documentation": "/docs"
    }


# ======================================
# HEALTH ENDPOINT
# ======================================

@app.get(
    "/health",
    response_model=HealthResponse
)
def health(request: Request):

    service = request.app.state.risk_service

    status = service.status()

    layers = status["layers"]

    ai_ready = bool(
        layers["ai"]["ready"]
    )

    threat_configured = (
        layers["threat_intelligence"]["configured"]
        and layers["threat_intelligence"]["supported"]
    )

    heuristic_ready = bool(
        layers["heuristic"]["ready"]
    )

    active_layers_ready = (
        threat_configured
        and heuristic_ready
    )

    return {
        "status": (
            "ready"
            if active_layers_ready
            else "degraded"
        ),
        "service": APP_NAME,
        "version": APP_VERSION,
        "ai_ready": ai_ready,
        "ai_shadow_mode": True,
        "threat_intelligence_configured": (
            threat_configured
        ),
        "heuristic_ready": heuristic_ready
    }


# ======================================
# URL ANALYSIS ENDPOINT
# ======================================

@app.post(
    f"{API_PREFIX}/analyze",
    response_model=AnalyzeResponse,
    dependencies=[
        Security(verify_development_key)
    ]
)
def analyze_url(
    payload: AnalyzeRequest,
    request: Request
):

    # Limit simultaneous analysis requests.

    slots = request.app.state.analysis_slots

    if not slots.acquire(blocking=False):

        raise HTTPException(
            status_code=429,
            detail={
                "code": "server_busy",
                "message": (
                    "Too many active requests. "
                    "Please try again."
                )
            }
        )

    try:

        service = request.app.state.risk_service

        result = service.analyze(payload.url)

        if not result["success"]:

            raise HTTPException(
                status_code=422,
                detail={
                    "code": result["reason_code"],
                    "message": result["message"]
                }
            )

        # Return only public response fields.
        # AI diagnostics remain internal.

        public_result = {
            field: result[field]
            for field in AnalyzeResponse.model_fields
        }

        return AnalyzeResponse(
            **public_result
        )

    finally:

        slots.release()