FROM python:3.10-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    OPENBLAS_NUM_THREADS=1 \
    OMP_NUM_THREADS=1 \
    MKL_NUM_THREADS=1

WORKDIR /app

RUN useradd --create-home --uid 10001 secura
COPY requirements-runtime.txt ./
RUN python -m pip install --no-cache-dir -r requirements-runtime.txt \
    && python -m pip check

COPY --chown=secura:secura app/ ./app/
COPY --chown=secura:secura ml/__init__.py ml/features.py ./ml/
COPY --chown=secura:secura ml/v2/__init__.py ml/v2/features.py ./ml/v2/
COPY --chown=secura:secura models/rf_hostname_v3.joblib ./models/

USER secura
# Fail deployment early if the frozen model or its dependencies are incompatible.
RUN python -c "from app.services.ai_service import AIService; service = AIService(); service.load(); assert service.ready"

EXPOSE 10000
CMD ["sh", "-c", "exec python -m uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-10000} --workers 1"]
