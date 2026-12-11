FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PHISHING_DB_PATH=/app/data/runtime/phishing_checker.db \
    PHISHING_MODEL_PATH=/app/models/phishing_model.joblib \
    PHISHING_MODEL_META_PATH=/app/models/model_metadata.json \
    PHISHING_METRICS_PATH=/app/models/metrics.json

WORKDIR /app

# Create non-root service account
RUN groupadd --system appgroup && useradd --system --gid appgroup --create-home appuser

COPY requirements.txt /app/requirements.txt
RUN python -m pip install --upgrade pip && pip install --no-cache-dir -r /app/requirements.txt

# Copy runtime application, frontend templates, model artifacts, and management scripts
COPY app /app/app
COPY public-checker /app/public-checker
COPY admin-console /app/admin-console
COPY scripts /app/scripts
COPY models /app/models

# Persistent runtime directory for SQLite DB owned by non-root user
RUN mkdir -p /app/data/runtime && chown -R appuser:appgroup /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3); assert r.status == 200"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
