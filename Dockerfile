FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

# curl-cffi needs libcurl; trafilatura needs libxml2/libxslt
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    libxml2 \
    libxslt1.1 \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Chromium for the Patchright browser fallback (WAF/JS-blocked articles).
# Adds ~500MB to the image; set INTEL_BROWSER_FALLBACK=0 at runtime to
# disable the fallback without rebuilding.
RUN patchright install --with-deps chromium

# ---------------------------------------------------------------------------
COPY src/ src/
COPY Resources/ Resources/
COPY frontend/ frontend/

# ---------------------------------------------------------------------------
# Default: run the web server.
# Override CMD to run the pipeline:
#   docker compose run --rm app python -m intel_pipeline.main
CMD ["uvicorn", "intel_pipeline.web:app", "--host", "0.0.0.0", "--port", "8000"]
