# syntax=docker/dockerfile:1
# Lightweight runtime image for the doc-compliance-pipeline API.
#   docker build -t doc-compliance-pipeline .
#   docker run --rm -p 8020:8020 -v dcp-data:/data doc-compliance-pipeline

FROM python:3.11-slim

# uv binary from the official image (pinned to the version used to build uv.lock).
COPY --from=ghcr.io/astral-sh/uv:0.11.32 /uv /uvx /bin/

ENV PYTHONUTF8=1 \
    PYTHONIOENCODING=utf-8 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=python3.11

WORKDIR /app

# 1) Dependencies only (cached layer as long as pyproject.toml / uv.lock don't change).
COPY pyproject.toml uv.lock README.md .python-version ./
RUN uv sync --locked --no-dev --no-install-project

# 2) The project itself.
COPY compliance_pipeline ./compliance_pipeline
RUN uv sync --locked --no-dev

# Non-root runtime user; the audit DB lives on a writable volume.
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --home-dir /app --no-create-home app \
 && mkdir -p /data \
 && chown -R app:app /data

ENV PATH="/app/.venv/bin:${PATH}" \
    COMPLIANCE_DB_PATH=/data/compliance_audit.db

USER app
VOLUME ["/data"]
EXPOSE 8020

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8020/health', timeout=2).status == 200 else 1)"

CMD ["python", "-m", "compliance_pipeline.cli", "serve", "--host", "0.0.0.0", "--port", "8020"]
