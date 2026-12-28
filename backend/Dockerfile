# Orchestrator + egress gateway image (same code, different command).
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --uid 10001 --create-home aegis
WORKDIR /srv
COPY pyproject.toml ./
RUN pip install --no-cache-dir "fastapi>=0.115" "uvicorn[standard]>=0.30" "sqlalchemy[asyncio]>=2.0.30" \
    "aiosqlite>=0.20" "pydantic>=2.7" "httpx>=0.27" "docker>=7.1" "jsonschema>=4.22"
COPY app ./app
USER aegis
ENV AEGIS_DATA_DIR=/data
EXPOSE 8700
CMD ["python", "-m", "app.cli", "serve"]
