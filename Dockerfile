# ---- stage 1: frontend build -------------------------------------------------------------------------------
FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ---- stage 2: python dependencies ----------------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --upgrade pip==25.3 && /opt/venv/bin/pip install ".[redis,postgres]"

# ---- stage 3: runtime ---------------------------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS runtime
LABEL org.opencontainers.image.title="CausalGate Enterprise" \
      org.opencontainers.image.description="Security & governance control plane for autonomous AI agents" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    CG_DATA_DIR=/data CG_WEB_DIST=/app/web/dist
RUN groupadd --system --gid 10001 causalgate && useradd --system --uid 10001 --gid causalgate --home /app causalgate \
    && mkdir -p /data /app && chown causalgate:causalgate /data
COPY --from=build /opt/venv /opt/venv
COPY --from=web /web/dist /app/web/dist
COPY evals /app/evals
WORKDIR /app
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"
CMD ["uvicorn", "causalgate.app:app_factory", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
