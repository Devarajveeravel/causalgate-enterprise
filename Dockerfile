# Base images are build arguments so that air-gapped or mirror-only builders can substitute an equivalent local
# image (see docs/DEPLOYMENT.md, "Building without Docker Hub"). The defaults are the official images.
ARG NODE_IMAGE=node:22-bookworm-slim
ARG PYTHON_IMAGE=python:3.12-slim-bookworm

# ---- stage 1: frontend build -------------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
# Optional BuildKit secret "build_ca": a corporate/proxy CA used only while downloading packages. It is mounted for
# this step only and is never written into an image layer.
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/build_ca; fi; \
    npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ---- stage 2: python dependencies ----------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md requirements.lock ./
COPY src ./src
# Pinned, reproducible install: the lock file constrains every transitive dependency.
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi; \
    python -m venv /opt/venv && /opt/venv/bin/pip install --upgrade pip==25.3 \
    && /opt/venv/bin/pip install -c requirements.lock ".[redis,postgres,otel]"

# ---- stage 3: runtime ---------------------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS runtime
# Kept equal to pyproject.toml by scripts/release_preflight.py; the release workflow's metadata step also sets it.
ARG CG_VERSION=1.4.0
LABEL org.opencontainers.image.title="CausalGate Enterprise" \
      org.opencontainers.image.description="Security & governance control plane for autonomous AI agents" \
      org.opencontainers.image.version="${CG_VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0"
# FORWARDED_ALLOW_IPS: which peers may set X-Forwarded-For/-Proto (read by uvicorn). Default: none but loopback.
# Set it to your reverse proxy's address (e.g. the compose network or ingress pod CIDR) - never "*" on a host that
# clients can reach directly, or any client can forge its source address and scheme.
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    CG_DATA_DIR=/data CG_WEB_DIST=/app/web/dist FORWARDED_ALLOW_IPS=127.0.0.1
RUN groupadd --system --gid 10001 causalgate && useradd --system --uid 10001 --gid causalgate --home /app causalgate \
    && mkdir -p /data /app && chown causalgate:causalgate /data
COPY --from=build /opt/venv /opt/venv
COPY --from=web /web/dist /app/web/dist
COPY evals /app/evals
WORKDIR /app
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
  CMD python -c "import os,urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('PORT', '8000'), timeout=2).status == 200 else 1)"
# Exactly one worker: scenario controls are process-local and the app takes a single-process lease at startup.
# PORT is honoured for hosts that assign one (Render, Cloud Run, Koyeb ...); 8000 otherwise.
CMD ["sh", "-c", "exec uvicorn causalgate.app:app_factory --factory --host 0.0.0.0 --port \"${PORT:-8000}\" --proxy-headers --workers 1 --timeout-graceful-shutdown 20"]
