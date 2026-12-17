#!/usr/bin/env bash
# Linux / macOS quick start: pinned venv, dashboard build, synthetic seed, API on http://127.0.0.1:8000.
# Mirrors scripts/dev.ps1 (Windows). Safe to re-run; it reuses .venv, web/node_modules and ./data.
#   scripts/dev.sh [--skip-frontend] [--port 8000]
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=8000; SKIP_WEB=0
while [ $# -gt 0 ]; do case "$1" in --skip-frontend) SKIP_WEB=1;; --port) PORT=$2; shift;; *) echo "unknown option $1"; exit 2;; esac; shift; done
PY=${PYTHON:-$(command -v python3.12 || command -v python3)}
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else "Python 3.12+ is required")'
[ -x .venv/bin/python ] || "$PY" -m venv .venv
.venv/bin/python -m pip install -q --upgrade pip
.venv/bin/python -m pip install -q -c requirements.lock -e ".[dev]"
if [ "$SKIP_WEB" = 0 ]; then
  command -v npm >/dev/null || { echo "Node.js 22+ with npm is required for the dashboard (or pass --skip-frontend)"; exit 2; }
  (cd web && { [ -d node_modules ] || npm ci --no-audit --no-fund; } && npm run build)
fi
export CG_ENV=${CG_ENV:-development} CG_DATA_DIR=${CG_DATA_DIR:-./data} CG_WEB_DIST=${CG_WEB_DIST:-web/dist}
.venv/bin/causalgate init
echo "CausalGate on http://127.0.0.1:$PORT  (Ctrl+C to stop)"
exec .venv/bin/causalgate serve --host 127.0.0.1 --port "$PORT"
