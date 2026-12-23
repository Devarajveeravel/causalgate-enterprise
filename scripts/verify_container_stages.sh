#!/usr/bin/env bash
# Container-equivalent verification for environments without registry access.
# Reproduces each Dockerfile stage on the host: clean frontend build (npm ci), non-editable wheel install into a
# fresh venv, and the runtime as an unprivileged user with a non-writable application directory - then probes
# the same health check the image uses. It does NOT replace building the real image (run `make docker` where
# Docker Hub is reachable).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAGE="$(mktemp -d /tmp/cg-stage-XXXX)"
PORT="${PORT:-8877}"
log() { printf '\n== %s\n' "$*"; }

log "stage 1/3 web: npm ci && npm run build (clean copy)"
mkdir -p "$STAGE/web"
cp "$ROOT/web/package.json" "$ROOT/web/package-lock.json" "$STAGE/web/"
(cd "$STAGE/web" && npm ci --no-audit --no-fund >/dev/null)
tar -C "$ROOT/web" --exclude=node_modules --exclude=dist --exclude=test-results -cf - . | tar -C "$STAGE/web" -xf -
(cd "$STAGE/web" && npm run build >/dev/null) && echo "web build OK ($(du -sh "$STAGE/web/dist" | cut -f1))"

log "stage 2/3 build: python3.12 venv + non-editable install of .[redis,postgres]"
mkdir -p "$STAGE/src"
cp "$ROOT/pyproject.toml" "$ROOT/README.md" "$STAGE/src/"
cp -R "$ROOT/src" "$STAGE/src/src"
python3.12 -m venv "$STAGE/venv"
"$STAGE/venv/bin/pip" install -q --upgrade pip
"$STAGE/venv/bin/pip" install -q "$STAGE/src[redis,postgres]"
"$STAGE/venv/bin/python" -c "import causalgate, causalgate.db; from pathlib import Path; assert (Path(causalgate.db.__file__).parent/'migrations/versions').exists(); print('wheel install OK, migrations packaged')"

log "stage 3/3 runtime: unprivileged user (nobody), read-only app dir, data on a writable dir"
mkdir -p "$STAGE/app/web" "$STAGE/data"
cp -R "$STAGE/web/dist" "$STAGE/app/web/dist"
cp -R "$ROOT/evals" "$STAGE/app/evals"
chmod -R a-w "$STAGE/app"
chown -R nobody "$STAGE/data"
chmod 755 "$STAGE" "$STAGE/venv" && chmod -R a+rX "$STAGE/venv" "$STAGE/app"
cd "$STAGE/app"
setpriv --reuid=nobody --regid=nogroup --clear-groups env HOME=/tmp CG_DATA_DIR="$STAGE/data" \
  CG_WEB_DIST="$STAGE/app/web/dist" CG_BENCH_RESULTS_DIR="$STAGE/data/bench" CG_LOG_LEVEL=WARNING PYTHONDONTWRITEBYTECODE=1 \
  "$STAGE/venv/bin/uvicorn" causalgate.app:app_factory --factory --host 127.0.0.1 --port "$PORT" > "$STAGE/server.log" 2>&1 &
SERVER_PID=$!
cd "$ROOT"
for _ in $(seq 1 60); do curl -fs "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && break; sleep 0.5; done
"$STAGE/venv/bin/python" -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:$PORT/health', timeout=2).status == 200 else 1)" \
  && echo "HEALTHCHECK command OK"
curl -fs "http://127.0.0.1:$PORT/ready" && echo
grep -q "CausalGate Enterprise" <<<"$(curl -fs "http://127.0.0.1:$PORT/")" && echo "SPA served OK"
TOKEN=$(curl -fs -X POST "http://127.0.0.1:$PORT/api/auth/demo-login" -H 'content-type: application/json' -d '{"username":"alex.agent"}' | "$STAGE/venv/bin/python" -c "import sys,json;print(json.load(sys.stdin)['token'])")
curl -fs -X POST "http://127.0.0.1:$PORT/api/resolveops/run" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"message":"Hi, my headphones from order ORD-5001 arrived damaged. Can I get a refund?"}' \
  | "$STAGE/venv/bin/python" -c "import sys,json; d=json.load(sys.stdin); print('ResolveOps run', d['status'], d['output']['refund']['refund_id'])"
echo "server runs as user: $(ps -o user= -p "$SERVER_PID")"
if setpriv --reuid=nobody --regid=nogroup --clear-groups test -w "$STAGE/app"; then
  echo "WARNING: app dir writable by the server user"
else
  echo "app dir is read-only for the server user"
fi
kill "$SERVER_PID" && wait "$SERVER_PID" 2>/dev/null || true
echo; echo "ALL STAGES VERIFIED (workspace: $STAGE)"
