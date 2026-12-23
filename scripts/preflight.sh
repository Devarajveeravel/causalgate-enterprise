#!/usr/bin/env bash
# Read-only prerequisite and configuration check for Linux/macOS (twin of scripts/preflight.ps1). Installs nothing.
#   bash scripts/preflight.sh                       # prerequisites only
#   bash scripts/preflight.sh public-demo           # + `causalgate preflight --profile public-demo`
# Exit 0: required tools present and no preflight FAIL. Exit 1 otherwise.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
PROFILE=${1:-none}
PORT=${PORT:-8000}
missing=0
report() { printf '%-5s %-14s %s\n' "$1" "$2" "$3"; [ -n "${4:-}" ] && printf '%-20s install: %s\n' "" "$4"; return 0; }

PY=""
for c in python3.12 python3 python; do command -v "$c" >/dev/null 2>&1 && { PY=$c; break; }; done
if [ -n "$PY" ] && "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
  report OK Python "$("$PY" -c 'import platform; print(platform.python_version())')"
else
  missing=$((missing+1)); report MISS Python "Python 3.12+ not found" "https://www.python.org/downloads/ (or your package manager)"
fi
NODE=$(node --version 2>/dev/null || true)
if [[ "$NODE" =~ ^v([0-9]+)\. ]] && [ "${BASH_REMATCH[1]}" -ge 22 ]; then report OK Node.js "$NODE"
else missing=$((missing+1)); report MISS Node.js "Node.js 22+ not found (found: ${NODE:-none})" "https://nodejs.org/ (LTS)"; fi
if command -v npm >/dev/null 2>&1; then report OK npm "$(npm --version)"
else missing=$((missing+1)); report MISS npm "npm not found (comes with Node.js)" "https://nodejs.org/"; fi
if command -v git >/dev/null 2>&1; then report OK Git "$(git --version)"
else missing=$((missing+1)); report MISS Git "git not found" "your package manager (e.g. sudo apt install git)"; fi
if command -v docker >/dev/null 2>&1; then report OK Docker "$(docker --version)"
else report SKIP Docker "not found (optional: Render builds the image for you)" "https://docs.docker.com/engine/install/"; fi
if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then report WARN Port "port $PORT is in use; start with: bash scripts/dev.sh --port 8010"
else report OK Port "port $PORT is free"; fi

failed=0
if [ "$PROFILE" != none ]; then
  if [ -x .venv/bin/causalgate ]; then .venv/bin/causalgate preflight --profile "$PROFILE" || failed=1
  else report SKIP preflight "no .venv yet - run bash scripts/dev.sh once, then re-run with a profile"; fi
fi
if [ "$missing" -gt 0 ] || [ "$failed" -ne 0 ]; then
  echo "RESULT: NOT READY ($missing missing prerequisite(s)$([ "$failed" -ne 0 ] && echo ', preflight failed'))"; exit 1
fi
echo "RESULT: READY"
