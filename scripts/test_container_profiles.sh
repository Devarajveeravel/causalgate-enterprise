#!/usr/bin/env bash
# Runs the built image in each deployment profile and checks the behaviour that profile promises.
#   scripts/test_container_profiles.sh [image]        (default causalgate-enterprise:1.3.1)
# Every container runs as in production: read-only root filesystem, /tmp tmpfs, all capabilities dropped.
set -uo pipefail
IMG=${1:-causalgate-enterprise:1.3.1}
WORK=$(mktemp -d); NAMES=()
cleanup() { for n in "${NAMES[@]}"; do docker rm -f "$n" >/dev/null 2>&1; done; docker volume rm cgprof-shared >/dev/null 2>&1; rm -rf "$WORK"; }
trap cleanup EXIT
pass=0; fail=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1: expected '$3', got '$2'"; fail=$((fail+1)); fi; }
HARDEN=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true)
run() { local name=$1; shift; NAMES+=("$name"); docker run -d --name "$name" "${HARDEN[@]}" "$@" "$IMG" >/dev/null; }
wait_health() { for _ in $(seq 60); do docker exec "$1" python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
exited_with_error() { for _ in $(seq 40); do s=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$1" 2>/dev/null) || { echo missing; return; }; case $s in exited\ 0) echo clean; return;; exited*) echo error; return;; esac; sleep 1; done; echo still-running; }
# python inside the container (urllib only); prints the HTTP status or a JSON field
http() { docker exec "$1" python -c "
import json, sys, urllib.request, urllib.error
req = urllib.request.Request('http://127.0.0.1:8000' + sys.argv[1], method=sys.argv[2], data=(sys.argv[3].encode() if sys.argv[3] else None),
      headers={'Content-Type': 'application/json', **({'Authorization': 'Bearer ' + sys.argv[4]} if sys.argv[4] else {})})
try:
    r = urllib.request.urlopen(req, timeout=10); body = r.read().decode(); code = r.status
except urllib.error.HTTPError as e:
    body = e.read().decode(); code = e.code
field = sys.argv[5]
print(json.loads(body).get(field) if field else code)
" "$2" "${3:-GET}" "${4:-}" "${5:-}" "${6:-}"; }

# Keys for the profiles that need them (generated here, never committed)
openssl genpkey -algorithm ed25519 -out "$WORK/cp.pem" 2>/dev/null && chmod 644 "$WORK/cp.pem"
SESSION=$(openssl rand -hex 32); AUDIT=$(openssl rand -hex 32)

echo "== image: $IMG"
check "runs as uid 10001" "$(docker run --rm --entrypoint id "$IMG" -u)" 10001

echo "== production with the Live plane but no keys must refuse to start"
run cgprof-nokeys -e CG_ENV=production
check "exits with an error" "$(exited_with_error cgprof-nokeys)" error
check "names the missing key" "$(docker logs cgprof-nokeys 2>&1 | grep -c 'must be provided explicitly in production' | awk '{print ($1>0)?"yes":"no"}')" yes

echo "== production refuses weak or shared secrets"
run cgprof-weak -e CG_ENV=production -e CG_SESSION_SECRET=change-me -e CG_AUDIT_HMAC_KEY="$AUDIT" \
  -e CG_CHECKPOINT_PRIVATE_KEY_FILE=/keys/cp.pem -v "$WORK/cp.pem:/keys/cp.pem:ro"
check "placeholder session secret refused" "$(exited_with_error cgprof-weak)" error

echo "== demo-only production profile: no live keys, no network at all"
run cgprof-demo --network none -e CG_ENV=production -e CG_LIVE_ENVIRONMENT_ENABLED=false -e CG_DEMO_MODE=true
check "healthy without any network" "$(wait_health cgprof-demo && echo yes || echo no)" yes
check "live plane reported disabled" "$(docker exec cgprof-demo python -c "import json,urllib.request; d=json.load(urllib.request.urlopen('http://127.0.0.1:8000/api/environment')); print([e['enabled'] for e in d['environments'] if e['name']=='live'][0])")" False
TOK=$(http cgprof-demo /api/auth/demo-login POST '{"username": "sam.security"}' "" token)
EID=$(http cgprof-demo /api/scenarios/mcp-rug-pull/execute POST '{}' "$TOK" id)
for _ in $(seq 30); do st=$(http cgprof-demo "/api/scenario-executions/$EID" GET "" "$TOK" state); [ "$st" = COMPLETED ] && break; sleep 1; done
check "scenario completes with no network" "$st" COMPLETED
check "API docs hidden in production" "$(http cgprof-demo /docs)" 404
check "production sends HSTS and a permissions policy" "$(docker exec cgprof-demo python -c "import urllib.request as u; h=u.urlopen('http://127.0.0.1:8000/health').headers; print(bool(h.get('strict-transport-security')) and 'camera=()' in h.get('permissions-policy', ''))")" True
check "metrics need a scrape token" "$(http cgprof-demo /metrics)" 404

echo "== public demo profile"
run cgprof-public -p 127.0.0.1:18602:8000 -e CG_ENV=production -e CG_LIVE_ENVIRONMENT_ENABLED=false -e CG_PUBLIC_DEMO=true -e CG_DEMO_MODE=true
check "healthy" "$(wait_health cgprof-public && echo yes || echo no)" yes
check "admin identity refused" "$(http cgprof-public /api/auth/demo-login POST '{"username": "admin"}')" 403
VTOK=$(http cgprof-public /api/auth/demo-login POST '{"username": "sam.security"}' "" token)
check "visitor session issued" "$([ -n "$VTOK" ] && echo yes || echo no)" yes
check "shared workspace is read-only" "$(http cgprof-public /api/mcp/servers/partner-analytics/approve POST '{}' "$VTOK")" 403
check "MCP gateway refused on the public demo" "$(http cgprof-public /mcp/ POST '{}' "$VTOK")" 403
check "published on loopback only" "$(docker port cgprof-public 8000)" "127.0.0.1:18602"

echo "== hosted platform, public demo (PaaS: port assigned by the host, no nginx in front, in-app rate limiting)"
run cgprof-paas -e PORT=10000 -e CG_ENV=production -e CG_LIVE_ENVIRONMENT_ENABLED=false -e CG_PUBLIC_DEMO=true \
  -e CG_DEMO_MODE=true -e CG_RATE_LIMIT_PROXY_HOPS=1
paas() { docker exec cgprof-paas python -c "
import sys, urllib.request, urllib.error
req = urllib.request.Request('http://127.0.0.1:10000' + sys.argv[1], method=sys.argv[2], data=(sys.argv[3].encode() if sys.argv[3] else None),
      headers={'Content-Type': 'application/json', 'X-Forwarded-For': sys.argv[4]})
codes = []
for _ in range(int(sys.argv[5])):
    try:
        codes.append(urllib.request.urlopen(req, timeout=10).status)
    except urllib.error.HTTPError as e:
        codes.append(e.code)
print(' '.join(map(str, codes)))
" "$@"; }
for _ in $(seq 60); do docker exec cgprof-paas python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:10000/health', timeout=2)" >/dev/null 2>&1 && break; sleep 1; done
check "listens on the PORT the host assigns" "$(paas /health GET '' 198.51.100.1 1)" 200
check "nothing on the default port" "$(docker exec cgprof-paas python -c "
import urllib.request
try:
    urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2); print('open')
except Exception:
    print('closed')")" closed
LOGIN='{"username": "sam.security"}'
check "login burst per client, then 429" "$(paas /api/auth/demo-login POST "$LOGIN" 198.51.100.7 7)" "200 200 200 200 200 200 429"
check "forged left-most X-Forwarded-For does not reset the limit" "$(paas /api/auth/demo-login POST "$LOGIN" "1.2.3.4, 198.51.100.7" 1)" 429
check "another client is not affected" "$(paas /api/auth/demo-login POST "$LOGIN" 198.51.100.8 1)" 200
check "container healthcheck uses the assigned PORT" "$(for _ in $(seq 45); do h=$(docker inspect -f '{{.State.Health.Status}}' cgprof-paas); [ "$h" = healthy ] && break; sleep 1; done; echo "$h")" healthy

echo "== hosted platform, private operator: every key from environment variables (no key files)"
CPB64=$(base64 -w0 "$WORK/cp.pem")
run cgprof-envkeys -e PORT=10001 -e CG_ENV=production -e CG_DEMO_MODE=false -e CG_SESSION_SECRET="$SESSION" \
  -e CG_AUDIT_HMAC_KEY="$AUDIT" -e CG_CHECKPOINT_PRIVATE_KEY_B64="$CPB64"
for _ in $(seq 60); do docker exec cgprof-envkeys python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:10001/ready', timeout=2)" >/dev/null 2>&1 && break; sleep 1; done
check "ready with keys from the environment only" "$(docker exec cgprof-envkeys python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:10001/ready', timeout=2).status)")" 200
check "checkpoint key loaded from the environment" "$(docker exec cgprof-envkeys python -c "from causalgate.config import Settings; from causalgate.security.keys import load_keyring; print(load_keyring(Settings()).sources['checkpoint'])" 2>/dev/null)" environment
check "audit chain verifies" "$(docker exec cgprof-envkeys causalgate audit verify 2>/dev/null | grep -c '"ok": true' | awk '{print ($1>0)?"yes":"no"}')" yes

echo "== private operator profile (Live plane with explicit keys)"
run cgprof-live -e CG_ENV=production -e CG_DEMO_MODE=false -e CG_SESSION_SECRET="$SESSION" -e CG_AUDIT_HMAC_KEY="$AUDIT" \
  -e CG_CHECKPOINT_PRIVATE_KEY_FILE=/keys/cp.pem -v "$WORK/cp.pem:/keys/cp.pem:ro" -v cgprof-shared:/data
check "healthy" "$(wait_health cgprof-live && echo yes || echo no)" yes
check "ready" "$(http cgprof-live /ready)" 200
check "demo login refused" "$(http cgprof-live /api/auth/demo-login POST '{"username": "sam.security"}')" 403
LTOK=$(docker exec cgprof-live causalgate auth issue-token sam.security --env live 2>/dev/null | tail -1)
check "operator token is bound to the live plane" "$(http cgprof-live /api/auth/me GET "" "$LTOK" environment)" live
check "audit chain verifies" "$(docker exec cgprof-live causalgate audit verify 2>/dev/null | grep -c '"ok": true' | awk '{print ($1>0)?"yes":"no"}')" yes

echo "== a second replica on the same volume refuses to serve"
run cgprof-live2 -e CG_ENV=production -e CG_DEMO_MODE=false -e CG_SESSION_SECRET="$SESSION" -e CG_AUDIT_HMAC_KEY="$AUDIT" \
  -e CG_CHECKPOINT_PRIVATE_KEY_FILE=/keys/cp.pem -v "$WORK/cp.pem:/keys/cp.pem:ro" -v cgprof-shared:/data
check "second replica exits" "$(exited_with_error cgprof-live2)" error
check "lease message shown" "$(docker logs cgprof-live2 2>&1 | grep -c 'already serves' | awk '{print ($1>0)?"yes":"no"}')" yes
check "first replica still ready" "$(http cgprof-live /ready)" 200

echo "container profile checks: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
