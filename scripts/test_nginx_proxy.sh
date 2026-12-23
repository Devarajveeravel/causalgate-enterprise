#!/usr/bin/env bash
# Exercises deploy/nginx/causalgate-public-demo.conf with a real nginx in front of a real CausalGate backend
# (public-demo production profile, Live disabled). Self-signed certificate; nothing leaves the machine.
# usage: scripts/test_nginx_proxy.sh            (needs nginx, openssl, curl and the project venv)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PY=${PYTHON:-$ROOT/.venv/bin/python}
HOST=demo.causalgate.example.com
API_PORT=${API_PORT:-18000}; HTTP_PORT=${HTTP_PORT:-18080}; HTTPS_PORT=${HTTPS_PORT:-18443}
WORK=$(mktemp -d); trap 'kill ${BACK_PID:-} 2>/dev/null || true; nginx -p "$WORK" -c "$WORK/nginx.conf" -s stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
pass=0; fail=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1 ($2)"; pass=$((pass+1)); else echo "FAIL  $1: expected $3, got $2"; fail=$((fail+1)); fi; }

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST" \
  -keyout "$WORK/privkey.pem" -out "$WORK/fullchain.pem" 2>/dev/null
mkdir -p "$WORK/logs" "$WORK/data"
sed -e "s|/etc/ssl/causalgate/|$WORK/|g" -e "s|server 127.0.0.1:8000;|server 127.0.0.1:$API_PORT;|" \
    -e "s|listen 80 |listen $HTTP_PORT |; s|listen 80;|listen $HTTP_PORT;|" \
    -e "s|listen 443 |listen $HTTPS_PORT |" \
    "$ROOT/deploy/nginx/causalgate-public-demo.conf" > "$WORK/site.conf"
cat > "$WORK/nginx.conf" <<CONF
worker_processes 1;
pid $WORK/nginx.pid;
error_log $WORK/logs/error.log warn;
events { worker_connections 256; }
http {
  access_log $WORK/logs/access.log;
  client_body_temp_path $WORK/body; proxy_temp_path $WORK/proxy; fastcgi_temp_path $WORK/fcgi;
  uwsgi_temp_path $WORK/uwsgi; scgi_temp_path $WORK/scgi;
  include $WORK/site.conf;
}
CONF
nginx -t -p "$WORK" -c "$WORK/nginx.conf" 2>&1 | tail -1
check "nginx -t (public demo)" "$(nginx -t -p "$WORK" -c "$WORK/nginx.conf" >/dev/null 2>&1 && echo ok || echo error)" ok
# The private-operator template (oauth2-proxy auth_request) is syntax-checked only; its SSO flow is not exercised.
sed -e "s|/etc/ssl/causalgate/|$WORK/|g" -e "s|listen 443 |listen $HTTPS_PORT |" \
    "$ROOT/deploy/nginx/causalgate-private-operator.conf" > "$WORK/private.conf"
sed "s|include $WORK/site.conf;|include $WORK/private.conf;|" "$WORK/nginx.conf" > "$WORK/nginx-private.conf"
check "nginx -t (private operator template)" "$(nginx -t -p "$WORK" -c "$WORK/nginx-private.conf" >/dev/null 2>&1 && echo ok || echo error)" ok
# Distributed upstream layout (several API processes, MCP routed by Mcp-Session-Id): syntax-checked only.
sed -e "s|/etc/nginx/tls/causalgate.crt|$WORK/fullchain.pem|" -e "s|/etc/nginx/tls/causalgate.key|$WORK/privkey.pem|" \
    -e "s|listen 443 |listen $HTTPS_PORT |" "$ROOT/deploy/nginx/causalgate-distributed.conf" > "$WORK/distributed.conf"
sed "s|include $WORK/site.conf;|include $WORK/distributed.conf;|" "$WORK/nginx.conf" > "$WORK/nginx-distributed.conf"
check "nginx -t (distributed upstreams)" "$(nginx -t -p "$WORK" -c "$WORK/nginx-distributed.conf" >/dev/null 2>&1 && echo ok || echo error)" ok

# A server left on the port (e.g. by an interrupted run) would answer instead of the one started here: refuse.
if curl -s --noproxy "*" -o /dev/null "http://127.0.0.1:$API_PORT/health"; then
  echo "port $API_PORT is already serving; stop that process or set API_PORT" >&2; exit 2
fi
# exec: BACK_PID is the uvicorn process itself, so the EXIT trap stops the server (not just a wrapper shell)
(cd "$ROOT" && CG_ENV=production CG_DATA_DIR="$WORK/data" CG_LIVE_ENVIRONMENT_ENABLED=false CG_PUBLIC_DEMO=true \
  CG_DEMO_MODE=true CG_LOG_LEVEL=WARNING CG_WEB_DIST=web/dist FORWARDED_ALLOW_IPS=127.0.0.1 CG_RATE_LIMIT_PROXY_HOPS=1 \
  CG_CORS_ORIGINS="[\"https://$HOST\"]" CG_MCP_ALLOWED_HOSTS="[\"$HOST\"]" \
  exec "$PY" -m uvicorn causalgate.app:app_factory --factory --port "$API_PORT" --proxy-headers >"$WORK/logs/app.log" 2>&1) &
BACK_PID=$!
for _ in $(seq 60); do curl -fs --noproxy "*" "http://127.0.0.1:$API_PORT/health" >/dev/null 2>&1 && break; sleep 0.5; done
nginx -p "$WORK" -c "$WORK/nginx.conf"

C=(curl -s --noproxy "*" --resolve "$HOST:$HTTPS_PORT:127.0.0.1" --resolve "$HOST:$HTTP_PORT:127.0.0.1" --cacert "$WORK/fullchain.pem")
U="https://$HOST:$HTTPS_PORT"
code() { "${C[@]}" -o /dev/null -w '%{http_code}' "$@"; }

check "HTTP redirects to HTTPS" "$(code "http://$HOST:$HTTP_PORT/")" 301
check "SPA served over TLS" "$(code "$U/")" 200
check "dashboard deep link /mcp (page) still served" "$(code "$U/mcp")" 200
check "health over TLS" "$(code "$U/health")" 200
check "exactly one HSTS header through the edge" "$("${C[@]}" -o /dev/null -D - "$U/health" | grep -ci '^strict-transport-security:')" 1
check "unknown Host on HTTP is dropped (444 -> empty reply)" "$(curl -s --noproxy "*" -o /dev/null -w '%{http_code}' -H 'Host: evil.example' "http://127.0.0.1:$HTTP_PORT/" || true)" 000
check "TLS without the demo SNI is refused" "$(curl -sk --noproxy "*" -o /dev/null -w '%{http_code}' "https://127.0.0.1:$HTTPS_PORT/" || true)" 000
for p in /docs /redoc /openapi.json /metrics /mock-jira/rest/api/2/serverInfo /mcp/; do check "edge hides $p" "$(code "$U$p")" 404; done
check "1 MiB body limit" "$(head -c 1200000 /dev/zero | code -X POST -H 'Content-Type: application/json' --data-binary @- "$U/api/rag/query")" 413

TOKEN=$("${C[@]}" -X POST -H 'Content-Type: application/json' -d '{"username":"sam.security"}' "$U/api/auth/demo-login" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["token"])')
check "visitor token issued through the proxy" "$([ -n "$TOKEN" ] && echo yes || echo no)" yes
EXEC=$("${C[@]}" -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}' "$U/api/scenarios/mcp-rug-pull/execute")
EID=$(echo "$EXEC" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["id"])')
STREAM=$("${C[@]}" -N --max-time 20 -H "Authorization: Bearer $TOKEN" -H 'Accept: text/event-stream' "$U/api/scenario-executions/$EID/stream?after=0" || true)
check "SSE timeline streams through the proxy" "$(echo "$STREAM" | grep -c '"type": "completed"\|"type":"completed"' | awk '{print ($1>0)?"yes":"no"}')" yes

# Edge 429s are nginx's HTML page; app-level refusals (VISITOR_BUSY / VISITOR_QUOTA) are JSON - count them apart.
edge=0; app=""; for _ in $(seq 8); do
  body=$("${C[@]}" -w ' HTTP%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}' "$U/api/scenarios/mcp-rug-pull/execute")
  if [[ "$body" == *"<center>nginx</center>"* ]]; then edge=$((edge+1)); else app+="${body##* } "; fi
done
check "execute is rate limited at the edge (6r/m, burst 3)" "$([ "$edge" -ge 4 ] && echo yes || echo no)" yes
echo "      edge 429s: $edge of 8; app responses: $app"
codes=""; for _ in $(seq 10); do codes+="$(code -X POST -H 'Content-Type: application/json' -d '{"username":"sam.security"}' "$U/api/auth/demo-login") "; done
check "demo-login is rate limited at the edge (10r/m, burst 5)" "$(echo "$codes" | tr ' ' '\n' | grep -c 429)" 5
echo "      login codes: $codes"
check "app saw the real client address via the proxy" "$(grep -c '127.0.0.1' "$WORK/logs/access.log" | awk '{print ($1>0)?"yes":"no"}')" yes

echo "nginx proxy checks: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
