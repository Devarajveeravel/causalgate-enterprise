# Deployment guide (v1.2.0)

Read LIMITATIONS.md first. Use DEPLOYMENT_CHECKLIST.md to sign off a deployment. Every command below was run while
preparing this release unless it is marked **not executed here**.

## 0. Choose a profile

| | A. Static showcase | B. Public interactive demo | C. Private operator deployment |
|---|---|---|---|
| What runs | Recorded API responses on Vercel; no backend | Backend with the demo workspace only | Backend with the Live control plane (demo optional) |
| Who uses it | Anyone | Anyone, as anonymous visitors | A trusted team behind SSO |
| Live plane | none | **disabled - never constructed** | enabled |
| Key settings | `web/vercel.json` | `CG_ENV=production`, `CG_LIVE_ENVIRONMENT_ENABLED=false`, `CG_PUBLIC_DEMO=true` | `CG_ENV=production`, explicit keys, `CG_DEMO_MODE=false` (or keep the demo for training) |
| Keys needed | none | none (the demo workspace uses its own generated keys) | session secret, audit HMAC key, Ed25519 checkpoint key |
| Edge | Vercel | TLS reverse proxy with rate limits (`deploy/nginx/causalgate-public-demo.conf`) | TLS + authenticating proxy (`deploy/nginx/causalgate-private-operator.conf` template) on a private network |
| Network egress | n/a | none needed (verified with `--network none`) | only to your configured providers / Jira / MCP servers |
| Replicas | n/a | exactly 1 | exactly 1 |

Commercial multi-tenant SaaS is **not** a supported profile.

**Public demo isolation (profile B).** Each browser gets a visitor-scoped session (16-hex `vis` claim). Visitors cannot
choose the demo administrator, cannot change shared policy, servers, documents or keys (403 "read-only public demo"),
cannot see or control another visitor's executions, favourites or benchmark runs (404), cannot use the MCP gateway, and
are limited to `CG_PUBLIC_DEMO_EXECUTIONS_PER_HOUR` (30), `CG_PUBLIC_DEMO_BENCHMARK_RUNS_PER_HOUR` (3) and
`CG_PUBLIC_DEMO_CONCURRENT_PER_VISITOR` (1). Per-IP limits belong at the proxy.

## 1. Local development

Linux / macOS (verified from the extracted release ZIP):

```bash
scripts/dev.sh                 # .venv from requirements.lock, dashboard build, seed, serve on http://127.0.0.1:8000
scripts/dev.sh --skip-frontend --port 8080
```

Windows PowerShell 5.1 or 7 (**not executed here** - no Windows host was available):

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass   # only if script execution is blocked
.\scripts\dev.ps1
.\scripts\dev.ps1 -SkipFrontend -Port 8080
```

Requirements: Python 3.12+, Node 22+ for the dashboard. Equivalent manual steps: `make setup && make build && make dev`.
Demo identities are on the login page; live operator tokens come from
`causalgate auth issue-token <user> --env live`.

## 2. Configuration

`.env.example` documents **every** setting with its default (a test keeps it complete and parseable). Copy it to `.env`
for local work; in deployments set environment variables. Never commit `.env`.

Settings that matter per profile:

| Variable | A | B | C |
|---|---|---|---|
| `CG_ENV` | - | `production` | `production` |
| `CG_LIVE_ENVIRONMENT_ENABLED` | - | `false` | `true` |
| `CG_DEMO_MODE` / `CG_DEMO_ENVIRONMENT_ENABLED` | - | `true` | `false` (or `true` for a training workspace) |
| `CG_PUBLIC_DEMO` | - | `true` | `false` |
| `CG_SESSION_SECRET`, `CG_AUDIT_HMAC_KEY[_FILE]`, `CG_CHECKPOINT_PRIVATE_KEY_FILE` | - | not needed | **required**, >= 32 random bytes, distinct |
| `CG_CORS_ORIGINS`, `CG_MCP_ALLOWED_ORIGINS`, `CG_MCP_ALLOWED_HOSTS` | - | exact public origin/host | exact internal origin/host |
| `FORWARDED_ALLOW_IPS` | - | the proxy's address | the proxy's address |
| `CG_METRICS_TOKEN` | - | set if you scrape `/metrics` | set if you scrape `/metrics` |
| `CG_LIVE_SCENARIOS_ENABLED` | - | `false` | `false` unless operators need read-only live scenarios |
| `CG_DATABASE_URL` | - | unset (SQLite on a volume) | PostgreSQL recommended |
| `CG_SESSION_TTL_MINUTES` | - | default | short (e.g. 60): tokens cannot be revoked individually |

**Secret validation.** In `production` and `staging` the process refuses to start without the three keys, and refuses
symmetric keys that are shorter than 32 bytes, placeholders (`change-me`, `secret`, ...), low-variety, or identical
session/audit values. Generate them:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"   # session secret, audit HMAC key (run twice)
openssl genpkey -algorithm ed25519 -out ed25519.pem             # checkpoint signing key (PKCS#8 PEM)
```

Keep keys in a secret store (Kubernetes secrets, Docker secrets, a vault) mounted as files where possible
(`CG_AUDIT_HMAC_KEY_FILE`). Rotate `CG_SESSION_SECRET` to revoke all sessions. The audit HMAC key and the checkpoint
key must stay stable for the chain to verify; rotate them only with a planned checkpoint and key-id change.

**Production surface.** In production `/docs`, `/redoc`, `/openapi.json` and `/mock-jira` are not served, `/metrics`
answers only with `X-CausalGate-Metrics-Token`, requests above `CG_MAX_REQUEST_BYTES` (1 MiB) get 413, and only peers in
`FORWARDED_ALLOW_IPS` may set `X-Forwarded-*`.

## 3. Containers

```bash
docker build -t causalgate-enterprise:1.2.0 .              # official bases (CI)
make docker-local-base                                     # substitute bases when Docker Hub is unreachable (used here)
scripts/test_container_profiles.sh causalgate-enterprise:1.2.0   # 23 checks across the profiles
```

The image runs uvicorn with **one worker** as UID 10001; run it with `--read-only --tmpfs /tmp --cap-drop ALL
--security-opt no-new-privileges`. Compose publishes on 127.0.0.1 only:

```bash
docker compose up --build                                       # private evaluation instance on 127.0.0.1:8000
docker compose --profile public-demo up --build causalgate-public-demo   # profile B on 127.0.0.1:8002
docker compose --profile postgres up --build                    # app on PostgreSQL (127.0.0.1:8001)
docker compose --profile redis up --build                       # adds Redis for the exact cache
docker compose --profile ollama up --build                      # local Ollama (baseline C / real models)
```

**Exactly one serving process.** The app takes a lease at startup (file lock on the data volume; PostgreSQL advisory lock
when the Live plane uses PostgreSQL). A second process or replica exits with "another CausalGate API process already
serves ...". Do not run `--workers 2` or scale replicas: scenario controls and SSE are in-process.

## 4. Edge proxy

**Profile B** - `deploy/nginx/causalgate-public-demo.conf` (tested with real nginx by `scripts/test_nginx_proxy.sh`):
TLS 1.2/1.3 with HSTS, exact `server_name` (other Host/SNI dropped), per-client limits (demo-login 10/min, execute and
replay 6/min, benchmark runs 2/min, evidence 20/min, other API 20/s, 4 concurrent SSE streams), 1 MiB body limit,
`X-Forwarded-For` overwritten with the real client address, SSE without buffering, and `/docs`, `/redoc`,
`/openapi.json`, `/metrics`, `/mock-jira` and the `/mcp/` gateway return 404 at the edge. Start the backend with
`FORWARDED_ALLOW_IPS=<proxy address>`. Tune the limits to your traffic.

**Profile C** - `deploy/nginx/causalgate-private-operator.conf` is a template (syntax-checked, the SSO flow is **not
executed here**): oauth2-proxy via `auth_request` in front of every path, optional network allowlist, `/metrics` only
from the internal network. Never publish the bearer-token login without the authenticating proxy.

## 5. Kubernetes (schema-validated, not applied to a cluster)

- `k8s/causalgate.yaml` - profile C: one replica, `Recreate` strategy, non-root, read-only root, seccomp
  `RuntimeDefault`, probes, ingress only from the `ingress-nginx` namespace, egress only DNS.
- `k8s/networkpolicy-egress-optional.yaml` - explicit egress for in-cluster PostgreSQL/Redis/Ollama and an
  `ipBlock` placeholder for external HTTPS providers. Edit every selector and CIDR; never replace it with allow-all.
  NetworkPolicy matches IPs, not names: use provider CIDRs or an FQDN-aware CNI policy.
- `k8s/public-demo.yaml` - profile B: Live disabled, public demo on, **deny-all egress**.

```bash
kubectl create namespace causalgate
kubectl -n causalgate create secret generic causalgate-session --from-literal=secret="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
kubectl -n causalgate create secret generic causalgate-audit-hmac --from-file=hmac.key=./hmac.key
kubectl -n causalgate create secret generic causalgate-checkpoint-key --from-file=ed25519.pem=./ed25519.pem
kubectl apply -f k8s/causalgate.yaml        # after setting image:, hosts and the ingress namespace labels
```

Validation used here: `kubernetes-validate --strict k8s/*.yaml` (3 files, 14 resources). Cluster behaviour, CNI
enforcement and the ingress controller labels are not verified.

## 6. Vercel

**Profile A (static showcase):** `node web/scripts/configure-vercel.mjs static` (the committed `web/vercel.json`), then
deploy `web/` as a Vercel project (framework "Other", root `web`). `make static-demo` re-records the data from a real
run. Preview locally with `cd web && npm run preview:static`.

**Frontend on Vercel + separate backend:**

```bash
node web/scripts/configure-vercel.mjs backend --api-origin https://api.example.com   # exact-origin CSP connect-src
```

Commit the generated `web/vercel.json`, set the Vercel environment variable `VITE_API_BASE_URL=https://api.example.com`,
and on the backend set `CG_CORS_ORIGINS='["https://<your-vercel-domain>"]'` (exact, no wildcard). Verified locally on two
origins in a browser (`npm run test:e2e:crossorigin`): demo and live-token login, API calls, SSE, downloads, logout, and
refusal of any other origin by both CSP and CORS. For profile B on Vercel the backend still needs the edge proxy of §4.

## 7. Backup, restore, rollback

```bash
causalgate db backup --out backup-$(date +%F).tar.gz        # SQLite online backup or pg_dump; manifest with SHA-256s
causalgate db backup --out b.tar.gz --include-generated-keys   # also the dev/demo generated keys (keep it secret)
# stop the server first (restore refuses while the lease is held)
causalgate db restore backup-2026-12-17.tar.gz --yes        # verifies checksums, moves the old DB aside, restores,
                                                            # then runs audit verify (exit 0 only if the chain is intact)
causalgate demo reset --yes                                 # profile B: discard the demo workspace (server stopped)
```

Archives are written with mode 0600. Restore never drops an existing PostgreSQL database (`pg_restore --no-owner`
without `--clean`); restore into an empty database. Verified: SQLite backup -> restore into a clean deployment with a
valid audit chain; tampered archive rejected; PostgreSQL backup -> restore into an empty database.

**Rollback of a release:** keep the previous image tag, stop the service, restore the backup taken before the upgrade,
start the previous image. Database migrations run forward at startup; there is no automated down-migration, so a
rollback across a schema change requires the pre-upgrade backup.

## 8. Observability and graceful failure

- `/health` (liveness), `/ready` (per-plane readiness; 503 if any enabled plane fails), `/metrics` (Prometheus, token
  required in production), `Server-Timing` on responses, structured logs at `CG_LOG_LEVEL`.
- `causalgate audit verify` - chain and checkpoint verification; export checkpoints off-host.
- SIGTERM: uvicorn drains for up to 20 s (`--timeout-graceful-shutdown`), background tasks stop, the lease is released.
- Redis outage: the exact cache fails open to the database path. Provider outage: fallback chain, then a clear error.

## 9. Verify a deployment

```bash
curl -s https://HOST/health && curl -s https://HOST/ready
causalgate attack-lab              # all scenarios pass in your environment
causalgate audit verify            # chain and checkpoints intact
python scripts/verify_release.py causalgate-enterprise-1.2.0-<sha>.zip   # before you deploy a release archive
```

## 10. CI

`.github/workflows/ci.yml` runs lint, types, the backend suite (also on PostgreSQL + Redis service containers), the attack
lab, the regression benchmark, the frontend builds, the browser suites and the container smoke test. It has not been run
on GitHub from this environment; every command in it was run locally.
