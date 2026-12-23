# Deployment guide (v1.3.2)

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
| `CG_SESSION_TTL_MINUTES` | - | default | short (e.g. 60); individual sessions can be revoked (section 12) |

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
docker build -t causalgate-enterprise:1.3.2 .              # official bases (CI)
make docker-local-base                                     # substitute bases when Docker Hub is unreachable (used here)
scripts/test_container_profiles.sh causalgate-enterprise:1.3.2   # 23 checks across the profiles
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

**One serving process by default.** The app takes a lease at startup (file lock on the data volume; PostgreSQL advisory
lock when the Live plane uses PostgreSQL). A second process or replica exits with "another CausalGate API process already
serves ...". To run several processes, use distributed control (section 13); never just raise `--workers`.

## 4. Edge proxy

**Profile B** - `deploy/nginx/causalgate-public-demo.conf` (tested with real nginx by `scripts/test_nginx_proxy.sh`):
TLS 1.2/1.3 with HSTS, exact `server_name` (other Host/SNI dropped), per-client limits (demo-login 10/min, execute and
replay 6/min, benchmark runs 2/min, evidence 20/min, other API 20/s, 4 concurrent SSE streams), 1 MiB body limit,
`X-Forwarded-For` overwritten with the real client address, SSE without buffering, and `/docs`, `/redoc`,
`/openapi.json`, `/metrics`, `/mock-jira` and the `/mcp/` gateway return 404 at the edge. Start the backend with
`FORWARDED_ALLOW_IPS=<proxy address>`. Tune the limits to your traffic.

**Profile C** - `deploy/nginx/causalgate-private-operator.conf` is a template (syntax-checked, the SSO flow is **not
executed here**): oauth2-proxy via `auth_request` in front of every path, optional network allowlist, `/metrics` only
from the internal network. Never publish the bearer-token login without the authenticating proxy. Native OIDC login
(section 11) adds SSO and MFA inside CausalGate; keep the proxy in front anyway - the token login endpoint still exists.

**Several processes** - `deploy/nginx/causalgate-distributed.conf` adds the upstream layout for distributed control
(section 13): `least_conn` for the API and SSE, and consistent hashing on `Mcp-Session-Id` for `/mcp/`, because MCP
Streamable-HTTP sessions live in the memory of the replica that created them. Syntax-checked with real nginx.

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
python scripts/verify_release.py causalgate-enterprise-1.3.2-<sha>.zip   # before you deploy a release archive
```

## 10. CI

`.github/workflows/ci.yml` runs lint, types, the backend suite (also on PostgreSQL + Redis service containers), the attack
lab, the regression benchmark, the frontend builds, the browser suites and the container smoke test. It has not been run
on GitHub from this environment; every command in it was run locally.

## 11. Single sign-on (OIDC) and MFA

CausalGate implements the OpenID Connect authorization-code flow with PKCE (S256) for the Live plane.

```bash
CG_OIDC_ISSUER=https://idp.example.com/realms/corp      # discovery at /.well-known/openid-configuration; issuer must match
CG_OIDC_CLIENT_ID=causalgate
CG_OIDC_CLIENT_SECRET=...                               # confidential client (from your secret store)
CG_OIDC_REDIRECT_URI=https://causalgate.example.internal/api/auth/oidc/callback
CG_OIDC_USERNAME_CLAIM=preferred_username               # maps the IdP user to an existing CausalGate user
CG_APPROVALS_REQUIRE_MFA=true                           # approvals and governance decisions need an MFA session
```

- ID tokens are verified against the issuer's JWKS (asymmetric algorithms only; `none` and HS* are refused), with
  issuer, audience, `azp`, nonce and expiry checks (60 s leeway). An unknown `kid` triggers one JWKS refresh.
- **Roles never come from the IdP.** The user must already exist and be active in CausalGate; the IdP proves identity.
- MFA is read from `amr` (or `acr`, if configured). Users with roles in `CG_OIDC_REQUIRE_MFA_ROLES` (admin, approver,
  security analyst by default) cannot sign in without MFA.
- The callback hands the browser a one-time code (60 s) in the URL fragment, never a token; `next` paths are
  same-origin only. Tested against a mock IdP including wrong issuer/audience, expired, `alg=none`, HS256, nonce
  replay, unknown and foreign keys. **Not tested against a real IdP from this environment.**

## 12. Sessions and revocation

Every token has an id (`jti`). Sign-out revokes it on the server; "sign out everywhere" and operators revoke all of a
user's sessions, including tokens issued before the session registry existed (per-user cutoff with millisecond time).

```bash
causalgate auth sessions [--username USER]   # list recorded Live sessions
causalgate auth revoke <jti>                 # one session
causalgate auth revoke-user USER --reason "laptop lost"
causalgate auth prune                        # drop expired records
```

Other processes pick up revocations within `CG_REVOCATION_REFRESH_SECONDS` (default 2 s); the revoking process applies
them immediately. The dashboard has a Sessions panel (own sessions; all sessions for `sessions:manage`).

## 13. Distributed control (several API processes)

```bash
CG_DISTRIBUTED_CONTROL=true
CG_DATABASE_URL=postgresql+psycopg://...          # every enabled plane must be on PostgreSQL
CG_DEMO_DATABASE_URL=postgresql+psycopg://...     # if the demo plane is enabled
CG_CONTROL_REDIS_URL=redis://redis:6379/1         # notifications (recommended; polling fallback without it)
# identical CG_SESSION_SECRET / audit keys / checkpoint key on every process
```

- Scenario executions record their owner process and a heartbeat. Pause/step/cancel/approve sent to any process are
  forwarded to the owner over Redis pub/sub (3 s acknowledgement); an owner silent for 30 s is reported as lost (409).
- SSE streams work on any process; events are fanned out through Redis and read from PostgreSQL.
- Visitor quotas are counted in the database, so they hold across processes. The single-process lease is skipped.
- Sandboxes (scenario isolation) stay on per-run SQLite files local to the owning process.
- Verified with two real processes on PostgreSQL 16 + Redis 7 (control forwarding, SSE from the other process, owner
  loss). Not tested on a Kubernetes cluster.

## 14. Audit anchoring (external write-once copies)

```bash
CG_AUDIT_ANCHOR_DIR=/mnt/worm/causalgate-anchors   # files created O_EXCL, mode 0444 (use WORM/object-lock storage)
CG_AUDIT_ANCHOR_URL=https://anchors.example/ingest # optional HTTP sink, background delivery
CG_AUDIT_ANCHOR_INTERVAL_S=300                     # time-based checkpoint + anchor when the head advanced
causalgate audit anchor                            # checkpoint and export now
causalgate audit verify --anchors /mnt/worm/causalgate-anchors
```

Each anchor carries the chain head, sequence number, checkpoint signature and signing-key fingerprint. Verification
against anchors detects what the local chain alone cannot: truncation of the tail, deletion of anchored records,
rewrites of anchored history, missing checkpoints and a swapped signing key. Anything written after the last anchor
is still only as safe as the HMAC key; the interval bounds that window. The log is tamper-evident, not tamper-proof.

## 15. HSM-backed checkpoint signing (PKCS#11)

```bash
CG_CHECKPOINT_SIGNER=pkcs11
CG_PKCS11_MODULE_PATH=/usr/lib/softhsm/libsofthsm2.so   # or your HSM vendor's module
CG_PKCS11_TOKEN_LABEL=causalgate
CG_PKCS11_PIN=...                                       # from your secret store
causalgate keys pkcs11-generate                          # non-extractable Ed25519 key pair in the token
```

The private key never leaves the token; the public key is read from it for verification. Startup fails closed if the
module, token or key is missing. Requires the `hsm` extra (`python-pkcs11`). Tested with SoftHSM 2.6.1 only; a vendor
HSM must support CKM_EDDSA with Ed25519.

## 16. One deployment per tenant (silo provisioning)

CausalGate is not a multi-tenant SaaS. For several customers, run one isolated deployment each:

```bash
causalgate tenant provision acme --domain causalgate.example.com --out tenants/   # served at acme.causalgate.example.com
```

The bundle holds freshly generated keys in `secrets/` (files 0600, directory 0700), `create-secrets.sh` (creates the
Kubernetes Secrets from them), a namespaced manifest `k8s/tenant.yaml` derived from `k8s/causalgate.yaml` (own
namespace, host name, data volume), `db_url.template` for the tenant's own database, `compose.env` for single-host use
and `tenant.json`. The generated manifest passes strict schema validation (7 resources). Move the secrets into your
vault after creating them. Nothing is shared between tenants, so isolation does not depend on
application code - at the cost of one deployment per tenant.

## 17. OpenTelemetry

```bash
pip install 'causalgate-enterprise[otel]'          # included in the container image
CG_OTEL_ENDPOINT=http://otel-collector:4318         # OTLP/HTTP; tracing is off when unset
CG_OTEL_SERVICE_NAME=causalgate
```

HTTP requests become server spans and every policy decision is a span (tool, action, stage, detection codes, latency;
no arguments or payloads). Verified with an in-memory exporter in tests; not tested against a live collector here.

## 18. Hosted platforms (PaaS) and in-app rate limiting

Step-by-step paths (GitHub Pages, Vercel, Render, GHCR image): docs/DEPLOY_QUICKSTART.md. What makes the image
platform-ready:

- **`PORT`.** The container listens on `$PORT` when the platform assigns one (8000 otherwise); the health check follows.
- **In-app rate limiting.** `CG_RATE_LIMIT=auto` (default) turns on a per-client token-bucket limiter for public demos
  with the zones of `deploy/nginx/causalgate-public-demo.conf` (demo login 10/min burst 5, scenario execute/replay
  6/min burst 3, benchmark runs 2/min burst 1, evidence export 20/min, API 20/s burst 40); 429 responses carry
  `Retry-After`; `/health` and static files are never limited. `on` / `off` force it. It protects one process; with
  several processes put a shared edge in front. The client address is the socket peer unless you configure
  `CG_RATE_LIMIT_CLIENT_IP_HEADER` (a header your platform's edge always sets, e.g. `cf-connecting-ip` on Render) or
  `CG_RATE_LIMIT_PROXY_HOPS=N` (the N-th `X-Forwarded-For` entry from the right, i.e. the one your own proxy appended).
  Configure either only if every request passes through that edge, otherwise clients could choose their own address.
  Since 1.3.2 the value is parsed as an address: ports and brackets are dropped, IPv4-mapped IPv6 counts as the IPv4
  client, IPv6 clients share one bucket per /64, and a value that is not an address falls back to the socket peer.
  Each client may hold at most 4 open event streams (nginx: `limit_conn cg_streams 4`). The limiter is not flood
  protection: it refuses cheaply but still spends CPU per request, so a public demo also needs an edge that absorbs
  volumetric traffic (Cloudflare in front of Render does; or nginx / a WAF).
- **Response headers.** Every response carries nosniff, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a strict
  CSP, `Permissions-Policy` and `Cross-Origin-Opener-Policy: same-origin`; with `CG_ENV=production` also
  `Strict-Transport-Security` (browsers ignore it over plain HTTP; the nginx edge hides the app's copy and sends its own).
- **Keys as environment variables.** `causalgate keys generate --env` prints `CG_AUDIT_HMAC_KEY`, `CG_SESSION_SECRET` and
  `CG_CHECKPOINT_PRIVATE_KEY_B64` (the Ed25519 PEM as one base64 line). `--out DIR` writes them as 0600 files instead
  and never overwrites an existing key.

Verified by `scripts/test_container_profiles.sh` (hosted public demo on an assigned port with 429s per client and an
unforgeable client address; hosted operator with every key from the environment) and `tests/test_ratelimit.py`.

## 19. Preflight before every deployment (1.3.2)

Run the same configuration the server will see through the preflight. It reads `CG_*` variables (and `RENDER`,
`WEB_CONCURRENCY`, `FORWARDED_ALLOW_IPS`), judges them against a profile and deploys or contacts nothing:

```bash
causalgate preflight --profile public-demo        # or static | private-operator; --json for machines
```

Exit 0: no FAIL. Exit 1: at least one FAIL - do not deploy. Exit 2: unknown profile or unreadable settings.

| Check (id) | public-demo | private-operator |
|---|---|---|
| `env` must be production | FAIL | FAIL |
| `live-plane` | FAIL if enabled | WARN if disabled |
| `public-demo` | FAIL if off | FAIL if on |
| `cors` / `mcp-origin` contain `*` | FAIL | FAIL |
| `forwarded`: `FORWARDED_ALLOW_IPS=*` | FAIL | FAIL |
| `workers` > 1 without distributed control; `distributed-db` on SQLite | FAIL | FAIL |
| `rate-limit` off / `client-address` not configured / wrong header on Render | WARN | - |
| `session-secret`, `audit-key` (>= 32 bytes), `key-separation`, `checkpoint-key` | - | FAIL |
| `storage` ephemeral (Render, `/tmp`) | NOTE (demo resets) | FAIL |
| `anchoring`, `access` (no OIDC), `mfa`, `session-ttl`, `demo-mode` | - | WARN |

Windows: `.\scripts\preflight.ps1 -Profile public-demo` checks the prerequisites (Python 3.12+, Node 22+, npm, Git,
optional Docker, a free port) with install commands, then runs the same preflight. Linux/macOS: `bash scripts/preflight.sh
public-demo`.

Before tagging a release, `python scripts/release_preflight.py [--archive <zip>]` refuses version drift across the 14
places that declare it, uncommitted changes, a missing required file or release report, forbidden tracked files, and an
archive whose checksum, manifest, commit or version does not match.

## 20. Rollback

1.3.2 has no database migration, so rolling back to 1.3.1 is an image change: deploy the previous tag
(`causalgate-enterprise:1.3.1`, or the previous GHCR tag / Render deploy) on the same data. For a profile B demo on
Render, use "Rollback" on the previous deploy in the Render dashboard; the demo state resets anyway. For profile C take
a backup first (`causalgate db backup`), keep it until the new version has run for a while, and follow section 7 if a
later release adds a migration. A rollback re-opens the issues fixed in 1.3.2 (SSRF host forms, rate-limit evasion over
IPv6, missing HSTS on hosted platforms); prefer rolling forward.
