# Deployment guide

Every path below runs without paid services. Commands are given exactly. Where a path was **not executed** in the development environment, that is stated.

| Path | Verified in development environment? |
|---|---|
| Local (venv + npm) | **Yes**: tests, e2e, load test, benchmark all ran this way |
| Production mode with external keys (local) | **Yes**: init, token issuance, `/ready`, demo login refused (403) |
| `docker build` (real image) | **Yes, with substitute base images.** Docker Hub is blocked here, so the image was built with `--build-arg PYTHON_IMAGE/NODE_IMAGE` pointing at locally bootstrapped Ubuntu 24.04 + CPython 3.12 and Node 22 images (§2.1). The official base images were not pulled. |
| Running the image | **Yes**: `CG_ENV=production` with external keys against PostgreSQL 16 + Redis 7 (healthy, uid 10001, demo + live scenarios, gateway cache hit in Redis, audit chain verified). It refuses to start without keys. |
| `docker compose up` (default service) | **Yes** with `--no-build` on the locally built image: read-only root FS, `cap_drop: ALL`, `no-new-privileges`, healthy, scenarios run |
| `docker compose config` (all profiles) | **Yes**: valid |
| PostgreSQL 16 + pgvector | **Yes**: full test suite (`make test-postgres`) and the production container on a real server. The compose `postgres` profile image itself was not pulled. |
| Redis | **Yes**: integration test and production container against a real Redis 7 |
| Kubernetes manifest | **No**: manifest provided; not applied to a cluster |
| Vercel static demo | Built locally (`npm run build:static`) and served with the same rewrites/headers by `npm run preview:static` (3 browser tests). Not deployed to Vercel from here. |

## 0. Choosing a public deployment profile

| Profile | What the public sees | Settings | Risk |
|---|---|---|---|
| **A. Static showcase** (recommended for a public link) | The full dashboard and Scenario Center with recorded executions of all 19 scenarios; actions disabled | Vercel, `web/` (§5) | No backend, no secrets, nothing to attack |
| **B. Public interactive demo** | Anyone can pick a demo identity and run scenarios in the isolated demo workspace | `CG_LIVE_ENVIRONMENT_ENABLED=false`, demo enabled, production keys, rate limiting at the proxy | Demo workspace only. Live sessions, live virtual keys and live MCP traffic are refused (403). Executions are bounded (3 concurrent per plane, 500 retained). Add proxy rate limits against abuse. |
| **C. Internal deployment** | Operators use the live plane with operator-issued sessions; the demo workspace is optional | `CG_ENV=production`, `CG_DEMO_ENVIRONMENT_ENABLED=false` or keep it for training, SSO proxy | Standard production checklist (§3) |

The demo workspace is a separate control plane (own SQLite database, keys and MCP servers), and its tokens are rejected by the live plane. Anyone who signs in to the demo can act as any *demo* identity, including the demo admin, but only inside that synthetic workspace.

## 1. Local (recommended first run)

Requirements: Python 3.12, Node 22, `uv` or `pip`.

```bash
git clone <your-fork> causalgate-enterprise && cd causalgate-enterprise
make setup      # .venv with pinned deps, npm ci, migrate + seed (prints 3 demo virtual keys once)
make build      # builds web/dist; the API serves it
make dev        # http://127.0.0.1:8000
```

Without `make`:

```bash
python3.12 -m venv .venv && .venv/bin/pip install -e ".[dev,charts]"
(cd web && npm ci && npm run build)
.venv/bin/causalgate init
CG_WEB_DIST=web/dist .venv/bin/causalgate serve --host 127.0.0.1 --port 8000
```

`requirements.lock` holds the exact versions used for the measured results (`pip install -r requirements.lock`).

Useful CLI commands:

```bash
.venv/bin/causalgate resolve "My headphones arrived damaged, order ORD-5001" --user alex.agent
.venv/bin/causalgate attack-lab
.venv/bin/causalgate bench --no-judge
.venv/bin/causalgate audit verify
.venv/bin/causalgate mcp-stdio          # helpdesk MCP server over stdio for desktop MCP clients (unprotected upstream)
```

Connect an MCP client to the **protected** gateway at `http://127.0.0.1:8000/mcp/` with `Authorization: Bearer <session token>` (from the dashboard, or `causalgate auth issue-token alex.agent`).

Point an OpenAI-compatible SDK at the gateway:

```python
from openai import OpenAI
client = OpenAI(base_url="http://127.0.0.1:8000/v1", api_key="cgk_...")   # a virtual key printed by `causalgate init`
client.chat.completions.create(model="auto", messages=[{"role": "user", "content": "Summarize our refund policy"}])
```

## 2. Docker Compose

```bash
docker compose up --build                       # app + SQLite volume on :8000
docker compose --profile postgres up --build    # adds pgvector/pg16 and a second app instance on :8001 using it
docker compose --profile redis up --build       # adds Redis; set CG_REDIS_URL=redis://redis:6379/0 on the app
docker compose --profile ollama up --build      # adds Ollama on :11434
```

The app container runs as UID 10001 with a read-only root filesystem, `no-new-privileges` and all capabilities dropped. Data lives in the `cg-data` volume.

### 2.1 Building without Docker Hub (air-gapped or mirror-only hosts)

The Dockerfile takes its base images as build arguments; the defaults are the official `node:22-bookworm-slim` and `python:3.12-slim-bookworm`. Where those cannot be pulled:

```bash
sudo make docker-local-base      # debootstrap Ubuntu 24.04 + CPython 3.12 (from the Ubuntu archive) and copy the host Node 22,
                                 # then: docker build --build-arg NODE_IMAGE=cg-local/node:22-noble \
                                 #                     --build-arg PYTHON_IMAGE=cg-local/ubuntu-python:3.12-noble ...
```

Behind a TLS-intercepting proxy, pass its CA as a BuildKit secret. It is mounted only for the download steps and never written to a layer:

```bash
BUILD_CA=/path/to/proxy-ca.pem make docker-local-base
# equivalent: docker build --network host --build-arg HTTPS_PROXY=$HTTPS_PROXY --secret id=build_ca,src=/path/to/proxy-ca.pem ...
```

The Python dependencies are installed with `-c requirements.lock`, so the image uses the exact pinned versions.

**Using Ollama for real models (and benchmark baseline C):** the profile starts Ollama but does not switch the app to it. Pull a model and enable the provider:

```bash
docker compose exec ollama ollama pull llama3.2:3b
# then on the app service: CG_OLLAMA_ENABLED=true and CG_OLLAMA_BASE_URL=http://ollama:11434
docker compose run --rm causalgate causalgate bench        # baseline C executes only if the model responds
```

If Ollama is unreachable, baseline C is reported as **NOT EXECUTED**; no numbers are invented.

## 3. Production settings

The process refuses to start in `CG_ENV=production` unless all three keys are supplied explicitly.

```bash
openssl genpkey -algorithm ed25519 -out ed25519.pem     # checkpoint signing key (PKCS#8 PEM)
openssl rand -base64 32 > hmac.key                      # audit HMAC key
export CG_ENV=production CG_DEMO_MODE=false \
       CG_AUDIT_HMAC_KEY_FILE=$PWD/hmac.key \
       CG_CHECKPOINT_PRIVATE_KEY_FILE=$PWD/ed25519.pem \
       CG_SESSION_SECRET="$(openssl rand -hex 32)" \
       CG_MCP_ALLOWED_ORIGINS='["https://causalgate.example.com"]' \
       CG_MCP_ALLOWED_HOSTS='["causalgate.example.com"]' \
       CG_CORS_ORIGINS='["https://causalgate.example.com"]'
causalgate init && causalgate serve --host 0.0.0.0 --port 8000
causalgate auth issue-token priya.approver --ttl-minutes 60   # operator-issued session (demo login is disabled)
```

`causalgate init` also seeds the synthetic demo dataset. For a real deployment, remove or replace the seeded users and knowledge base. There is no built-in SSO; put an authenticating reverse proxy in front, or extend `auth.py` (see LIMITATIONS).

**Environments.** `CG_LIVE_ENVIRONMENT_ENABLED` (default `true`) and `CG_DEMO_ENVIRONMENT_ENABLED` (default: follows `CG_DEMO_MODE`) select the planes. At least one must be on. A credential for a disabled plane is refused, never re-routed. Live scenario runs additionally need `CG_LIVE_SCENARIOS_ENABLED=true` (default) and the `scenarios:run_live` permission. Engine limits: `CG_SCENARIO_TIMEOUT_S` (90), `CG_SCENARIO_MAX_CONCURRENT` (3), `CG_SCENARIO_SANDBOX_RETENTION` (30), `CG_SCENARIO_MAX_EVENTS` (2000), `CG_SCENARIO_EXECUTION_RETENTION` (0 = keep all on live; the demo workspace keeps 500).

```bash
causalgate auth issue-token sam.security --env live --ttl-minutes 60   # live operator session (paste into Login → Live)
```

Production checklist: externalized keys · demo mode off · Origin/Host allowlists · TLS at the ingress · Postgres with backups · signed checkpoints exported to write-once storage · per-tool egress allowlists · `CG_SSRF_RESOLVE_DNS=true` with an egress proxy · approver role assignments reviewed.

## 4. Kubernetes

`k8s/causalgate.yaml` defines a namespace, ConfigMap (production, demo off), PVC, Deployment (non-root, read-only root, seccomp `RuntimeDefault`, probes), Service and NetworkPolicy. Create the secrets first; nothing secret is committed:

```bash
kubectl create namespace causalgate
kubectl -n causalgate create secret generic causalgate-session --from-literal=secret="$(openssl rand -hex 32)"
kubectl -n causalgate create secret generic causalgate-audit-hmac --from-file=hmac.key=./hmac.key
kubectl -n causalgate create secret generic causalgate-checkpoint-key --from-file=ed25519.pem=./ed25519.pem
# build and push the image to your registry, then edit `image:` in the manifest
kubectl apply -f k8s/causalgate.yaml
```

The manifest uses one replica because SQLite is single-writer. For more replicas, set `CG_DATABASE_URL` to PostgreSQL and `CG_REDIS_URL` for a shared cache.

## 5. Vercel static demo (free, no backend, no secrets)

```bash
make static-demo        # records 328 API responses from a seeded run (incl. one real execution of each of the 19
                        # scenarios, a replay and a benchmark run), then builds web/dist with VITE_STATIC_DEMO=true
(cd web && npm run preview:static)   # serve dist exactly like vercel.json (rewrites + headers) on :4180
```

Deploy `web/` as a Vercel project (framework preset "Other", root directory `web`). `web/vercel.json` sets `buildCommand: npm run build:static`, `outputDirectory: dist`, the SPA rewrite and security headers (CSP, HSTS, `X-Frame-Options: DENY`, `nosniff`, referrer and permissions policies, immutable caching for hashed assets). The site shows a banner explaining that every view is recorded data and actions are disabled.

**Frontend on Vercel with a live backend:** build with `VITE_API_BASE_URL=https://<your-backend>` (without `VITE_STATIC_DEMO`) and add the Vercel origin to `CG_CORS_ORIGINS` and `CG_MCP_ALLOWED_ORIGINS` on the backend.

## 6. Hosting the backend at low or no cost

Any host that runs a container with a persistent volume works (a small VM, a container platform with a free or hobby tier, or a home server behind a tunnel). Free tiers change often and may sleep idle containers or wipe ephemeral disks; check the provider's current terms. SQLite needs a **persistent volume**, otherwise the audit chain and data are lost on restart. For a public URL use profile A or B (§0): never expose the live plane with demo identities. The demo identity picker only ever issues demo-workspace sessions, which the live plane rejects.

## 7. CI

`.github/workflows/ci.yml`: backend (ruff, mypy, pytest with coverage, pip-audit, attack lab, benchmark with `--no-judge`), postgres-redis (the full suite against `pgvector/pgvector:pg16` and `redis:7` service containers), frontend (typecheck, build, static build, npm audit), e2e (Playwright on the backend, then on the static build), docker (image build, health, and a scenario execution inside the container). The workflow has not been run on GitHub from this environment; every individual command in it was run locally.

## 8. Verifying a deployment

```bash
curl -s http://HOST:8000/health          # liveness
curl -s http://HOST:8000/ready           # database reachable
causalgate attack-lab                    # expected: all scenarios pass in your environment
causalgate audit verify                  # chain and checkpoints intact
```
