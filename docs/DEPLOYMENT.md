# Deployment guide

Every path below runs without paid services. Commands are given exactly. Where a path was **not executed** in the development environment, that is stated.

| Path | Verified in development environment? |
|---|---|
| Local (venv + npm) | **Yes**: tests, e2e, load test, benchmark all ran this way |
| Production mode with external keys (local) | **Yes**: init, token issuance, `/ready`, demo login refused (403) |
| Container stages (`scripts/verify_container_stages.sh`) | **Yes**: clean `npm ci` build, non-editable wheel install with migrations, runtime as an unprivileged user with read-only app dir, HEALTHCHECK command, `/ready`, SPA, a ResolveOps run |
| `docker compose config` (all profiles) | **Yes**: valid |
| `docker build` / `docker compose up` | **No**: Docker Hub was blocked by the sandbox network proxy, so base images could not be pulled. Run it where the registry is reachable. |
| PostgreSQL + pgvector profile | **No**: migrations and the compose profile exist; not executed |
| Kubernetes manifest | **No**: manifest provided; not applied to a cluster |
| Vercel static demo | Built locally (`npm run build:static`); not deployed to Vercel from here |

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
make static-demo        # records 44 API responses from a seeded run, then builds web/dist with VITE_STATIC_DEMO=true
```

Deploy `web/` as a Vercel project. `web/vercel.json` sets `buildCommand: npm run build:static`, `outputDirectory: dist`, SPA rewrites and security headers. The site shows a banner explaining that every view is recorded data and actions are disabled.

**Frontend on Vercel with a live backend:** build with `VITE_API_BASE_URL=https://<your-backend>` (without `VITE_STATIC_DEMO`) and add the Vercel origin to `CG_CORS_ORIGINS` and `CG_MCP_ALLOWED_ORIGINS` on the backend.

## 6. Hosting the backend at low or no cost

Any host that runs a container with a persistent volume works (a small VM, a container platform with a free or hobby tier, or a home server behind a tunnel). Free tiers change often and may sleep idle containers or wipe ephemeral disks; check the provider's current terms. SQLite needs a **persistent volume**, otherwise the audit chain and data are lost on restart. Do not run with `CG_DEMO_MODE=true` on a public URL: anyone could sign in as any identity.

## 7. CI

`.github/workflows/ci.yml`: backend (ruff, mypy, pytest with coverage, pip-audit, attack lab, benchmark with `--no-judge`), frontend (typecheck, build, static build, npm audit), e2e (Playwright), docker (image build). The workflow has not been run on GitHub from this environment; every individual command in it was run locally.

## 8. Verifying a deployment

```bash
curl -s http://HOST:8000/health          # liveness
curl -s http://HOST:8000/ready           # database reachable
causalgate attack-lab                    # expected: all scenarios pass in your environment
causalgate audit verify                  # chain and checkpoints intact
```
