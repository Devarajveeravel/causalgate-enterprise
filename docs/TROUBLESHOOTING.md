# Troubleshooting (v1.3.2)

Start with the read-only checks; they explain most problems before you start anything:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\preflight.ps1                     # Windows: prerequisites
powershell -ExecutionPolicy Bypass -File .\scripts\preflight.ps1 -Profile public-demo
```
```bash
bash scripts/preflight.sh                      # Linux/macOS: prerequisites
.venv/bin/causalgate preflight --profile public-demo     # or static | private-operator
```

Messages below are quoted from the code. Each entry: what you see, why, what to do.

## Installing and starting locally

| You see | Why | Do this |
|---|---|---|
| `Python 3.12+ was not found` (dev.ps1) / `MISS Python` (preflight) | Python missing or older than 3.12 | Windows: `winget install Python.Python.3.12`, open a new terminal. Linux: your package manager or python.org |
| `MISS Node.js` / `npm` not recognised | Node.js 22+ missing (only needed to build the dashboard) | `winget install OpenJS.NodeJS.LTS`, or start with `-SkipFrontend` / `--skip-frontend` |
| `running scripts is disabled on this system` | PowerShell execution policy | run with `powershell -ExecutionPolicy Bypass -File .\scripts\dev.ps1` (affects that process only) |
| `another CausalGate API process already serves <data dir>` | a second server (or worker) on the same data directory; SQLite has one writer | stop the other process, or use another `CG_DATA_DIR`; for several processes see DEPLOYMENT section 13 |
| `address already in use` / `WARN Port` | port 8000 is taken | `.\scripts\dev.ps1 -Port 8010` or `bash scripts/dev.sh --port 8010` |
| `generated development audit HMAC key ... do not use in production` (warning) | development mode creates throwaway keys | expected locally; production refuses to start without explicit keys |
| dashboard shows a blank page on `http://127.0.0.1:8000` | `web/dist` was not built | rerun the quick start without `-SkipFrontend`, or `cd web; npm ci; npm run build` |

## Configuration refused at startup (production)

| You see | Why | Do this |
|---|---|---|
| `<label> key must be provided explicitly in production` | `CG_ENV=production` never generates keys | `causalgate keys generate --env` and put the three values in your platform's secret settings, or `--out DIR` for files |
| `<label> key is a placeholder or has too little variety` / `at least 32 random bytes are required` | a weak or example secret | generate real ones with `causalgate keys generate` |
| `the session secret must differ from the audit HMAC key` | the same value used twice | use two independent keys |
| `CG_CHECKPOINT_PRIVATE_KEY_B64 is not a base64-encoded PEM private key` / `checkpoint key must be an Ed25519 private key` | wrong value or key type | regenerate with `causalgate keys generate --env` |
| `CG_PUBLIC_DEMO=true needs the demo environment on and CG_LIVE_ENVIRONMENT_ENABLED=false` | a public demo must not expose a Live plane | set `CG_LIVE_ENVIRONMENT_ENABLED=false` (the Render blueprint already does) |
| `CG_DISTRIBUTED_CONTROL=true: ...` | distributed control needs PostgreSQL for every enabled plane | set `CG_DATABASE_URL` / `CG_DEMO_DATABASE_URL` to PostgreSQL, or turn it off |
| `invalid OIDC configuration: ...` | issuer, client or redirect URI missing or not HTTPS | see DEPLOYMENT section 11 |

## Database and Redis

| You see | Why | Do this |
|---|---|---|
| `connection refused` to PostgreSQL | server not running or wrong URL | the URL form is `postgresql+psycopg://user:password@host:5432/dbname`; check with `psql` |
| `extension "vector" is not available` | pgvector not installed in PostgreSQL | install pgvector (the compose `postgres` profile uses an image that has it) |
| Redis errors in the log, but requests still work | the cache fails open by design | fix `CG_REDIS_URL`; nothing is lost while Redis is down |

## Browser, CORS and the public demo

| You see | Why | Do this |
|---|---|---|
| browser console: `blocked by CORS policy` | the dashboard is served from another origin than the API | add that exact origin to `CG_CORS_ORIGINS` (never `*`); same-origin deployments need none |
| `403 ... read-only public demo` | visitors cannot change the shared workspace | expected; visitors run scenarios in their own sandboxes |
| `403` for the `admin` demo identity on a public demo | administrators are never offered to visitors | expected |
| `429 RATE_LIMITED` with `Retry-After` | per-client rate limit (in-app or nginx) | wait the indicated seconds; if every visitor is limited together, the client address is wrong: set `CG_RATE_LIMIT_CLIENT_IP_HEADER=cf-connecting-ip` on Render, `CG_RATE_LIMIT_PROXY_HOPS=1` behind your nginx |
| `429 ... at most 4 open event streams per client` | too many open tabs streaming at once | close tabs; the limit matches nginx |
| `409 OWNER_LOST` | the process running that execution is gone (distributed mode) | start the scenario again |
| first request after a while takes about a minute (Render free) | the free instance slept | expected on the free plan; the demo state resets after a sleep |

## Static showcase (GitHub Pages / Vercel)

| You see | Why | Do this |
|---|---|---|
| assets 404 under `https://<you>.github.io/<repo>/` | built without the base path | build with `CG_BASE_PATH=/<repo>/ bash web/scripts/build-pages.sh`; the Pages workflow does this |
| deep link reload shows a GitHub 404 page | `404.html` missing | `build-pages.sh` copies `index.html` to `404.html`; rebuild |
| `FAIL frontend-secrets` from `causalgate preflight --profile static` | a secret-looking `VITE_*` variable would be compiled into public JavaScript | remove it; the static build needs no secrets |

## Docker

| You see | Why | Do this |
|---|---|---|
| `pull access denied` / timeout pulling base images | Docker Hub unreachable | `make docker-local-base` builds equivalent local bases (DEPLOYMENT section 2.1) |
| container exits immediately in production | missing keys (see above) | `docker logs <name>` shows which key |
| healthcheck unhealthy on a platform | the platform assigns `PORT` | the image listens on `$PORT` (default 8000); do not override the command |

## Release checks

| You see | Why | Do this |
|---|---|---|
| `RESULT: NOT READY` from `scripts/release_preflight.py` | version drift, uncommitted changes, a missing required file or report, a forbidden tracked file, or an archive that does not match | fix what the `[FAIL]` lines name; never release with `--allow-dirty` |
| `verify_release.py` fails on a downloaded archive | the file changed in transit or the `.sha256` is not next to it | re-download both files into the same folder |
