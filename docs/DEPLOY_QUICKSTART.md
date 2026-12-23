# Deploy quickstart (v1.3.2)

The shortest path from this repository to something people can open. Pick by what you want to show:

| Goal | Path | Cost | Section |
|---|---|---|---|
| Portfolio link that always works, plus the GovernBench leaderboard | GitHub Pages (static showcase) | free for public repositories | 2 |
| Same, on a custom domain with security headers | Vercel (static showcase) | free Hobby plan (non-commercial) | 3 |
| Visitors run scenarios, the playground and benchmarks live | Render free web service (public demo) | free; sleeps when idle | 4 |
| Your own server | Docker image from GHCR or `docker compose` + the nginx edge | your server | 5 |
| A private team deployment with the Live plane | docs/DEPLOYMENT.md profile C | your infrastructure | 6 |

The static showcase replays recorded data; nothing executes. The public demo executes everything in isolated per-visitor
sandboxes with the Live plane switched off. Never put the Live plane on a public host.

Free-tier terms change often; the notes below were checked on 2026-12-21 (sources in section 8).

**Recommended order:** section 1 (GitHub), section 2 (Pages, profile A) and check it; then section 4 (Render, profile
B) and check it with DEPLOYMENT_CHECKLIST.md; Vercel (section 3) only if you want a custom domain; profile C
separately and privately (section 6). Multi-tenant SaaS is not supported.

## 0. Check your machine and the archive (nothing is installed or changed)

Windows PowerShell:

```powershell
Expand-Archive .\causalgate-enterprise-1.3.2-<commit>.zip -DestinationPath .
Move-Item .\causalgate-enterprise-1.3.2-<commit>.zip.sha256 .   # keep the .sha256 next to the .zip
python .\causalgate-enterprise\scripts\verify_release.py .\causalgate-enterprise-1.3.2-<commit>.zip   # RESULT: VERIFIED
cd causalgate-enterprise
powershell -ExecutionPolicy Bypass -File .\scripts\preflight.ps1      # OK / MISS per tool, with winget install commands
```

Linux/macOS:

```bash
python3 scripts/verify_release.py ../causalgate-enterprise-1.3.2-<commit>.zip   # from the extracted folder; RESULT: VERIFIED
bash scripts/preflight.sh                                                       # RESULT: READY
```

`preflight.ps1` was written for this release but not executed on Windows here (no Windows host); its Linux twin was.

## 1. Publish the repository on GitHub

Windows PowerShell and Linux/macOS use the same Git commands (install Git first if `preflight` reported `MISS Git`):

```bash
git init -b main
git add -A
git commit -m "CausalGate Enterprise 1.3.2"             # .gitignore keeps RELEASE_MANIFEST.json out
git remote add origin https://github.com/<you>/causalgate-enterprise.git      # create the empty repo on GitHub first
git push -u origin main
git tag v1.3.2
git push origin v1.3.2                                  # starts the release workflow
```

Before tagging, `python scripts/release_preflight.py` should end with `RESULT: READY TO RELEASE` (it refuses version
drift, uncommitted changes and forbidden files).

**Push protection.** GitHub blocks pushes that contain strings looking like provider secrets. The frozen held-out set
`evals/datasets/causalgate-heldout-v2.jsonl` contains one synthetic Stripe-format test value (it tests the secret
detector, and the file is frozen by a SHA-256 manifest, so it must not be edited). If the push is blocked, open the
link in the error, choose **"It's used in tests"**, and push again. All other synthetic tokens in the repository use
formats GitHub does not flag (see docs/reports/supply-chain/README.md).

**Repository settings after the first push:**

1. *Settings -> Pages -> Source: GitHub Actions* (section 2).
2. *Settings -> Code security:* enable private vulnerability reporting (SECURITY.md points reporters there), Dependabot
   alerts, and secret scanning. CodeQL runs from `.github/workflows/codeql.yml`.
3. After the first release: *Packages -> causalgate-enterprise -> Package settings -> Change visibility -> Public*, so
   the container image can be pulled without credentials.
4. Replace `ghcr.io/your-org/` in `k8s/*.yaml` with `ghcr.io/<you>/` if you deploy those manifests.

What runs on GitHub: `ci` (tests on SQLite and PostgreSQL + Redis, browser suites, container profiles, fuzzing, SAST,
image scan, kind deploy, Windows script, GovernBench verification), `codeql`, `pages`, `release` (on tags) and
`governbench-submission` (on pull requests under `evals/submissions/`). The workflow files pass actionlint and
shellcheck; the jobs themselves have not run on GitHub from this environment.

## 2. GitHub Pages: static showcase and leaderboard (free)

After *Settings -> Pages -> Source: GitHub Actions*, every push to `main` that touches `web/` or the leaderboard
publishes:

- `https://<you>.github.io/causalgate-enterprise/` - the dashboard with recorded data (Evaluation Explorer included)
- `https://<you>.github.io/causalgate-enterprise/governbench/` - the standalone GovernBench leaderboard

Locally, exactly as the workflow does it:

```bash
cd web && npm ci && CG_BASE_PATH=/causalgate-enterprise/ bash scripts/build-pages.sh
npx playwright test -c playwright.pages.config.ts      # serves dist the way Pages does and checks it (3 tests)
```

Limitation: Pages cannot send response headers, so the Content-Security-Policy is delivered as a `<meta>` tag (without
`frame-ancestors`, which only works as a header). Use Vercel if you need the full header set.

## 3. Vercel: static showcase with security headers

New Project -> import the repository -> **Root Directory: `web`**. `web/vercel.json` sets the build command
(`npm run build:static`), the SPA rewrite and the security headers (CSP, HSTS, frame denial, no referrer). Nothing else
to configure. Tested locally with `web/scripts/serve-static.mjs`, which applies the same rewrite and headers.

## 4. Render: the public interactive demo (free)

Render dashboard -> **New -> Blueprint** -> select the repository. `render.yaml` defines one Docker web service on the
free plan with the public-demo profile:

- `CG_ENV=production`, `CG_PUBLIC_DEMO=true`, `CG_LIVE_ENVIRONMENT_ENABLED=false`, `CG_DEMO_MODE=true`;
- in-app rate limiting with the same zones as the nginx edge (login 10/min, scenario runs 6/min, benchmark runs 2/min,
  API 20/s per client), keyed on Cloudflare's `CF-Connecting-IP` (Render sits behind Cloudflare);
- the container listens on the `PORT` Render assigns; `/health` is the health check.

No keys are needed for this profile: the Demo plane generates its own on first start. Before creating the service,
check the same settings locally (Windows: set them with `$env:CG_ENV="production"` etc.):

```bash
CG_ENV=production CG_PUBLIC_DEMO=true CG_LIVE_ENVIRONMENT_ENABLED=false CG_DEMO_MODE=true \
  CG_RATE_LIMIT_CLIENT_IP_HEADER=cf-connecting-ip CG_CORS_ORIGINS='[]' RENDER=true \
  .venv/bin/causalgate preflight --profile public-demo        # expected: RESULT: READY (0 fail, 0 warn)
``` Render's free instances have no
persistent disk and sleep after about 15 minutes without traffic (the first request then waits roughly a minute while
it wakes); the demo resets on each restart, which suits a public demo.

Measured with the same image locally: ready 2.5 s after start; 142 MiB idle and 156 MiB after two full scenario runs
(free instances have 512 MB). Not deployed to Render from this environment.

## 5. Docker on your own server

The `release` workflow publishes `ghcr.io/<you>/causalgate-enterprise:1.3.2` with an SBOM and a signed provenance
attestation (`gh attestation verify oci://ghcr.io/<you>/causalgate-enterprise:1.3.2 -R <you>/causalgate-enterprise`).

```bash
# public demo behind the tested nginx edge (TLS + rate limits): deploy/nginx/causalgate-public-demo.conf
docker compose --profile public-demo up -d causalgate-public-demo

# or plain docker, with a host that assigns PORT and fronts TLS itself
docker run -d -p 8080:8080 -e PORT=8080 -e CG_ENV=production -e CG_PUBLIC_DEMO=true \
  -e CG_LIVE_ENVIRONMENT_ENABLED=false -e CG_DEMO_MODE=true --read-only --tmpfs /tmp --cap-drop ALL \
  -v cgdata:/data ghcr.io/<you>/causalgate-enterprise:1.3.2
```

Behind a proxy you control, set `CG_RATE_LIMIT_PROXY_HOPS=1` if it overwrites `X-Forwarded-For` (the bundled nginx
config does), or `CG_RATE_LIMIT_CLIENT_IP_HEADER` if it sets a dedicated client-address header. Leave both unset when
clients connect directly.

## 6. Private operator deployment (Live plane)

Follow docs/DEPLOYMENT.md (profile C) and docs/DEPLOYMENT_CHECKLIST.md. Keys:

```bash
causalgate keys generate --out ./keys      # files, mode 0600: audit HMAC key, session secret, Ed25519 checkpoint key
causalgate keys generate --env             # or CG_* variables for a platform's secret settings (keep the output secret)
```

`CG_CHECKPOINT_PRIVATE_KEY_B64` carries the checkpoint key as one base64 line for hosts that only offer environment
variables. Keep the token login behind an authenticating proxy, or use OIDC (DEPLOYMENT.md section 11).

## 7. After deploying: five checks

```bash
curl -s https://<host>/health                                            # {"status":"ok","version":"1.3.2",...}
curl -s -o /dev/null -w '%{http_code}\n' https://<host>/docs             # 404 in production
curl -s -X POST https://<host>/api/auth/demo-login -H 'content-type: application/json' \
     -d '{"username":"admin"}' -o /dev/null -w '%{http_code}\n'          # 403: no admin identity on a public demo
for i in $(seq 8); do curl -s -o /dev/null -w '%{http_code} ' -X POST https://<host>/api/auth/demo-login \
     -H 'content-type: application/json' -d '{"username":"sam.security"}'; done; echo   # ends in 429
```

Then open the site, sign in as a visitor, run "MCP rug pull" in the Scenario Center and confirm the verdict CONTAINED.
DEPLOYMENT_CHECKLIST.md lists every check with its expected result.

**Rollback:** Render - "Rollback" on the previous deploy; Pages - re-run the `pages` workflow on the previous commit;
Docker - start the previous image tag. 1.3.2 has no database migration (DEPLOYMENT section 20).

## 8. Sources for the hosting notes (checked 2026-12-21)

- Render Blueprint fields (`runtime: docker`, `plan: free`, `healthCheckPath`, `envVars`, `autoDeployTrigger`):
  https://render.com/docs/blueprint-spec
- Render free tier (750 instance hours, sleep after inactivity, 5 GB bandwidth since April 2026) and Hugging Face Docker
  Spaces becoming a paid feature (July 2026): https://snapdeploy.dev/blog/free-cloud-deployment-platforms-2026-comparison
- Render free instances sleep after 15 minutes without traffic and wake in about a minute:
  https://xcloud.host/best-free-docker-hosting/index.md
- Render behind Cloudflare, `X-Forwarded-For` appended rather than replaced:
  https://feedback.render.com/features/p/send-the-correct-xforwardedfor
- GitHub push protection for users is on by default for public repositories:
  https://docs.github.com/en/enterprise-cloud@latest/code-security/concepts/secret-security/push-protection
