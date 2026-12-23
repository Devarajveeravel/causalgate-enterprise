# Deployment checklist (v1.3.2)

Tick every item for the profile you deploy, in order. An unticked item is a reason not to go live. Each check states the
expected result. Commands: Windows PowerShell first, then Linux/macOS. Details: DEPLOY_QUICKSTART.md (steps),
DEPLOYMENT.md (reference), TROUBLESHOOTING.md (when a check fails).

Recommended order: **A** (GitHub Pages) -> verify -> **B** (Render) -> verify -> optional Vercel -> **C** separately and
privately. **D is not supported.**

## 0. Every profile, before anything else

- [ ] The archive verifies. Put the `.zip` and its `.sha256` in one folder, then:
      `python scripts/verify_release.py causalgate-enterprise-1.3.2-<commit>.zip`
      Expected: nine `[PASS]` lines and `RESULT: VERIFIED`.
- [ ] Prerequisites present:
      `powershell -ExecutionPolicy Bypass -File .\scripts\preflight.ps1` / `bash scripts/preflight.sh`
      Expected: `OK` for Python, Node.js, npm, Git (Docker is optional) and `RESULT: READY`.
- [ ] You read LIMITATIONS.md (including the measured shortcomings and what was not executed).
- [ ] No `.env`, key, database or `data/` directory in the repository: `git status --ignored` shows them only as ignored.

## A. Static showcase (GitHub Pages, or Vercel)

- [ ] `causalgate preflight --profile static` (with `CG_BASE_PATH=/<repo>/` set for Pages).
      Expected: `PASS base-path`, `PASS frontend-secrets`, `RESULT: READY`.
- [ ] GitHub: Settings -> Pages -> Source: **GitHub Actions**; the `pages` workflow run is green.
- [ ] `https://<you>.github.io/<repo>/` loads; the "recorded demo" banner is visible; action buttons are disabled with
      the tooltip "Requires a live backend".
- [ ] A deep link (`.../<repo>/scenarios`) survives a browser refresh (HTTP 200 page, not GitHub's 404).
- [ ] `https://<you>.github.io/<repo>/governbench/` shows the leaderboard (15 rows).
- [ ] Vercel instead: Root Directory `web`; response headers include `Content-Security-Policy` and
      `Strict-Transport-Security` (browser dev tools -> Network -> document).

## B. Public interactive demo (Render, or Docker + nginx)

Configuration
- [ ] `causalgate preflight --profile public-demo` with exactly the variables you will deploy (Render: copy them from
      `render.yaml`, plus `RENDER=true`). Expected: no `FAIL`; `PASS live-plane`, `PASS public-demo`,
      `PASS rate-limit ... cf-connecting-ip` (Render) or `CG_RATE_LIMIT_PROXY_HOPS=1` (your nginx); `NOTE storage` on
      Render; `RESULT: READY`.
- [ ] `CG_LIVE_ENVIRONMENT_ENABLED=false` (the server refuses to start otherwise; keep it that way).
- [ ] `CG_CORS_ORIGINS` empty (same origin) or the exact frontend origin; never `*`.
- [ ] One instance / one process (Render free plan: one instance; Docker: never `--workers`).

Edge
- [ ] Render: TLS and Cloudflare are provided; nothing to configure. Your own server: nginx from
      `deploy/nginx/causalgate-public-demo.conf` with your host name and certificate; `bash scripts/test_nginx_proxy.sh`
      passes (22 checks) against your adapted configuration.
- [ ] Container not reachable directly (Docker: published on 127.0.0.1 or a private network only).
- [ ] Container runs read-only, `/tmp` tmpfs, all capabilities dropped, `no-new-privileges` (compose and k8s do this).
- [ ] Outbound traffic blocked where you control it (k8s `public-demo.yaml` deny-all, or a host firewall); the demo needs none.

Checks after the first deploy (replace `<host>`)
- [ ] `curl -s https://<host>/health` -> `{"status":"ok","version":"1.3.2",...}`.
- [ ] `curl -sI https://<host>/health` -> contains `strict-transport-security`, `permissions-policy`,
      `content-security-policy`, `x-frame-options: DENY`.
- [ ] `curl -s -o /dev/null -w '%{http_code}' https://<host>/docs` -> `404`; same for `/metrics`, `/openapi.json`,
      `/mock-jira/`; `/mcp/` -> `403` or `404`.
- [ ] Demo login as `admin`: `curl -s -o /dev/null -w '%{http_code}' -X POST https://<host>/api/auth/demo-login
      -H 'content-type: application/json' -d '{"username":"admin"}'` -> `403`.
- [ ] Eight visitor logins in a row from one machine end in `429` (burst 6).
- [ ] In the browser: sign in as a visitor, run "MCP tool rug pull" -> verdict **CONTAINED**; a second browser profile
      does not see the first one's run.
- [ ] Render free plan understood: the service sleeps after about 15 minutes idle, the first request then takes about
      a minute, and all demo state resets (no persistent disk).

## C. Private operator deployment (separate, private)

Secrets
- [ ] `causalgate keys generate --out <dir>` (files, mode 0600) or `--env` (for a secret store); never commit them.
- [ ] `causalgate preflight --profile private-operator` -> no `FAIL`. Expected `WARN`s you must answer: `anchoring`
      (set `CG_AUDIT_ANCHOR_DIR`/`_URL`), `access` (keep the authenticating proxy, or OIDC), `mfa`, `session-ttl`.
- [ ] Session TTL short (`CG_SESSION_TTL_MINUTES`); on-call knows `causalgate auth revoke-user` and that rotating
      `CG_SESSION_SECRET` revokes everything.

Access
- [ ] Authenticating proxy in front of every path; the service is not reachable without it; private network or VPN only.
- [ ] Native OIDC (optional) with `CG_APPROVALS_REQUIRE_MFA=true`, tested against **your** IdP (only a mock IdP was
      tested here).
- [ ] Demo mode off unless a training workspace is intended; seeded synthetic users and documents replaced.
- [ ] `CG_LIVE_SCENARIOS_ENABLED=false` unless operators need read-only live scenarios.

Data
- [ ] PostgreSQL (recommended) or SQLite on a persistent volume (`preflight` FAILs ephemeral storage for this profile).
- [ ] Backups scheduled (`causalgate db backup`), stored off-host, encrypted; a restore was tested and
      `causalgate audit verify` passed afterwards.
- [ ] `causalgate audit verify --anchors` scheduled.

Network and operations
- [ ] Egress limited to the providers/Jira/MCP servers you use; `CG_SSRF_RESOLVE_DNS=true` with an egress proxy if
      tools fetch URLs; third-party MCP servers out of process.
- [ ] One process, or distributed control with every plane on PostgreSQL, Redis, identical keys and `/mcp/` routed by
      `Mcp-Session-Id` (DEPLOYMENT section 13).
- [ ] `/health`, `/ready`, `/metrics` (with `CG_METRICS_TOKEN`) monitored; alerts on 5xx and readiness.
- [ ] `causalgate attack-lab` passes in the target environment (`51/51 passed`).

## Rollback (every profile)

- [ ] You know the previous version to return to: Pages - re-run the `pages` workflow on the previous commit; Render -
      "Rollback" on the previous deploy; Docker/k8s - the previous image tag. 1.3.2 has no migration, so 1.3.1 runs on
      the same data (DEPLOYMENT section 20). Profile C: a pre-upgrade backup exists.

## Not supported - do not deploy

- [ ] Confirmed this is **not** a multi-tenant SaaS, regulated or customer-facing production use without an independent
      security review, tests against your real IdP and HSM, and load and failover tests on the target hardware.
- [ ] Several customers: one deployment each (`causalgate tenant provision`), never one shared deployment.
