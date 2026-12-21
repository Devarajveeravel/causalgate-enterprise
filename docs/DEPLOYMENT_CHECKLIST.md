# Deployment checklist (v1.2.0)

Tick every item for the profile you deploy. An unticked item is a reason not to go live. Details: DEPLOYMENT.md.

## Every profile

- [ ] The release archive verifies: `python scripts/verify_release.py causalgate-enterprise-1.2.0-<sha>.zip` ends with
      `RESULT: VERIFIED` and the `.sha256` matches the file you received.
- [ ] You read LIMITATIONS.md, including the measured held-out shortcomings.
- [ ] No `.env`, key, database or `data/` directory is in the repository or image (`git status`, `verify_release.py`).

## A. Static showcase (Vercel)

- [ ] `web/vercel.json` is the static configuration (`node web/scripts/configure-vercel.mjs static`).
- [ ] `make static-demo` was re-run on the release commit so the recorded data matches the code.
- [ ] The deployed site shows the "recorded demo" banner; actions are disabled.

## B. Public interactive demo

Configuration
- [ ] `CG_ENV=production`, `CG_LIVE_ENVIRONMENT_ENABLED=false`, `CG_PUBLIC_DEMO=true`, `CG_DEMO_MODE=true`.
- [ ] `CG_CORS_ORIGINS`, `CG_MCP_ALLOWED_ORIGINS`, `CG_MCP_ALLOWED_HOSTS` list only the public origin/host.
- [ ] `FORWARDED_ALLOW_IPS` is the proxy's address (never `*`).
- [ ] Quotas reviewed (`CG_PUBLIC_DEMO_*`).
- [ ] `CG_METRICS_TOKEN` set if `/metrics` is scraped.

Topology and edge
- [ ] Exactly one replica / one process; the container is not started with `--workers`.
- [ ] TLS reverse proxy based on `deploy/nginx/causalgate-public-demo.conf` with your host name and certificate.
- [ ] `scripts/test_nginx_proxy.sh` passes against your adapted configuration (or equivalent checks on your edge).
- [ ] Container published on 127.0.0.1 or a private network only; no direct public port.
- [ ] Container runs read-only, `/tmp` tmpfs, caps dropped, `no-new-privileges`; persistent volume for `/data`.
- [ ] Egress blocked (Kubernetes `k8s/public-demo.yaml` deny-all, or host firewall); the demo needs none.

Checks after start
- [ ] `/ready` is 200; `/api/environment` shows Live disabled.
- [ ] Demo login for `admin` returns 403; a visitor session works; a shared write returns 403.
- [ ] `/docs`, `/metrics`, `/mock-jira`, `/mcp/` return 404 through the proxy.
- [ ] Two browsers (two visitors) cannot see each other's executions.
- [ ] A scheduled `causalgate demo reset --yes` (server stopped) or a volume reset policy exists.

## C. Private operator deployment

Secrets
- [ ] Session secret and audit HMAC key: >= 32 random bytes each, different from each other, from a secret store.
- [ ] Ed25519 checkpoint key (PKCS#8 PEM) mounted read-only, or `CG_CHECKPOINT_SIGNER=pkcs11` with the key in an HSM
      (DEPLOYMENT §15).
- [ ] Session TTL is short (`CG_SESSION_TTL_MINUTES`); on-call knows `causalgate auth revoke-user` (DEPLOYMENT §12)
      and that rotating `CG_SESSION_SECRET` revokes everything.

Access
- [ ] Authenticating proxy in front of every path; the service is not reachable without it.
- [ ] Native OIDC configured if wanted (DEPLOYMENT §11), with `CG_APPROVALS_REQUIRE_MFA=true`; tested against your IdP
      (only a mock IdP was tested here).
- [ ] Reachable only from your network or VPN.
- [ ] Demo mode off unless a training workspace is intended; operator tokens issued with `causalgate auth issue-token`.
- [ ] Seeded synthetic users and knowledge base replaced with real ones; approver role assignments reviewed.
- [ ] `CG_LIVE_SCENARIOS_ENABLED` left `false` unless operators need read-only live scenarios.

Data
- [ ] PostgreSQL (recommended) or SQLite on a persistent volume.
- [ ] Backups scheduled (`causalgate db backup`), stored off-host, encrypted at rest.
- [ ] A restore was tested into an empty environment and `causalgate audit verify` passed.
- [ ] Audit anchoring to write-once storage (`CG_AUDIT_ANCHOR_DIR` / `_URL`), and `causalgate audit verify --anchors`
      run on a schedule (DEPLOYMENT §14).

Network
- [ ] Egress limited to the providers, Jira and MCP servers you use (`k8s/networkpolicy-egress-optional.yaml` edited, or
      firewall rules); `CG_SSRF_RESOLVE_DNS=true` with an egress proxy if tools fetch URLs.
- [ ] Third-party MCP servers run out of process.

Operations
- [ ] One serving process (lease message understood by on-call), or distributed control with every plane on
      PostgreSQL, Redis, identical keys and `/mcp/` routed by `Mcp-Session-Id` (DEPLOYMENT §13).
- [ ] Tracing to your collector if wanted (`CG_OTEL_ENDPOINT`, DEPLOYMENT §17).
- [ ] `/health`, `/ready`, `/metrics` monitored; alerts on 5xx and readiness.
- [ ] `causalgate attack-lab` passes in the target environment.
- [ ] Rollback plan: previous image tag + pre-upgrade backup.

## Not supported - do not deploy

- [ ] Confirmed this is **not** a multi-tenant SaaS, regulated or customer-facing production use without an independent
      security review, tests against your real IdP and HSM, and load and failover testing on the target hardware.
- [ ] Several customers: one deployment each (`causalgate tenant provision`), never one shared deployment.
