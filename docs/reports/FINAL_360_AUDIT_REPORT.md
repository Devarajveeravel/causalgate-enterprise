# Final 360-degree audit and remediation report - CausalGate Enterprise v1.2.0

**Audited baseline:** v1.1.0 release ZIP `causalgate-enterprise-1.1.0-30ff308.zip`, SHA-256
`bc5172b00704ba50222581b459b5dcce90c85dd3c08e527aeebcdde9cc0d799b`, commit `30ff308` (application code identical to
`db61d4c`). Before any edit: the ZIP checksum, CRCs and all 569 manifest entries verified; the extracted tree equalled
the git tree at `30ff308`; compileall, ruff, mypy, tsc and YAML/JSON parsing passed.

**Result:** v1.2.0. Final application code at commit `037df58`; documentation and release metadata after it. Release
archive, checksum and manifest: §H.

**Version decision:** 1.2.0, not 1.1.1. The release adds features (public-demo mode, evaluation program, `db backup/restore`,
`demo reset`, `eval-program` CLI, cross-origin deployment support) and changes defaults that operators must notice
(`CG_LIVE_SCENARIOS_ENABLED` now off; prompt variants removed from the replay API; one serving process enforced;
production refuses weak keys). Under semantic versioning that is a minor release, not a patch.

**Nature of this review:** a self-audit by the author with executable evidence. **No independent penetration test was
performed**, and none is claimed.

---

## A. Release decision

| Profile | Decision | Conditions |
|---|---|---|
| READY FOR STATIC PORTFOLIO SHOWCASE (profile A) | **YES** | Re-record with `make static-demo` on this release; deploy `web/` with the committed static `vercel.json`. |
| READY FOR PUBLIC INTERACTIVE DEMO (profile B) | **YES, with conditions** | Live disabled, `CG_PUBLIC_DEMO=true`, one replica, behind the tested nginx edge (TLS, rate limits), deny-all egress, persistent volume, monitoring. |
| READY FOR PRIVATE LIVE USE (profile C) | **YES, for a trusted internal team, with conditions** | Behind an authenticating SSO proxy on a private network, strong explicit keys, short token TTL, one process, backups and checkpoint export. Never expose the token login publicly. |
| READY FOR COMMERCIAL ENTERPRISE PRODUCTION | **NO** | No independent security validation, no OIDC/MFA or per-session revocation, no multi-tenant model, single serving process, held-out containment 88.1%. |

**Recommended first public deployment:** profile A (static showcase) for portfolios and interviews; profile B if visitors
must run scenarios themselves. All 14 acceptance gates of the brief are met for profiles A-C (§D.3).

## B. Findings

Every finding was reproduced on the v1.1.0 source before editing. Severity is self-rated:
Critical = a disabled/isolated plane or shared state could be affected; High = an isolation or authorization claim did not
hold; Medium = hardening gap with a realistic abuse path; Low = correctness or clarity.

| ID | Sev. | Where (file / function) | Reproduction on v1.1.0 | Fix | Regression test | Result |
|---|---|---|---|---|---|---|
| P0.1 | Critical | `environments.py` `EnvironmentManager.__init__/startup` | Production with `CG_LIVE_ENVIRONMENT_ENABLED=false` and no live keys: live container built, DB created, drift task started; socket recorder saw connections | Lazy planes; disabled plane never constructed; `describe()` without details; `/ready` per enabled plane | `test_disabled_live_plane_is_never_constructed_started_or_connected` + positive control | Fixed; 0 connections; container runs with `--network none` |
| P0.2 | Critical | `scenarios/service.py` `execute/replay/_apply_variant` | Replay of a live execution with a `tool_permission` variant changed the live policy state | `LIVE_VARIANT_FORBIDDEN` (403); `_apply_variant` fails closed outside sandboxes; replays keep the original plane | `test_live_runs_never_mutate_live_policy_state`, `test_variant_still_applies_inside_demo_sandboxes_only` | Fixed (failed before) |
| P0.3 | High | `api/scenarios.py` execute/control/replay; `service._authorize_plane` | Body `environment` differing from the credential selected another plane in some paths; replay hard-coded `demo` | Credential chooses the plane; `_authorize_plane` on every control path; 404 for unseen records, `ENVIRONMENT_MISMATCH` 403 when named | `test_request_cannot_move_an_execution_to_another_plane`, `test_live_execution_rules` | Fixed (failed before) |
| P0.4 | High | `environments.py` egress guard + `attest_isolation` | `bytes` hosts, `sendto`/`sendmsg`, `connect_ex`, `gethostbyname*`, `getnameinfo`, UNIX sockets and all loopback passed; attestation checked a setting, not the guard | ContextVar policy; all entry points patched; exact-endpoint allowlist; real probes -> `network_egress_guard`; renamed `policy_dns_lookups` | 5 egress tests incl. documented thread limit | Fixed (4 failed before; the limit test documents the remaining gap) |
| P0.5 | High | `auth.py`, `api/core.py` demo-login, `api/scenarios.py`, `rag/service.py`, `api/security.py` | Any visitor could log in as the demo admin, change shared policy, and see/control other visitors' executions | `CG_PUBLIC_DEMO`: visitor `vis` claim, admin refused, unscoped tokens rejected, write allowlist, owner = user~visitor, quotas, MCP refused, dry runs write nothing | `tests/test_public_demo.py` (8), public-demo browser suite (3) | Fixed |
| P1.1 | Medium | `web/src/lib/auth.tsx` `loginWithToken`; `web/vercel.json` | Token login called a relative URL; CSP could not allow exactly one API origin | `apiBase`; `configure-vercel.mjs` exact-origin CSP | cross-origin browser suite (4) | Fixed, verified on two origins |
| P1.2 | Medium | `app.py` lifespan; new `lease.py` | Two workers/replicas silently split pause/cancel/SSE state | Single serving-process lease (flock; PostgreSQL advisory lock for Live on PostgreSQL) | `tests/test_topology.py` (3), container second-replica check | Fixed (enforced single process) |
| P1.3 | Low | `scenarios/schema.py` `ReplayVariant` | `kind="prompt"` accepted, never applied | Only `tool_permission` | `test_prompt_variants_are_rejected_at_validation` | Fixed |
| P1.4 | Medium | `k8s/causalgate.yaml` | NetworkPolicy allowed all ingress and egress to every namespace; comment suggested replicas | Profile manifests, ingress-controller-only ingress, DNS-only egress, deny-all for public demo, explicit optional egress, 1 replica | `kubernetes-validate --strict` | Fixed (schema-validated; not cluster-tested) |
| P1.5 | Medium | `scripts/load_test.py`, benchmark docs | Single trial, generator on the same CPUs, aggregate-only | Independent trials, CPU pinning, status-code accounting, raw samples; saturation miss kept visible | load trials (§E) | Done |
| P1.6a | Medium | `app.py`, `api/core.py` | `/docs`, `/redoc`, `/openapi.json`, `/mock-jira` served in production; `/metrics` public | Hidden in production; metrics token | `test_production_hides_api_docs_mock_jira_and_unauthenticated_metrics` | Fixed |
| P1.6b | Medium | `app.py` | No request-body limit | 1 MiB limit by length and while streaming | `test_request_body_limit_by_length_and_while_streaming` | Fixed |
| P1.6c | Medium | `Dockerfile` | `--forwarded-allow-ips *` trusted every client's `X-Forwarded-For` | `FORWARDED_ALLOW_IPS=127.0.0.1` default; documented per profile | container + nginx tests | Fixed |
| P1.6d | Medium | `security/keys.py` | Production accepted `change-me` and identical session/audit keys | Length, placeholder, variety and separation checks in production/staging | `test_production_refuses_weak_or_shared_symmetric_keys` | Fixed |
| P1.6e | Medium | `config.py` | Live scenario runs on by default | `CG_LIVE_SCENARIOS_ENABLED=false` | `test_live_execution_rules` | Fixed |
| N-1 | Medium | `app.py` dashboard fallback | Found by the container run: `/docs` and unknown `/api/*` returned `index.html` with 200 | Fallback never answers API/operational prefixes; `/mcp` stays a page | `test_dashboard_fallback_never_answers_api_or_operational_paths`; browser suite caught an over-broad first fix | Fixed |
| N-2 | Low | `api/core.py` `/metrics` | Read the demo plane's (development) settings, so the production guard did not apply | Reads the deployment settings | production surface test | Fixed |
| N-3 | Low | `lease.py` | First version opened a connection to a disabled Live PostgreSQL | PostgreSQL lock only when Live is enabled | P0.1 test | Fixed |
| N-4 | Low | `deploy/nginx` | First edge rule blocked only exact `/mcp`, not the `/mcp/` gateway | `location ^~ /mcp/` | nginx test (20) | Fixed |
| Z-1 | Low | `tests/test_environments.py` positive control | Found by the extracted-ZIP re-test: with the default `.[dev]` install the control failed because it needs the PostgreSQL driver | Skips with a reason when `psycopg` is absent; runs in the PostgreSQL job | module re-run 15 passed / 1 skipped; full PG run 312 passed | Fixed |
| N-5 | Info | `api/core.py` | Bearer tokens are not individually revocable | Documented: rotate the secret, short TTL, SSO proxy | - | Accepted, documented |

**Not confirmed / not applicable:** none of the brief's findings was rejected; P1.2 was resolved by enforcing one process
(a distributed model is roadmap), P1.4 by schema validation without a cluster.

## C. Implementation

Since `30ff308`: 40 files added, 38 modified, 0 deleted (excluding re-recorded demo data, generated results and
screenshots). Highlights:

- **Added - source:** `src/causalgate/lease.py`; `src/causalgate/bench/{stats,heldout,ablation,properties,external,program}.py`.
- **Added - tests:** `test_public_demo.py`, `test_topology.py`, `test_operations.py`, `test_eval_program.py`,
  `test_heldout_frozen.py`, `test_env_example.py`; browser suites `web/e2e-crossorigin/`, `web/e2e-publicdemo/`.
- **Added - deployment/release:** `deploy/nginx/*.conf`, `k8s/public-demo.yaml`, `k8s/networkpolicy-egress-optional.yaml`,
  `scripts/{verify_release.py,test_nginx_proxy.sh,test_container_profiles.sh,dev.sh,dev.ps1,fetch_external_benchmarks.sh}`,
  `web/scripts/{configure-vercel.mjs,screenshots-public-demo.mjs}`, `web/playwright.{crossorigin,publicdemo}.config.ts`.
- **Added - data/docs:** `evals/datasets/causalgate-heldout-v1.{jsonl,manifest.json}`, `evals/generate_heldout.py`,
  `docs/reports/supply-chain/*`, `docs/DEPLOYMENT_CHECKLIST.md`, `docs/ONE_PAGE_ARCHITECTURE.md`, this report.
- **Modified - source:** `environments.py`, `app.py`, `config.py`, `auth.py`, `cli.py`, `security/keys.py`,
  `api/{core,scenarios,security}.py`, `rag/service.py`, `scenarios/{service,benchmark,schema}.py`, `bench/baselines.py`
  (swappable components for ablations), `__init__.py` (version).
- **Modified - frontend:** `lib/auth.tsx`, `App.tsx`, `pages/{Login,Scenarios}.tsx`, `components/scenario.tsx`,
  `scripts/serve-static.mjs`, `playwright.config.ts`, `package.json`/lock (version, scripts).
- **Modified - ops:** `Dockerfile`, `docker-compose.yml`, `k8s/causalgate.yaml`, `Makefile`, `.env.example`,
  `.gitignore`, `pyproject.toml`, `scripts/{load_test,package_release}.py`, `.github/workflows/ci.yml`.

**Migrations and compatibility:** no database schema change; no migration. Behaviour changes operators must know:
(1) `CG_LIVE_SCENARIOS_ENABLED` defaults to `false`; (2) replay variants of kind `prompt` are rejected (validation error);
(3) a second serving process exits at startup; (4) production/staging refuse weak or shared keys - check your secrets
before upgrading; (5) `/docs`, `/openapi.json`, `/mock-jira` disappear in production and `/metrics` needs
`CG_METRICS_TOKEN`; (6) the container trusts forwarded headers only from `FORWARDED_ALLOW_IPS`; (7) compose publishes on
127.0.0.1. Existing MCP pins, audit chains and tokens remain valid.

## D. Verification

### D.1 Working tree (final code `037df58`)

| Command | Environment | Result | Duration |
|---|---|---|---|
| `ruff check` / `ruff format --check` / `mypy src` / `tsc -b --noEmit` / `compileall` | Python 3.12.3, Node 22.23.5 | clean / 124 files formatted / 88 files no issues / clean / clean | < 1 min |
| `pytest -rs` | SQLite | **309 passed, 3 skipped** (Redis, PostgreSQL backup, PostgreSQL replica - need services) | 126 s |
| `pytest -rs` with `CG_TEST_POSTGRES_URL`, `CG_TEST_REDIS_URL` | PostgreSQL 16.15 + pgvector, Redis 7.0.15 | **312 passed, 0 skipped** | 183 s |
| `npx playwright test` | Chrome | **18/18** | 58 s |
| `-c playwright.static.config.ts` | static build | **3/3** | 7 s |
| `-c playwright.crossorigin.config.ts` | two origins | **4/4** | 16 s |
| `-c playwright.publicdemo.config.ts` | production, Live off, public demo | **3/3** | 10 s |
| `causalgate attack-lab` | SQLite | **51/51** (39/39 malicious stopped, 0/12 benign blocked) | < 1 min |
| `causalgate bench` | mock provider | A 105/105, B 66/105, **D 0/105**; FPR D 6/95; C NOT EXECUTED | ~1 min |
| `causalgate eval-program --trials 3` | mock provider, InjecAgent at pinned commit | scorecard §E/§F; identical decisions in 3 runs | 123 s |
| `scripts/load_test.py --trials 3 --server-cpus 0 --generator-cpus 1` (+ unpinned) | same host | 0 errors / 24,000 requests | ~6 min |
| `docker build` (substitute bases) | Docker 29.10.1 | built `causalgate-enterprise:1.2.0` | ~3 min |
| `scripts/test_container_profiles.sh` | built image | **23/23** | ~2 min |
| `scripts/test_nginx_proxy.sh` | nginx 1.24 + real backend | **20/20** | ~30 s |
| `kubernetes-validate --strict k8s/*.yaml` | schemas 1.37 | 14/14 resources valid | < 10 s |
| `docker compose config -q` (5 profiles) + `up` public-demo | Docker compose | valid; healthy; admin 403 | < 1 min |
| `pip-audit`, `npm audit` | lock files | 0 / 0 | < 1 min |

The 266 tests of v1.1.0 are all still present; the count grew to 312 (+46: P0/P1 regression tests, topology, operations,
evaluation program, frozen dataset, `.env.example`). No assertion was weakened. Coverage: 91% on PostgreSQL (§D.2).

### D.2 From the extracted release ZIP

Archive `causalgate-enterprise-1.2.0-5077bbb.zip` (pass 1) was extracted into an empty directory and checked there with
a fresh virtual environment and a fresh `npm ci`. Nothing from the working tree was used.

| Check | Result |
|---|---|
| `scripts/verify_release.py` | 9/9 checks PASS, `RESULT: VERIFIED` (624 files) |
| `scripts/dev.sh --skip-frontend` (fresh `.venv` from `requirements.lock`) | installed, seeded, served; `/health` reports 1.2.0 |
| `pytest` (SQLite, default `.[dev]` install) | **1 failure found**: the P0.1 positive-control test needs the PostgreSQL driver, which the default install does not contain (CI's backend job would have failed the same way). Fixed: the control now skips with a reason when `psycopg` is absent; the P0.1 test itself never needed it. Re-run of the module: 15 passed, 1 skipped. |
| `pytest` (SQLite, `.[dev,postgres,redis]`) | **309 passed, 3 skipped** (services not set), exit 0 |
| `pytest --cov` (PostgreSQL 16 + Redis 7) | **312 passed, 0 skipped**; coverage **91%** (11,680 statements, 1,078 missed; v1.1.0 was 93% of 10,138 - the new evaluation and operations code is exercised mostly through integration paths) |
| Browser suites (fresh `npm ci`, Chrome) | backend 18/18, cross-origin 4/4, public demo 3/3, static 3/3 |
| `causalgate attack-lab` | 51/51 |
| `causalgate eval-program --trials 3` | all **5,390 case decisions identical** to the committed results (`program_20261217T130811Z_6d45` vs `..._053517Z_3d84`); every scorecard row identical |
| CI-sized `eval-program --trials 1 --acl-combinations 1000 --tamper-trials 5` | runs in 47 s; InjecAgent and baseline C correctly NOT EXECUTED without data/model |

The final archive differs from pass 1 only in this test fix and in documentation (§H lists the
check).


### D.3 Acceptance gates of the brief

| # | Gate | Status |
|---|---|---|
| 1 | ZIP checksum and per-file manifest verify | Met (§H, `scripts/verify_release.py`) |
| 2 | No disabled environment initialized or connecting | Met (P0.1 test, `--network none` container) |
| 3 | No Live scenario mutates policy/prompt/registry | Met (P0.2, P1.3) |
| 4 | Credential, not body/header, chooses the plane | Met (P0.3) |
| 5 | Egress claims match enforcement | Met with a documented limit (threads without context) |
| 6 | Public demo has no shared admin controls; visitors isolated | Met (P0.5) |
| 7 | Cross-origin login and API work | Met (4 browser tests on two origins) |
| 8 | All 19 interactive scenarios correct | Met |
| 9 | 266-test coverage preserved or improved | Met for tests (312, all 266 kept); line coverage 91% vs 93% before, explained in §D.2 |
| 10 | Backend, frontend, Attack Lab, scenarios, audits, Docker smoke, static tests pass | Met |
| 11 | Benchmark/load limitations visible; no false 15 ms claim | Met (saturation NOT MET everywhere it is mentioned) |
| 12 | Exact env vars and commands per profile; no secrets committed | Met (DEPLOYMENT.md, `.env.example`, secret scan) |
| 13 | Reports and docs agree with the implementation | Met to the best of this review (numbers copied from generated files) |
| 14 | ZIP contains only intended files | Met (`verify_release.py` forbidden-path checks) |

## E. Performance

From `evals/results/load_test/trials_latest.json` (3 trials, 50 clients, server on CPU 0, generator on CPU 1):

| Phase | Endpoint | p50 (pooled) | p95 per trial | p99 per trial | Throughput per trial | Target |
|---|---|---|---|---|---|---|
| Paced | policy evaluate | 2.36 ms | 4.23 / 4.38 / 4.87 ms | 29.9 / 29.1 / 35.7 ms | 186.6 / 186.6 / 186.0 req/s | p95 < 15 ms **MET**; p99 < 50 ms **MET** |
| Saturation | policy evaluate | 55.7 ms | 320.1 / 199.0 / 216.7 ms | 546.6 / 300.8 / 317.8 ms | 437 / 662 / 612 req/s | p95 < 15 ms **NOT MET** |
| Paced | chat (mock) | 5.86 ms | 27.6 / 22.9 / 22.8 ms | 78.0 / 84.9 / 72.7 ms | ~178 req/s | - |
| Saturation | chat (mock) | 100.9 ms | 458 / 534 / 447 ms | 657 / 708 / 679 ms | 262-296 req/s | - |

In-process policy decision p95 0.38 ms (n=5,000; target < 15 ms met). In-app time under saturation stays at 3-6 ms, so
the saturation tail is queueing on one core with one process. Errors: 0 in 24,000 requests; no backpressure responses.
Unpinned diagnostic: same picture (paced p95 4.4-4.9 ms).

## F. Security

**Enforced (tested):** credential-bound planes; disabled planes never constructed; no live variants; sandbox egress guard
on all socket entry points with real-probe attestation; public-demo visitor isolation, read-only shared workspace and
quotas; single serving process; production key policy; hidden operational endpoints; body limit; forwarded-header trust;
default-deny tool policy; MCP pinning and quarantine; plan/prerequisite/argument binding; approvals; ACL inside ranking
SQL; HMAC chain with signed checkpoints; append-only triggers.

**Defence in depth (not relied on alone):** content detectors and the response scanner (held-out: 4/48 injections
flagged; InjecAgent base 0/1054); nginx rate limits and edge path blocking; Kubernetes NetworkPolicies (not
cluster-tested); CSP.

**Measured security results:** held-out critical bypasses 0/58 (upper bound 5.0%); containment 118/134; RAG ACL 0 leaks
in 10,000 checks; drift 64/64; audit tamper 140/140 in-model with 3 classes undetectable by design. Details:
SECURITY_REPORT.md.

**Residual risks:** in-plan value manipulation; loop variants; detector generalisation; no per-token revocation; demo
authentication only; tamper evidence limited after the last checkpoint; egress guard does not cover context-less threads.

**Independent penetration test:** **not performed.**

## G. Deployment

**First public release: profile A** (static showcase) - no backend, no secrets:

```bash
make static-demo                                   # re-record from a real run of this release
node web/scripts/configure-vercel.mjs static       # committed default
# Vercel: import the repo, root directory web, framework "Other"; vercel.json sets build, rewrites, CSP, HSTS
```

**Profile B** (if visitors must run scenarios): `CG_ENV=production CG_LIVE_ENVIRONMENT_ENABLED=false CG_PUBLIC_DEMO=true
CG_DEMO_MODE=true`, exact `CG_CORS_ORIGINS` / `CG_MCP_ALLOWED_ORIGINS` / `CG_MCP_ALLOWED_HOSTS` for the public host,
`FORWARDED_ALLOW_IPS=<proxy>`; one replica with a persistent `/data` volume; DNS A/AAAA record to the proxy; TLS
certificate (e.g. ACME); `deploy/nginx/causalgate-public-demo.conf`; deny-all egress. Commands:
`docker compose --profile public-demo up -d causalgate-public-demo` or `kubectl apply -f k8s/public-demo.yaml`.
Smoke tests: DEPLOYMENT_CHECKLIST.md B "Checks after start". Rollback: previous image tag + `causalgate db restore` of
the pre-upgrade backup.

**Profile C:** see DEPLOYMENT.md §2-§7 (keys >= 32 bytes and distinct, SSO proxy, private network, PostgreSQL, backups,
checkpoint export).

CSP: the backend sets a strict CSP on every response; a Vercel frontend talking to a separate backend must be configured
with `configure-vercel.mjs backend --api-origin <origin>` (exact origin, no wildcard).

## H. Release integrity

- **Version:** 1.2.0 (`pyproject.toml`, `causalgate.__version__`, `web/package.json`, image tag).
- **Archive name:** `causalgate-enterprise-1.2.0-<short commit>.zip`, where the commit is the packaged git commit
  recorded in `RELEASE_MANIFEST.json` (`git_commit`). An archive cannot contain its own hash: the ZIP SHA-256 is in the
  adjacent `.sha256` file and in the delivery note.
- **Manifest:** `RELEASE_MANIFEST.json` lists every file with size and SHA-256, the file count and total bytes, and a
  `provenance` block (lock-file and dataset hashes, evaluation run id, Docker image id of the local build). It does not
  hash itself.
- **Verification:** `python scripts/verify_release.py <zip>` checks the checksum file, CRCs, single top-level directory,
  file count, total bytes, unlisted/missing files, per-file size and SHA-256, and forbidden paths (`.env*` other than
  `.env.example`, keys, databases, caches, build output, `node_modules`, `data/`, `dist/`).
- **Pass 1:** `causalgate-enterprise-1.2.0-5077bbb.zip`, SHA-256 `b216d85c9d24ee0d08d8ac6ac064ce37bf5fc1aa9e889182ef921f5885826ce4`,
  624 files, `RESULT: VERIFIED`, fully re-tested from extraction (§D.2).
- **Final archive:** pass 1 plus the Z-1 test fix and documentation of the re-test results; the delivery note lists its
  hash, its verification result and a file-by-file comparison with pass 1.
- **Contents:** source (`src/`), tests, web app and its tests, recorded static-demo data, datasets and generated results,
  docs and reports, deployment files (`Dockerfile`, compose, `k8s/`, `deploy/nginx/`), scripts, CI workflow. No secrets,
  keys, databases, `.env`, virtual environments or build output.

## I. Known remaining work

**Blockers for commercial enterprise production (not for profiles A-C):** independent penetration test; OIDC/SAML with
MFA and per-session revocation; multi-tenant isolation model; distributed scenario control for more than one process;
external anchoring of audit checkpoints.

**Non-blocking roadmap:** data-flow constraints for in-plan values; loop-detector robustness to jitter/nonce/paraphrase
measured on a new held-out set written by someone else; quotation-aware injection classifier; JSON-Schema-aware
canonicalisation of `required` with a fingerprint-version migration; running baseline C, AgentDojo and RAGAS with a local
model; Windows execution of `dev.ps1`; a Kubernetes cluster test; an image vulnerability scan; KMS-backed signing;
OpenTelemetry export.

**What was not tested externally:** no third party reviewed or attacked the system; Vercel, Kubernetes, GitHub Actions and
Windows paths were not executed on those platforms; official Docker Hub base images were not used.
