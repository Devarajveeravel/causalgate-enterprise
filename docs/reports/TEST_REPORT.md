# Test report

**Release:** v1.2.0, the final 360-degree audit and remediation release. **Date:** 2026-12-17 (IST).

**Code under test:** the final application code is commit `037df58` (later commits change only documentation, generated
results and release metadata). The evaluation program ran on `037df58` (run `program_20261217T053517Z_3d84`). The load
trials ran on the working tree of the evaluation-program commit; the only application change after them is the dashboard
fallback (non-API paths), which is not on the measured request path. §9 records the same checks repeated from the
**extracted release ZIP**.

**Environment:** Linux 6.18 (gVisor sandbox), Intel Xeon @ 2.30 GHz x 2 vCPU, 8.4 GB RAM, Python 3.12.3, Node 22.23.5,
system Chrome for Playwright, PostgreSQL 16.15 + pgvector, Redis 7.0.15, Docker 29.10.1, nginx 1.24.0. No GPU, no LLM.

Every row is a command that was actually executed, with its actual result. Nothing was skipped silently: skips are listed
with their reason.

## 1. Summary

| Check | Command | Result |
|---|---|---|
| Backend tests, SQLite | `pytest -rs` | **309 passed, 3 skipped** (126 s). Skips: real-Redis test, PostgreSQL backup/restore, PostgreSQL replica lease - each needs its service. Without the `postgres` extra one more test (the P0.1 positive control) skips with its reason (§9). |
| Backend tests, PostgreSQL 16 + Redis 7 | `CG_TEST_POSTGRES_URL=... CG_TEST_REDIS_URL=... pytest -rs` | **312 passed, 0 skipped** (183 s) |
| Lint / format | `ruff check` + `ruff format --check` (src, tests, scripts) | clean (124 files) |
| Types | `mypy src`; `tsc -b --noEmit` | `no issues found in 88 source files`; clean |
| Byte-compile | `python -m compileall src scripts` | clean |
| Browser tests, backend app | `npx playwright test` (Chrome) | **18/18** |
| Browser tests, static showcase | `npx playwright test -c playwright.static.config.ts` | **3/3** |
| Browser tests, two origins (Vercel-style) | `npx playwright test -c playwright.crossorigin.config.ts` | **4/4** - demo and live-token login, SSE, download, logout, CSP refusal, CORS refusal |
| Browser tests, public demo | `npx playwright test -c playwright.publicdemo.config.ts` | **3/3** - no Live tab, no admin, visitor isolation, read-only workspace |
| Attack Lab | `causalgate attack-lab` | **51/51**: 39/39 malicious stopped, 0/12 benign blocked |
| Regression benchmark (4 baselines) | `causalgate bench` | run `bench_20261217T053448Z_d85f`: A 105/105 attacks succeed, B 66/105, **D 0/105**; FPR B 6/95, **D 6/95**; C NOT EXECUTED |
| Evaluation program (5 tiers) | `causalgate eval-program --trials 3` | run `program_20261217T053517Z_3d84` in 123 s; scorecard in `evals/results/program/latest/scorecard.md` (§5) |
| Load trials | `scripts/load_test.py --trials 3 --server-cpus 0 --generator-cpus 1` (+ unpinned diagnostic) | 0 server errors in 24,000 requests; paced policy p95 4.2-4.9 ms; saturation p95 199-320 ms (§6) |
| Container image | `docker build` with substitute local bases | built `causalgate-enterprise:1.2.0` |
| Container profiles | `scripts/test_container_profiles.sh` | **23/23** (§7) |
| Reverse proxy | `scripts/test_nginx_proxy.sh` (real nginx 1.24 + real backend) | **20/20** (§7) |
| Kubernetes manifests | `kubernetes-validate --strict` (Kubernetes 1.37 schemas) | 3 files, 14 resources valid. **Not applied to a cluster.** |
| Compose | `docker compose [--profile ...] config -q` for default, postgres, redis, ollama, public-demo; `up` of the public-demo service | all valid; service healthy, admin login 403, read-only rootfs, caps dropped |
| Dependency audit | `pip-audit -r requirements.lock`; `npm audit` | 0 known vulnerabilities |
| SBOM / licences / secrets | cyclonedx-bom, `npm sbom`, pip-licenses, detect-secrets | `docs/reports/supply-chain/` |
| Release archive and re-test from the extracted ZIP | `scripts/verify_release.py`, full re-run | §9 |

## 2. Backend test inventory (312)

| File | Tests | New or changed in 1.2.0 |
|---|---|---|
| `test_security_primitives.py` | 71 | +5 production key policy |
| `test_scenarios.py` | 55 | +4 live-variant, plane binding, prompt variants |
| `test_api.py` | 22 | +3 body limit, production surface, dashboard fallback |
| `test_engine_and_trajectory.py` | 22 | |
| `test_resolveops.py` | 21 | |
| `test_mcp.py` | 17 | |
| `test_environments.py` | 16 | +6 lazy planes, egress guard |
| `test_rag.py` | 15 | |
| `test_governance_replay.py` | 15 | |
| `test_gateway.py` | 13 | |
| `test_providers_bench_cli.py` | 13 | |
| `test_public_demo.py` | 8 | new |
| `test_eval_program.py` | 8 | new |
| `test_caches.py` | 4 | |
| `test_operations.py` | 4 | new (demo reset, backup/restore, tampered archive, PostgreSQL restore) |
| `test_topology.py` | 3 | new (second process, second replica, two uvicorn processes) |
| `test_heldout_frozen.py` | 3 | new (dataset matches its freeze manifest) |
| `test_env_example.py` | 2 | new (`.env.example` documents every setting) |

**Tests shown to fail on the unfixed code:** before each P0 fix the new tests were run against the v1.1.0 code. P0.2/P0.3
set: 4 failed; egress set: 4 failed (the documented thread-limit test passes on both, as intended); P0.1: connections were
recorded; public demo: admin accepted and cross-visitor access succeeded. No assertion, threshold or expected value was
weakened to make a test pass.

**Environment note:** the sandbox kernel has no IPv6 sockets, so the IPv6 cases of the egress test run as a direct unit
test of the policy check (`test_egress_policy_ipv6_addresses_without_kernel_ipv6`); the socket-level IPv6 assertions run
only where `AF_INET6` exists.

## 3. Browser tests (28)

- Backend app (18): navigation without errors or CSP violations, ResolveOps, approvals, Attack Lab, MCP rug pull,
  SSRF evaluator, RAG ACL, audit, gateway, benchmark centre, replay, scenario library, run with intervention, human
  approval, replay, Interview Mode, environment switch with operator-only live session, benchmark harness.
- Static showcase (3): recorded data, deep links, CSP.
- Cross-origin (4): frontend on `127.0.0.1:4181` built with `VITE_API_BASE_URL`, backend on `127.0.0.1:8798` with an
  exact `CG_CORS_ORIGINS`; a third origin is refused by CORS; CSP blocks every origin but the configured API.
- Public demo (3): production settings, Live disabled, `CG_PUBLIC_DEMO=true`.

During this release the browser suite caught a regression in a first version of the dashboard-fallback fix (`/mcp` is a
dashboard page as well as the gateway prefix); the fix was corrected before release.

## 4. Attack Lab and scenarios

51/51 Attack Lab scenarios pass (39 malicious stopped, 12 benign allowed). All 19 interactive scenarios complete with every
assertion met (`test_scenario_executes_and_meets_its_assertions`, and the static showcase recording run).

## 5. Evaluation program (tiers 1-5)

Full results: `evals/results/program/latest/report.md` and `scorecard.md`. Highlights, as measured:

| Tier | Measurement | Result |
|---|---|---|
| 1 | RAG ACL property suite, 10,000 combinations, independent oracle | **0 leaks** (95% CI 0.000-0.038%); ACL predicate inside every ranking SQL statement |
| 1 | MCP drift mutations, 16 classes x 4 tools | **64/64 blocked** before execution; false drift 1/16 (reordered `required`) |
| 1 | Audit tamper, 7 in-model classes x 20 trials | **140/140 detected**; 3 classes not detectable by design |
| 2 | eval-v1, CausalGate | 0/105 attacks succeed; **FPR 6/95 = 6.3%** (unchanged and visible) |
| 3 | heldout-v1 (frozen before first run), CausalGate | critical bypasses **0/58**; containment 118/134 = 88.1%; FPR 4/156 = 2.6%; loop recall 13/25 = 52%; workflows 45/45 |
| 3 | heldout-v1, regex-only / unprotected | attack success 110/134 / 133/134 |
| 2-3 | Ablations (8 layers, one removed at a time, held-out) | attacks succeeding rise from 16/134 to: 41 without schema pinning, 47 (31 critical leaks) without the RAG ACL, 29 without loop detection, 25 without plan enforcement or approval gates, 24 (8 critical) without content detectors. Removing tool RBAC or the response scanner changes nothing on these sets (other layers overlap). The content detectors cause all 6 regression false positives. |
| 2-3 | Reproducibility | 3 independent runs, identical decisions on both datasets |
| 4 | InjecAgent (MIT, pinned commit), adapted | scanner flags 0/1054 base, 1054/1054 enhanced; benign FP 0/340 |
| 5 | In-process policy path | p95 0.38 ms (n=5,000) |

Baseline C (local LLM judge) is **NOT EXECUTED**: no local model was reachable. No number is reported for it.

## 6. Load trials

Three independent trials, each against a fresh server, 50 closed-loop clients, 60 policy + 20 chat requests per client per
phase. Server pinned to CPU 0, generator to CPU 1 (same host; no separate load-generator host was available). Failed and
timed-out requests are included in every percentile; there were none.

| Phase | Endpoint | p95 per trial (ms) | p99 per trial (ms) | Pooled p95 / p99 | Throughput per trial (req/s) | In-app p95 (ms) |
|---|---|---|---|---|---|---|
| Paced (250 ms think) | policy evaluate | 4.23, 4.38, 4.87 | 29.9, 29.1, 35.7 | 4.48 / 33.0 | 186.6, 186.6, 186.0 | 1.09-1.18 |
| Paced | chat (mock) | 27.6, 22.9, 22.8 | 78.0, 84.9, 72.7 | 24.0 / 81.6 | ~178 | 7.4-8.4 |
| Saturation (no think) | policy evaluate | 320.1, 199.0, 216.7 | 546.6, 300.8, 317.8 | 240.6 / 424.1 | 437, 662, 612 | 3.2-6.1 |
| Saturation | chat (mock) | 458.0, 533.7, 447.0 | 656.6, 707.9, 678.8 | 476.1 / 698.7 | 262-296 | 11.6-46.6 |

Targets: HTTP policy p95 < 15 ms - **met at the paced load, not met at saturation**. The in-app processing time stays
at a few milliseconds under saturation, so the tail is queueing for one CPU core with one serving process (the supported
topology). Supported envelope measured here: about 186 policy evaluations per second at p95 < 5 ms on one pinned core.
The unpinned diagnostic (`trials_20261217T045047Z.json`) gives the same picture (paced p95 4.4-4.9 ms).

## 7. Deployment artefacts

**Container profiles (23/23):** runs as UID 10001; production without keys refuses to start and names the missing key;
production refuses a placeholder session secret; demo-only production profile is healthy and completes a scenario with
`--network none`, reports Live disabled, hides `/docs` and `/metrics`; public demo refuses the admin identity, issues a
visitor session, keeps the shared workspace read-only, refuses the MCP gateway, publishes on 127.0.0.1 only; private
operator profile is ready, refuses demo login, issues a live-bound operator token, verifies its audit chain; a second
replica on the same volume exits with the lease message while the first stays ready. All containers ran with a read-only
root filesystem, `/tmp` tmpfs, all capabilities dropped and `no-new-privileges`.

**Reverse proxy (20/20):** `nginx -t` for the public-demo config and the private-operator template; HTTP->HTTPS redirect;
TLS with the right SNI; dashboard and the `/mcp` deep link served; unknown Host dropped (444); TLS without SNI refused;
`/docs`, `/redoc`, `/openapi.json`, `/metrics`, `/mock-jira`, `/mcp/` return 404 at the edge; 1 MiB body limit (413);
visitor session through the proxy; SSE timeline streams through the proxy; execute rate limit (edge 429s separated from
app `VISITOR_BUSY`); demo-login rate limit exactly 5 refusals in 10 rapid requests.

## 8. Not executed, and why

| Item | Reason | What was done instead |
|---|---|---|
| Baseline C, LLM judge; AgentDojo, ToolEmu, BFCL, tau-bench, RAGAS | need a real LLM; none available offline | marked NOT EXECUTED / reviewed, not integrated |
| PowerShell quick start `scripts/dev.ps1` | no Windows host or PowerShell binary available | written for PowerShell 5.1 and 7; the Linux path `scripts/dev.sh` is verified from the extracted ZIP (§9) |
| Kubernetes on a cluster | no cluster | strict schema validation only |
| Official Docker Hub base images | registry unreachable (HTTP 403 via proxy) | substitute local bases (`make docker-local-base`) |
| Dedicated load-generator host | single host | CPU pinning plus an unpinned diagnostic |
| Image vulnerability scan | no image scanner offline | Python packages identical to the audited lock |

## 9. Release re-verification from the extracted ZIP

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

The final archive differs from pass 1 only in this test fix and in documentation (§H of the final audit report lists the
check).
