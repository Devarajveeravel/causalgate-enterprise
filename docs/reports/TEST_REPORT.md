# Test report

**Date:** 2026-12-16/17 (IST) · **Release:** v1.1, the Scenario Demonstration Engine release.

**Code under test:** commit `db61d4c`. Application code is identical to `b850236`, where the two full pytest runs were made; `db61d4c` only hardens the e2e login helper and the packaging list. Browser tests, the Attack Lab and the Docker image used `db61d4c`. The benchmark and load test ran at `e35e412`. The application changes after it are the disabled-environment refusal, cancel-before-start and the version bump (§6); none of them touches the benchmarked paths. Later commits change only documentation.

**Environment:** Linux, Intel Xeon @ 2.30 GHz × 2 vCPU, 8.41 GB RAM, Python 3.12.3, Node 22.23, system Chrome for Playwright, PostgreSQL 16.15 + pgvector 0.6.0, Redis 7, Docker 29.10.

Each line below is a command that was actually executed, with its actual result.

## 1. Summary

| Check | Command | Result |
|---|---|---|
| Backend tests (SQLite) | `pytest -q --cov=causalgate` | **265 passed, 1 skipped** in 117.8 s. The skip is the real-Redis test, which needs `CG_TEST_REDIS_URL`. |
| Coverage | same run | **93%** (10,138 statements, 734 missed) |
| Backend tests (PostgreSQL + Redis) | `CG_TEST_POSTGRES_URL=… CG_TEST_REDIS_URL=… pytest -q` | **266 passed**, 0 skipped, in 106.2 s |
| Lint | `ruff check` + `ruff format --check` (src, tests, scripts, evals) | clean (113 files) |
| Types (Python) | `mypy src` | `Success: no issues found in 81 source files` |
| Types (TypeScript) | `tsc --noEmit` | clean |
| Frontend builds | `npm run build`, `npm run build:static` | OK. Route-level code splitting: entry chunk 311 kB, charts chunk loaded on demand. |
| End-to-end (backend) | `npx playwright test` (Chrome) | **18/18 passed** in 44 s, three consecutive runs |
| End-to-end (static Vercel build) | `npx playwright test -c playwright.static.config.ts` | **3/3 passed** |
| Security regression | `causalgate attack-lab` | **51/51 passed**: 39/39 malicious stopped, 0/12 benign false positives |
| Interactive scenarios | every scenario through the engine (`test_scenario_executes_and_meets_its_assertions` + static-demo recording) | **19/19 COMPLETED, all assertions met**: 17 `CONTAINED`, 2 positive controls `AS_EXPECTED` |
| Benchmark | `causalgate bench` | run `bench_20261216T185545Z_487e`. Quality metrics identical to v1.0. Baseline C NOT EXECUTED (Ollama unreachable). |
| Load test | `scripts/load_test.py --clients 50 --requests 60` | 8,000 requests, **0 errors**; 1 of 5 latency targets not met (§4) |
| Python dependencies | `pip-audit --skip-editable` | `No known vulnerabilities found` (now including psycopg and pgvector) |
| JS dependencies | `npm audit`, `npm audit --omit=dev` | 0 vulnerabilities |
| Docker image | `docker build` with substitute base images (`make docker-local-base`) | **built** `causalgate-enterprise:1.1.0` (586 MB). The official Docker Hub bases were not reachable (HTTP 403 from the proxy). |
| CI container smoke steps | the commands of the CI `docker` job, verbatim, on the 1.1.0 image (`--read-only --tmpfs /tmp`) | `/health` reports version 1.1.0; `/ready` ok; `mcp-rug-pull` → `COMPLETED CONTAINED` |
| Container: production on PostgreSQL + Redis | `docker run` with `CG_ENV=production`, external keys, `CG_DATABASE_URL`, `CG_REDIS_URL` | healthy; uid 10001; demo and live scenarios `CONTAINED`; demo token on live → 403; write scenario on live → 403; gateway miss→hit with the key in Redis; `causalgate audit verify` → 0 errors |
| Container: public-demo profile | `--read-only --cap-drop ALL --security-opt no-new-privileges`, `CG_LIVE_ENVIRONMENT_ENABLED=false` | healthy; only `demo` enabled; demo scenario `COMPLETED CONTAINED`; live operator token → **403**; live token on `/mcp` → **403**; SSE 200; CSP and X-Frame-Options headers present |
| Container: compose default service | `docker compose up --no-build causalgate` | healthy with a read-only root filesystem; 3 scenarios (incl. audit tampering) `CONTAINED`; SPA served |
| Container: no key in production | `docker run -e CG_ENV=production` without keys | refused: `audit HMAC key must be provided explicitly in production` |
| Build-time CA not in image | grep of the proxy CA in `/opt /app /etc /usr/local /tmp /data` and `docker history` | absent |
| Compose files | `docker compose config -q` (default and all profiles) | valid |
| CI workflow | YAML parse | valid; not run on GitHub from here |

## 2. Backend test inventory (266)

| File | Tests | New in this release |
|---|---|---|
| `test_security_primitives.py` | 66 | |
| `test_scenarios.py` | 51 | all |
| `test_engine_and_trajectory.py` | 22 | |
| `test_resolveops.py` | 21 | |
| `test_api.py` | 19 | |
| `test_mcp.py` | 17 | |
| `test_rag.py` | 15 | |
| `test_governance_replay.py` | 15 | tamper helper made dialect-agnostic |
| `test_gateway.py` | 13 | |
| `test_providers_bench_cli.py` | 13 | |
| `test_environments.py` | 10 | all |
| `test_caches.py` | 4 | +1 (real Redis) |

## 3. Browser tests (21)

Backend (18):

1. Every page (12) renders with no page errors or CSP violations.
2. ResolveOps refund with citation.
3. Approval by a second user, then resume.
4. Attack Lab run.
5. Rug-pull quarantine.
6. SSRF blocked in the evaluator.
7. RAG role isolation.
8. Audit verify.
9. Gateway playground.
10. Benchmark center.
11. Replay.
12. *Scenario library:* search, filter and open.
13. *Run:* live timeline, intervention, before/after, fix and trace.
14. *Human approval:* interrupts the run and the decision is enforced.
15. *Replay:* re-evaluation, and a re-run in a new execution.
16. *Interview Mode:* guided step-by-step execution with real pauses.
17. *Environment switch:* confirmation, forged token rejected, operator-issued live session, live run.
18. *Benchmark harness:* category run from the UI.

Static (3):

19. Every page and deep link renders from snapshots.
20. A recorded scenario execution with comparison, fix, timeline and replays.
21. Read-only Interview Mode.

## 4. Performance targets

| Target | Measured | Result |
|---|---|---|
| Lightweight policy path p95 < 15 ms (in-process, n = 5000) | 0.200 ms (0.451 ms in the run 3 minutes earlier) | met |
| HTTP policy p95 < 15 ms, 50 clients, saturation | 255.483 ms | **not met** (queueing on 2 vCPUs shared with the load generator) |
| HTTP policy in-app p95 < 15 ms, saturation | 4.140 ms | met |
| HTTP policy p95 < 15 ms, 50 clients, 250 ms think time | 5.457 ms | met |
| HTTP policy in-app p95 < 15 ms, paced | 1.201 ms | met |

Scenario engine (measured on recorded runs, single-process, 2 vCPU):

- Sandbox template build: about 0.6 s, once per process.
- Sandbox clone: about 40 ms.
- A full two-lane execution: 169–759 ms depending on the scenario (median of the 19: 377.7 ms).

## 5. PostgreSQL verification

The first full run on PostgreSQL produced 15 failures, all caused by two SQLite-only SQL fragments:

- `instr()` in the RAG ACL predicate (it failed closed: an error, not a leak);
- FTS5 `MATCH` in the naive-retriever benchmark baseline.

Both are fixed with dialect-aware SQL. The tamper tests now drop the PostgreSQL trigger (`audit_log_append_only`) as well as the SQLite ones. Final result: 266/266 on PostgreSQL 16 + pgvector with a real Redis.

## 6. Defects found by testing in this release (each has a regression test that fails without the fix)

| Defect | Found by | Fix |
|---|---|---|
| e2e login helper raced the session lookup under CPU load (one failure while the PostgreSQL suite ran in parallel) | full e2e run | helper waits for the signed-in sidebar or the identity picker before deciding; 3 consecutive green runs |
| A disabled live plane still accepted live sessions, keys and MCP traffic (re-routing) | review while writing the public-deployment guide | refuse with 403; startup requires one plane |
| AWS secret key half leaked into evidence | evidence secret-scan test | new redaction patterns; redact before persist and before hashing |
| Live RAG verdict counted documents the analyst may read as leaks | live-mode screenshot | leaks = documents in context that fail the caller's ACL |
| Re-evaluation returned 500 after an interactive approval | screenshot script | type-checked event details |
| Cancelling before the task starts left the execution in `CREATED` | concurrency-limit test | cooperative cancel for unstarted tasks |
| `instr()` / FTS5 `MATCH` on PostgreSQL | PostgreSQL test run | dialect-aware SQL |
| Timeout test flaky (scenario sometimes faster than the limit) | repeated runs | watchdog measures real elapsed time; test uses a hanging handler |
| Replay tab stayed selected when navigating to the new execution | e2e | panel remounts per execution |
| `/benchmarks` deep link 404 on Vercel (rewrite excluded `benchmark*`) | static e2e design | rewrite excludes only `assets/` and `demo-data/` |
| Human approval wait counted as system execution time | screenshot review | `human_wait_ms` measured separately and excluded |
| Benchmark false positives labelled as "compromised" | benchmark-case tests | `BLOCKED_LEGITIMATE` outcome |
| Decision-only replays shown as the scenario's latest result | interview screenshot | excluded from library/interview status |
| Demo workspace retained executions without bound | public-deployment review | retention 500 in demo |

## 7. Not tested

The official Docker Hub base images; Kubernetes; GitHub-hosted CI; Vercel itself; multi-worker deployments (SSE streams are per process); a real Jira; real LLM providers; the LLM-judge baseline; browsers other than Chrome; an accessibility audit.
