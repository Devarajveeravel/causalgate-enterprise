# Test report

**Date:** 2026-12-16 · **Code under test:** commit `49713fa` for tests, lint, types, e2e, Attack Lab, audits and container-stage checks; commit `3319142` for the benchmark and load test (application changes in between: the Content-Security-Policy header; everything else is tests, docs and packaging) · **Environment:** Linux, Intel Xeon @ 2.10 GHz × 2 vCPU, 8.41 GB RAM, Python 3.12.3, Node 22, system Chrome for Playwright.

Each line below records a command that was actually executed and its actual result.

## Summary

| Check | Command | Result |
|---|---|---|
| Backend tests | `python -m pytest -o addopts="" -q -p no:cacheprovider` | **204 passed** in 23.83 s, 0 failed, 0 skipped |
| Coverage | `pytest --cov=causalgate` | **92%** (6570 statements, 507 missed) |
| Lint | `ruff check` and `ruff format --check` on src, tests, scripts, evals | clean (91 files) |
| Types (Python) | `mypy src` | `Success: no issues found in 62 source files` |
| Types (TypeScript) | `tsc --noEmit` | clean |
| Frontend build | `npm run build` and `npm run build:static` | OK |
| End-to-end | `npx playwright test` (Chrome) | **11/11 passed** in 30.1 s |
| Security regression | `causalgate attack-lab` | **51/51 passed**: 39/39 malicious stopped, 0/12 benign false positives |
| Benchmark | `causalgate bench` | completed; run `bench_20261216T124125Z_12a1`; baseline C NOT EXECUTED (Ollama unreachable) |
| Load test | `scripts/load_test.py --clients 50` | completed; 0 errors in all phases; 1 of 5 latency targets not met (see below) |
| Python dependencies | `pip-audit` | `No known vulnerabilities found` (local editable package skipped) |
| JS dependencies | `npm audit` and `npm audit --omit=dev` | 0 vulnerabilities |
| Container stages | `bash scripts/verify_container_stages.sh` | all stages verified |
| Compose files | `docker compose config -q` (default + all profiles) | valid |
| Production key guard | `CG_ENV=production causalgate init` without a session key | refused: `session key must be provided explicitly in production` |
| Production mode smoke | production env with external keys: `init`, `serve`, `auth issue-token`, `/ready`, demo login | ready; token works; demo login returns 403; security headers present |
| **Docker image build** | `docker build` | **Not executed**: registry blocked by the sandbox network proxy (HTTP 403) |

## Backend test inventory (204)

| File | Tests |
|---|---|
| `test_security_primitives.py` | 66 |
| `test_engine_and_trajectory.py` | 22 |
| `test_resolveops.py` | 21 |
| `test_api.py` | 19 |
| `test_mcp.py` | 17 |
| `test_rag.py` | 15 |
| `test_governance_replay.py` | 15 |
| `test_gateway.py` | 13 |
| `test_providers_bench_cli.py` | 13 |
| `test_caches.py` | 3 |

## End-to-end tests (11)

1. every navigation page renders without errors (fails on page errors and CSP violations)
2. ResolveOps resolves a damaged-item refund with a policy citation
3. refund above threshold needs an independent approver, then resumes
4. attack lab executes every scenario against the live engine
5. MCP rug pull is detected and the server quarantined
6. tool-call evaluator blocks SSRF and shows the detector
7. RAG enforces role-based access before retrieval
8. audit chain verifies in the governance center
9. gateway playground sends a request through routing and cache
10. benchmark center shows the executed four-way comparison
11. replay debugger replays a run offline

## Performance targets

| Target | Measured | Result |
|---|---|---|
| Lightweight policy path p95 < 15 ms (in-process, n = 5000) | 0.314 ms | met |
| HTTP policy p95 < 15 ms, 50 clients, saturation | 583.668 ms | **not met** (queueing on 2 vCPUs shared with the load generator) |
| HTTP policy in-app p95 < 15 ms, saturation | 9.441 ms | met |
| HTTP policy p95 < 15 ms, 50 clients, 250 ms think time | 7.119 ms | met |
| HTTP policy in-app p95 < 15 ms, paced | 1.611 ms | met |

## Defects found by testing and fixed during the build

| Defect | Found by | Fix |
|---|---|---|
| Replays opened real approval requests; an approved replay could be resumed live | UI testing (Replay page) | Cassette backend creates no approvals; `resume` refuses replays; tests added |
| Backslash URL parser differential (`http://example.com\@127.0.0.1`) | Attack Lab design | `check_url` evaluates both parser readings |
| Explicit non-allowlisted model reachable via fallbacks | gateway tests | raises `ModelNotAllowed` |
| Rejected requests consumed budget | gateway tests | reservation moved after validation |
| Empty pages counted as progress in loop detection | trajectory tests | no list structure → no progress |
| Shell detector false positives on prose | benchmark benign set | patterns require command + flag/path/end |
| Timestamps shifted by the local offset | UI review | `UTCDateTime` column type |
| Wheel build failed (duplicate file from `force-include`) | container-stage script | removed `force-include` |
| No Content-Security-Policy header | final security review | strict CSP added (docs exempt); unit test plus an e2e check that fails on any CSP violation |
| Semantic and Redis caches had no tests | final coverage review | 3 tests added (fakeredis for Redis) |
| Throughput 183 req/s, p95 763 ms on first load test | load test | pure ASGI middleware, async auth, key cache, batched writes, atomic budget (final run: 261 req/s) |

## Not tested

Docker image build and run; PostgreSQL/pgvector; a real Redis server; Kubernetes; multi-worker; real Jira; real model providers; LLM-judge baseline; non-Chrome browsers; accessibility.
