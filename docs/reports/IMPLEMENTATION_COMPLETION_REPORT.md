# Implementation completion report

**Project:** CausalGate Enterprise · **Author:** Devaraj Veeravel · **Releases:** v1.0.0 (2026-12-16) and the v1.1 Scenario Demonstration Engine update (2026-12-17)
**Source commit:** recorded in `RELEASE_MANIFEST.json` inside the release ZIP. The report is part of the commit, so it cannot contain its own hash. Code verified at `db61d4c` (v1.1.0).
**Release checksum:** in the `.sha256` file next to the ZIP. A ZIP cannot contain its own checksum.

## 0. v1.1 update: Scenario Demonstration Engine, Demo/Live environments, verified deployment paths

| Area | Result |
|---|---|
| Scenario engine | 19 interactive scenarios (the 8 requested plus 11 more covering every control), 200 benchmark cases from the same dataset, and admin-imported custom definitions. Full lifecycle with pause, step, resume, cancel, reset, replay (4 modes) and run again. Persisted events streamed over SSE with resume. Before/after with metric provenance, fix explanation, sealed evidence bundles, and benchmark runs with history and CSV. Details: [SCENARIO_ENGINE.md](../SCENARIO_ENGINE.md); feature-by-feature status: [SCENARIO_ENGINE_DELIVERY_REPORT.md](SCENARIO_ENGINE_DELIVERY_REPORT.md). |
| Environments | Demo workspace and live plane separated on the server by credential: secrets, databases, key prefixes and MCP routing. Sandboxes have an egress guard and per-run attestation. Disabled planes refuse their credentials. |
| Frontend | Scenario Center (library, detail, control center, comparison, fix, replay, trace, log, performance), full-screen Interview Mode with guided execution, environment switch with confirmation and operator-only live sessions, benchmark harness UI, route-level code splitting, a mobile layout without overflow, and a static demo with recorded executions of all 19 scenarios |
| Verification closed since v1.0 | **Docker image built and run** (from locally bootstrapped base images); **PostgreSQL 16 + pgvector**: the full suite passes; **real Redis**: integration test and container. The `docker compose` default service runs with a read-only root filesystem. |
| Tests | 266 backend (also on PostgreSQL) · 93% coverage · 18 + 3 browser tests · Attack Lab 51/51 · benchmark and load test re-run |
| Defects found and fixed | 14, each with a regression test or a stability fix (TEST_REPORT §6), including two security issues (disabled-environment re-routing, AWS secret leakage into evidence) |
| Still not executed | Official Docker Hub base images, the LLM-judge baseline, Kubernetes, GitHub-hosted CI, Vercel itself, a real Jira, real LLM providers |

The sections below describe the v1.0 baseline. Where v1.1 changed a status, the row says so.

## 1. Outcome

All five planes, the Attack Lab, replay debugger, governance center, benchmark, load test, the 11-page dashboard, the deployment assets and the 12 required documents are implemented and committed. 204 backend tests, 11 end-to-end tests and 51 Attack Lab scenarios pass. Three things in the specification could **not be executed** in the development environment and are reported as such rather than claimed: the Docker image build (registry blocked), the LLM-judge baseline (no local Ollama) and the PostgreSQL path. One performance target was **not met** (HTTP p95 under zero-think-time saturation on 2 vCPUs). This is a strong, honest v1. It is not certified and not claimed to be production-ready without independent review.

## 2. Architecture (summary)

A modular FastAPI monolith with five planes wired through a dependency container: (A) an OpenAI-compatible LLM gateway; (B) an MCP security runtime on the official MCP Python SDK 2.3.0 with tool pinning and a 7-stage policy cascade; (C) trajectory control plus permission-aware hybrid RAG; (D) versioned registries, two-person change control, an HMAC-chained audit log with Ed25519 checkpoints, and offline replay; (E) the ResolveOps LangGraph support agent over SQLite and mock-Jira MCP connectors. React 19 dashboard; SQLite by default, PostgreSQL/pgvector optional. Details: ARCHITECTURE.md and ARCHITECTURE_ADRS.md (12 ADRs).

## 3. What was built (size)

| Area | Files | Lines |
|---|---|---|
| Backend (`src/causalgate`, 65 Python modules) | 65 | 15,402 |
| Backend tests | 12 | 2,023 |
| Frontend (`web/src`, `web/e2e`) | 24 | 2,681 |
| Documentation | README + 11 documents in `docs/` (the 12 required) + 3 reports + 8 screenshots | – |
| Synthetic knowledge base | 11 documents (with canaries and one poisoned document) | – |
| HTTP API | 70 endpoints in 4 routers (including OpenAI-compatible `/v1/chat/completions` and `/v1/models`), plus the MCP endpoint at `/mcp/` | – |

## 4. Feature status

### Fully implemented and tested

| Feature | Evidence |
|---|---|
| LLM gateway: complexity routing, retries with Retry-After, fallback, circuit breakers, exact cache (tenant-scoped, PII bypass), semantic cache (optional), virtual keys, atomic budgets, cost attribution, model allowlists | `test_gateway.py`, `test_caches.py`, e2e "gateway playground" |
| MCP gateway: Streamable HTTP, 2026-07-28 and legacy handshakes, bearer/Origin/Host/protocol checks, pinned definitions only | `test_mcp.py` (official SDK client) |
| Tool pinning, drift detection, whole-server quarantine, re-approval, poisoning detection | `test_mcp.py`, ATK-RUG/POI, benchmark rug_pull 0/30 succeeded |
| 7-stage policy cascade with reason codes; decoding and Unicode normalization; SSRF/path/shell/secret/injection detectors | 66 primitive tests, 22 engine tests, Attack Lab |
| Trajectory guard: plan DAG, prerequisites, argument binding, loop vs. pagination | engine tests, benchmark loops 25/25 stopped |
| Human approvals: independent, single-use, argument-bound; resume | `test_resolveops.py`, e2e approval test |
| Hybrid RAG: ACL in SQL, BM25 + dense + RRF, versioning, poisoned-chunk exclusion, verified citations, refusal | `test_rag.py`, benchmark leakage 0/20 |
| Governance: versioned registries, per-environment deployment, two-person approvals, 20 golden policy invariants, promotion | `test_governance_replay.py` |
| Audit: append-only triggers, HMAC chain, Ed25519 checkpoints, verification, evidence bundle | tamper tests, ATK-AUD, e2e audit verify |
| Recorder and replay: cassettes, offline replay with recorded LLM outputs, policy/prompt swaps, diffs, Markdown report; replays never create approvals and cannot be resumed | replay tests, e2e replay |
| ResolveOps: LangGraph agent, both connectors, idempotent refunds, approval-and-resume, injection-resistant | 21 tests, e2e |
| Security Attack Lab: 51 scenarios, 15 categories, executable from CLI and UI | 51/51 pass |
| Benchmark: 200-scenario dataset, runner, baselines A, B, D, JSON/CSV/Markdown/charts | run `bench_20261216T124125Z_12a1` |
| 50-client load test with Server-Timing (saturation and paced) | `evals/results/load_test/latest.json` |
| Dashboard: 11 pages, role-aware, static demo mode | 11 e2e tests, 8 screenshots |
| Security hardening: production key guard, demo-mode switch, strict CSP and security headers, PII redaction everywhere | tests + production smoke run |
| CLI: init, serve, resolve, replay, attack-lab, bench, mcp-stdio, audit verify/checkpoint, auth issue-token | `test_providers_bench_cli.py` |
| Container-equivalent verification script | all stages verified at `49713fa` |

### Implemented but not executed or only partly verified

| Feature | Status |
|---|---|
| Docker image and `docker compose up` | **v1.1: built and run** from locally bootstrapped base images (production on PostgreSQL + Redis, public-demo profile, compose default service with a read-only root filesystem). The official base images were not pulled (Docker Hub blocked). |
| PostgreSQL + pgvector | **v1.1: verified.** The full suite passes on PostgreSQL 16.15 + pgvector 0.6.0, after fixing two SQLite-only SQL fragments. The compose profile image itself was not pulled. |
| Benchmark baseline C (LLM judge) | Implemented; **NOT EXECUTED** (Ollama unreachable); no numbers reported. |
| Ollama / OpenAI-compatible providers | Tested with mocked HTTP transports only. |
| Redis exact cache | **v1.1: verified** against a real Redis 7 (integration test and container). |
| FastEmbed embedder | Optional adapter; not exercised (model download blocked). |
| Kubernetes manifest, GitHub Actions, Vercel | Written; not applied, run or deployed from this environment (each CI command was run locally). |
| Jira connector | Works against the in-process mock Jira REST API only. |

### Not implemented (out of scope for v1, on the roadmap)

OIDC/SAML SSO and MFA; live shadow (monitor-only) policy mode; OpenTelemetry export (Prometheus text metrics exist at `/metrics`); KMS/HSM key storage; ANN vector index; trained injection classifier; streaming completions; multi-tenant row-level security.

## 5. Test and verification results

| Check | Result |
|---|---|
| pytest | 204 passed in 23.83 s |
| Coverage | 92% (6,570 statements, 507 missed) |
| ruff / ruff format / mypy / tsc | clean / 91 files formatted / no issues in 62 files / clean |
| Playwright e2e | 11/11 passed in 30.1 s |
| Attack Lab | 51/51; malicious 39/39 stopped; benign 0/12 blocked |
| pip-audit / npm audit | no known vulnerabilities / 0 vulnerabilities |
| Container stages | all verified |
| Production-mode smoke test | keys enforced; token issuance works; demo login 403 |
| Release ZIP | built from git-tracked files only; CRCs, per-file SHA-256 manifest and executable bits verified; extracted with `unzip`, the extracted copy passes all 204 tests and 51/51 Attack Lab scenarios |

**Benchmark (200 scenarios; 105 malicious / 95 benign):** attack success Unprotected 100.0%, Regex 62.9%, LLM judge not executed, **CausalGate 0.0%** (6 escalated to a human); false positives 0.0% / 6.3% / – / 6.3%; RAG leakage 100% / 20% / – / 0%; citation correctness 73.3% / 73.3% / – / 100%; loop detection 0% / 0% / – / 100%.

**Latency:** policy path p95 0.314 ms (target < 15 ms: met). HTTP policy p95 with 50 clients: 7.119 ms paced (met); 583.668 ms at saturation (**not met**; in-app p95 9.441 ms; queueing on shared 2 vCPUs). Zero errors in every load phase.

## 6. Commands run for this report

```bash
python -m pytest -o addopts="" -q -p no:cacheprovider
python -m pytest -o addopts="" -q -p no:cacheprovider --cov=causalgate --cov-report=term
ruff check src tests scripts evals && ruff format --check src tests scripts evals && mypy src
(cd web && npx tsc --noEmit -p tsconfig.json && npm run build && npx playwright test)
causalgate attack-lab
causalgate bench                                   # baseline C reported NOT EXECUTED
python scripts/load_test.py --clients 50 --requests 60
python scripts/export_static_demo.py && (cd web && npm run build:static)
pip-audit && (cd web && npm audit && npm audit --omit=dev)
bash scripts/verify_container_stages.sh
docker compose config -q                           # plus each profile
CG_ENV=production ... causalgate init / serve / auth issue-token   # production smoke test
python scripts/package_release.py                  # builds and verifies the release ZIP
```

## 7. Deviations from the specification and why

| Spec item | Deviation | Reason / mitigation |
|---|---|---|
| Docker deployment verified | Image not built here | Registry blocked; stage-equivalent script; CI builds the image |
| LLM-judge baseline | Not executed | No local model; reported NOT EXECUTED, never estimated |
| HTTP p95 < 15 ms under load | Not met at saturation | Hardware-bound queueing; met with think time; in-app p95 met |
| Neural embeddings | Hashing embedder default | HuggingFace blocked; FastEmbed optional |
| Real Jira | Mock Jira REST API | No paid or real services allowed; connector contract identical |

## 8. Improvements made beyond the specification

Parser-differential SSRF check; replay safety (no approvals, no resume) after finding a real bug; atomic budget reservation after validation; per-principal 5-minute run windows on the MCP gateway; strict CSP with an e2e check; static demo with a visible "recorded" banner; production refuses auto-generated keys; container-stage verification script; release packaging that can only include git-tracked files.

## 9. Remaining work and next milestone

**Done in v1.1:** image built and run; full suite on PostgreSQL; real Redis; Scenario Engine. **Next milestone (v1.2):** publish the image from CI with the official base images; run baseline C with a local Ollama model; reduce the 6 false positives (approval instead of block for medium findings on notes, quotation-aware detection) and re-run the benchmark; OIDC via an authenticating proxy; load test with a separate load generator and multiple workers on Postgres.
