# Testing strategy

All results quoted here come from runs in the development environment on 2026-12-16/17 on the release commit. The commit hash, exact commands and outputs are in [reports/TEST_REPORT.md](reports/TEST_REPORT.md).

## Test pyramid

| Layer | Tool | Count | What it proves |
|---|---|---|---|
| Unit: security primitives | pytest | 66 | Canonical JSON, decoding depth limits, Unicode normalization, each detector (SSRF, path, shell, secrets, injection, poisoning), PII validators (Luhn, Verhoeff), key loading |
| Unit + integration: engine & trajectory | pytest | 22 | Every cascade stage, reason codes, autonomy classes, plan conformance, prerequisites, argument binding, loop vs. pagination |
| Gateway | pytest | 13 | Routing, fallback, retries, circuit breaker, cache (tenant scope, PII bypass, temperature), keys, atomic budgets, model allowlist |
| MCP protocol | pytest + official SDK client | 17 | Handshake per protocol version, auth/Origin/Host enforcement, pinning, drift → quarantine → re-approval, gateway serves pinned definitions |
| RAG | pytest | 15 | Cross-role isolation matrix, supersession, poisoned-chunk exclusion, citation verification, refusal below threshold |
| ResolveOps | pytest | 21 | Full graph on both connectors, idempotent refunds, approval-and-resume, injected ticket cannot inflate refund |
| Governance & replay | pytest | 15 | Two-person rule, golden gate, promotion, audit tamper detection, replay determinism, policy-diff explanations, replays open no approvals and cannot be resumed |
| HTTP API | pytest + TestClient | 19 | Auth required, RBAC on every router, no secrets in settings, benchmark file allowlist, security headers and CSP |
| Providers, benchmark, CLI | pytest + httpx MockTransport | 13 | Ollama/OpenAI-compatible adapters, fallback from a failing provider, dataset determinism against the committed hash, benchmark runner on a stratified subset, CLI commands |
| Optional caches | pytest + fakeredis / real Redis | 4 | Semantic cache partitioning per team and model, threshold, TTL, eviction, never stores PII prompts; Redis exact cache round-trip, TTL and fail-open (fakeredis); **real Redis server**: shared hits across gateway instances, TTL, PII bypass, outage (runs when `CG_TEST_REDIS_URL` is set) |
| Environments | pytest + TestClient | 10 | Demo session bound to the demo workspace; header cannot move it; forged/demo-auth tokens refused by live; separate secrets and databases; environment-scoped virtual keys; switch needs confirmation and never mints live sessions; simulation settings ignore live credentials; egress guard; sandbox clones isolated; a disabled plane refuses its credentials (sessions, keys, MCP) |
| Scenario engine | pytest + TestClient | 51 | Catalogue and validator (unsafe definitions rejected); **every one of the 19 scenarios** executed end to end with its assertions, isolation attestation, metric kinds and re-evaluation; benchmark cases (incl. a known false positive) as scenarios; lifecycle ordering, no duplicate events, resume; no network during demo runs; approval interrupt/resume and human-wait accounting; step mode, pause, cancel; timeout; handler failure; reset; concurrency limit and isolation; retention; replay modes; evidence labelled, verifiable and secret-free; live rules; HTTP API incl. SSE, evidence, authorization, custom import, benchmark runs |
| **Backend total** | | **266** (265 run by default; the real-Redis test needs `CG_TEST_REDIS_URL`) | |
| Backend on PostgreSQL | pytest with `CG_TEST_POSTGRES_URL` | same 266 | Every test against PostgreSQL 16 + pgvector (one fresh database per test container): tsvector/GIN, pgvector, plpgsql append-only trigger, migrations 0001–0003 |
| End-to-end (browser) | Playwright (system Chrome) | 18 | Every page (12) renders with no page errors or CSP violations; ResolveOps refund with citation; approval by a second user then resume; Attack Lab run; rug pull quarantine; SSRF blocked in the evaluator; RAG role isolation; audit verify; gateway playground; benchmark center; replay. **Scenario Center:** library search/filter; run with live timeline, intervention, before/after, fix and trace; human approval enforced; replay re-run and re-evaluation; Interview Mode guided execution; environment switch with forged and operator-issued live sessions plus a live run; benchmark category run |
| Static demo (browser) | Playwright against the Vercel-equivalent server | 3 | Every page and deep link renders from recorded snapshots; recorded scenario execution with comparison, fix, timeline and replays; read-only Interview Mode |
| Security regression | `causalgate attack-lab` | 51 scenarios | 39 malicious stopped; 12 benign allowed |
| Benchmark | `causalgate bench` | 200 scenarios × 4 baselines | See BENCHMARK_REPORT |
| Load | `scripts/load_test.py` | 50 clients | Saturation and paced modes, zero errors |
| Static analysis | ruff, mypy (pydantic plugin), tsc | – | Clean |
| Dependencies | pip-audit, npm audit | – | No known vulnerabilities at run time |

## How to run

```bash
make test                                        # pytest with coverage
.venv/bin/python -m pytest -o addopts="" -q      # plain summary line
make lint && make typecheck
make e2e                                         # builds web/dist, starts the API on :8799, runs Playwright
make test-postgres PG_URL=postgresql+psycopg://postgres:pw@127.0.0.1:5432 REDIS_URL=redis://127.0.0.1:6379/0
(cd web && npm run build:static && npm run test:e2e:static)   # static Vercel demo in a browser
make attack-lab
.venv/bin/causalgate bench --no-judge            # baseline C needs a local Ollama model
make load-test
.venv/bin/pip-audit && (cd web && npm audit)
make docker-local-base                           # real image build when Docker Hub is unreachable (see DEPLOYMENT §2.1)
bash scripts/verify_container_stages.sh         # stage-equivalent checks without Docker
```

Test isolation: each pytest session builds a fresh data directory, seeds synthetic data, and uses development keys generated into that temporary directory. Nothing touches the network except `httpx.MockTransport`-backed provider tests and loopback servers.

## Design choices

- **Attacks are tests.** Every Attack Lab scenario executes against the live engine, MCP gateway, RAG service or audit log. A scenario passes only when the expected decision *and* the expected detector fire.
- **Benign controls are tests too.** 12 benign Attack Lab scenarios and 95 benign benchmark scenarios catch over-blocking. The benchmark reports the 6 benign cases CausalGate gets wrong instead of hiding them.
- **Protocol tests use the official SDK client**, not hand-built JSON, so they reflect what a real MCP client sends.
- **Bugs found by testing got tests.** For example, the replay-approval issue (see SECURITY_REPORT) is covered by `test_replay_with_new_policy_explains_changed_decision` and the resume refusal assertions. In the Scenario Engine release, every defect found by manual or browser testing first got a test that failed without the fix: re-evaluation after an interactive approval, cancellation before the task starts, disabled-environment re-routing, live RAG leak accounting, and the two SQLite-only SQL fragments found by the PostgreSQL run.
- **Deterministic timing tests.** The timeout test makes a handler hang and asserts that the watchdog stops it, instead of hoping that a scenario is slower than the limit.

## Not covered

Multi-worker deployments, a real Jira instance, real LLM providers (mocked transports only), the LLM-judge baseline (no local model), the official Docker Hub base images (the image was built and run from locally bootstrapped equivalents), Kubernetes, GitHub-hosted CI runs, Vercel itself, browsers other than Chrome, and accessibility audits. See LIMITATIONS.
