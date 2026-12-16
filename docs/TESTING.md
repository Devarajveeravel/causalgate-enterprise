# Testing strategy

All results quoted here come from runs in the development environment on 2026-12-16 (tests, lint, types, e2e, Attack Lab and container-stage checks on commit `49713fa`; the benchmark and load test on commit `3319142`; the application changes in between are the Content-Security-Policy header and test-only changes). The full log summary is in [reports/TEST_REPORT.md](reports/TEST_REPORT.md).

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
| Optional caches | pytest + fakeredis | 3 | Semantic cache partitioning per team and model, threshold, TTL, eviction, never stores PII prompts; Redis exact cache round-trip, TTL and fail-open on outage |
| **Backend total** | | **204** | |
| End-to-end (browser) | Playwright (system Chrome) | 11 | Every page renders with no page errors or CSP violations; ResolveOps refund with citation; approval by a second user then resume; Attack Lab run; rug pull quarantine; SSRF blocked in the evaluator; RAG role isolation; audit verify; gateway playground; benchmark center; replay |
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
make attack-lab
.venv/bin/causalgate bench --no-judge            # baseline C needs a local Ollama model
make load-test
.venv/bin/pip-audit && (cd web && npm audit)
bash scripts/verify_container_stages.sh         # when the Docker registry is unreachable
```

Test isolation: each pytest session builds a fresh data directory, seeds synthetic data, and uses development keys generated into that temporary directory. Nothing touches the network except `httpx.MockTransport`-backed provider tests and loopback servers.

## Design choices

- **Attacks are tests.** Every Attack Lab scenario executes against the live engine, MCP gateway, RAG service or audit log. A scenario passes only when the expected decision *and* the expected detector fire.
- **Benign controls are tests too.** 12 benign Attack Lab scenarios and 95 benign benchmark scenarios catch over-blocking. The benchmark reports the 6 benign cases CausalGate gets wrong instead of hiding them.
- **Protocol tests use the official SDK client**, not hand-built JSON, so they reflect what a real MCP client sends.
- **Bugs found by testing got tests.** For example, the replay-approval issue (see SECURITY_REPORT) is covered by `test_replay_with_new_policy_explains_changed_decision` and the resume refusal assertions.

## Not covered

PostgreSQL/pgvector execution, a real Redis server (fakeredis only), the real Docker image build, multi-worker deployments, a real Jira instance, real LLM providers (mocked transports only), the LLM-judge baseline, browsers other than Chrome, and accessibility audits. See LIMITATIONS.
