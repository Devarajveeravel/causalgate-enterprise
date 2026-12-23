# Testing (v1.3.2)

Results quoted for a release come from docs/reports/TEST_REPORT.md, which records the commands, tool versions, exit
codes and counts of the run on the release commit and from the extracted release archive.

## What the tests cover (627 backend tests)

| Area | Files (test count) | What it proves |
|---|---|---|
| Security primitives and detectors | `test_security_primitives` (71), `test_detection_v13` (53), `test_ssrf_hostforms` (107) | canonical JSON, bounded decoding, Unicode normalization, each detector; SSRF host canonicalization on the frozen set `ssrf-hostforms-v1` (77 hostile / 17 benign) and malformed ports as findings |
| Engine, trajectory, approvals | `test_engine_and_trajectory` (22) | every cascade stage, reason codes, plan conformance, prerequisites, argument binding, loops vs pagination |
| MCP gateway | `test_mcp` (17) | official SDK handshake per protocol version, auth/Origin/Host, pinning, drift -> quarantine -> re-approval |
| RAG | `test_rag` (15) | cross-role isolation matrix inside the query, supersession, poisoned chunks, citation verification |
| Governance, audit, replay | `test_governance_replay` (15), `test_audit_anchors` (5) | two-person rule, golden gate, tamper detection, anchors; replays never create approvals and cannot be resumed |
| API and HTTP hardening | `test_api` (23), `test_api_bounds` (6) | auth on every router, RBAC, security headers incl. production HSTS, body limits, no secrets in settings |
| Sessions, OIDC, MFA | `test_sessions_oidc` (21) | revocation, cross-process refresh, OIDC tamper cases against a mock IdP (not a real IdP) |
| Environments and public demo | `test_environments` (16), `test_public_demo` (8), `test_public_demo_routes` (1) | Demo/Live separation, disabled planes refuse credentials; visitors isolated; **every mutating route** refused or sandboxed for visitors, shared state unchanged |
| Rate limiting and keys | `test_ratelimit` (22) | zones mirror nginx, burst/refill, bounded memory, address parsing, IPv6 /64, header fallback, open-stream cap, env keys, key files |
| Deployment and release preflight | `test_preflight` (18), `test_release_preflight` (4), `test_release_packaging` (3) | unsafe settings per profile are flagged (positive and negative), CLI exit codes; version drift, dirty trees, forbidden files and bad archives refused |
| Scenario engine | `test_scenarios` (56), `test_scenario_cards` (20), `test_interactive` (19) | all 19 scenarios end to end with assertions, lifecycle, controls, timeout, isolation, evidence, replay; every card complete |
| Gateway, providers, caches | `test_gateway` (13), `test_providers_bench_cli` (13), `test_caches` (4) | routing, fallback, budgets, cache scope and PII bypass; real Redis when `CG_TEST_REDIS_URL` is set |
| Evaluation | `test_govbench` (13), `test_govbench_compare` (4), `test_eval_program` (8), `test_heldout_frozen` (3), `test_agentdojo_adapter` (2) | GovernBench scoring/verification, reproduction checker, frozen held-out hashes |
| Topology and operations | `test_distributed` (5), `test_topology` (3), `test_operations` (4), `test_tenants` (6) | single-process lease, two-process distributed control, backup/restore (PostgreSQL), tenant provisioning |
| Other | `test_resolveops` (21), `test_telemetry` (2), `test_pkcs11` (2), `test_env_example` (2) | ResolveOps graph, OTel spans (in-memory exporter), SoftHSM signing, every setting documented |

Five tests need services and skip without them, each with its reason: real Redis (1), PostgreSQL + Redis two-process
(2), PostgreSQL backup/restore (1), PostgreSQL replicas (1). With `CG_TEST_POSTGRES_URL` and `CG_TEST_REDIS_URL` set,
nothing is skipped.

## Browser, security and deployment checks

| Check | Command | Scope |
|---|---|---|
| Dashboard against the API | `cd web; npx playwright test` | 23 tests: every page without errors or CSP violations, workflows, Scenario Center, Interview Mode |
| Static showcase + accessibility | `npm run build:static; npx playwright test -c playwright.static.config.ts` | 4 recorded-data tests + axe-core WCAG 2.1 AA on 14 views and a keyboard test |
| GitHub Pages build | `CG_BASE_PATH=/causalgate-enterprise/ bash scripts/build-pages.sh; npx playwright test -c playwright.pages.config.ts` | sub-path routing, deep-link refresh, leaderboard page |
| Two origins / public demo | `-c playwright.crossorigin.config.ts`, `-c playwright.publicdemo.config.ts` | CORS and CSP across origins; visitor isolation in a browser |
| Attack Lab | `causalgate attack-lab` | 51 scenarios: 39 malicious stopped, 12 benign allowed |
| GovernBench | `causalgate govbench run --plugin examples.govbench_keyword_guard:KeywordGuard` + `scripts/govbench_compare.py` | re-run reproduces the published leaderboard |
| SSRF regression set | `python scripts/eval_ssrf_hostforms.py` | frozen host forms, before/after results in `evals/results/ssrf-hostforms-v1/` |
| Public-demo abuse | `python scripts/public_demo_abuse_test.py` | flood vs bystander, stream cap, login burst, memory, against a real server |
| Load | `python scripts/load_test.py --trials 3 --server-cpus 0 --generator-cpus 1` | 50 closed-loop clients, saturation and paced phases |
| API fuzzing | Schemathesis 4.36.3 (command in `.github/workflows/ci.yml`) | `not_a_server_error`, 100 examples per operation, seed 1218 |
| Container / edge | `bash scripts/test_container_profiles.sh causalgate-enterprise:1.3.2`, `bash scripts/test_nginx_proxy.sh` | production profiles, hosted platforms, headers; real nginx in front of a real backend |
| Supply chain | `pip-audit -r requirements.lock`, `npm audit`, Bandit, detect-secrets, cyclonedx | outputs in docs/reports/supply-chain and docs/reports/assurance |
| Preflights | `causalgate preflight --profile ...`, `python scripts/release_preflight.py --archive <zip>` | configuration and release consistency |

## How to run

```bash
make lint typecheck test                                   # ruff, mypy + tsc, pytest with coverage
make test-postgres PG_URL=postgresql+psycopg://postgres:pw@127.0.0.1:5432 REDIS_URL=redis://127.0.0.1:6379/0
make e2e                                                   # builds web/dist, starts the API, runs Playwright
(cd web && npm run build:static && npx playwright test -c playwright.static.config.ts)
make attack-lab
python scripts/release_preflight.py                        # before tagging a release
```

Windows: `powershell -ExecutionPolicy Bypass -File .\scripts\dev.ps1 -SkipFrontend -Check` and
`.\scripts\preflight.ps1` (not executed on a Windows host during release verification).

Test isolation: each test builds a fresh data directory with synthetic data and generated development keys. Nothing
touches the network except loopback servers and `httpx.MockTransport`-backed provider tests.

## Not covered here

Real IdPs, hardware HSMs, a live OpenTelemetry collector, real LLM providers and Jira, the LLM-judge baseline,
Kubernetes on a cluster, GitHub-hosted CI runs, Render/Vercel/Pages deployments, Windows hosts, browsers other than
Chrome, a manual accessibility audit and an independent penetration test. See LIMITATIONS.md.
