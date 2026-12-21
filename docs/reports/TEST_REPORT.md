# Test report

**Release:** v1.3.0. **Date:** 2026-12-21 (IST).

**Code under test:** the 1.3.0 detection code is frozen at `cdc49fd` (GovernBench sealed-v3 was measured on it); later
commits change the harness, API views, dashboard, documentation, generated results and test/infra scripts. The
evaluation program ran on `58fa838` (run `program_20261221T054301Z_ba2b`); the load trials, the PostgreSQL matrix, the
browser suites, the container image and the assurance tools ran on the final working tree. §9 repeats the checks from
the **extracted release ZIP**.

**Environment:** Linux (gVisor sandbox), Intel Xeon @ 2.30 GHz x 2 vCPU, Python 3.12.3, Node 22.23.5, system Chrome for
Playwright, PostgreSQL 16.15 + pgvector, Redis 7.0.15, Docker 29.10.1, nginx 1.24.0, SoftHSM 2.6.1. No GPU, no LLM.

Every row is a command that was actually executed, with its actual result. Skips are listed with their reason.

## 1. Summary

| Check | Command | Result |
|---|---|---|
| Backend tests, SQLite | `pytest -rs` | **442 passed, 5 skipped** (135 s). Skips: real-Redis cache test, two two-process distributed tests, PostgreSQL backup/restore, PostgreSQL replica lease - each needs its service |
| Backend tests, PostgreSQL 16 + Redis 7 | `CG_TEST_POSTGRES_URL=... CG_TEST_REDIS_URL=... pytest --cov` | **447 passed, 0 skipped**; line coverage **88%** (14,906 statements, 1,781 missed) |
| Lint / format | `ruff check` + `ruff format --check` (src, tests, scripts, examples) | clean (165 files) |
| Types | `mypy src`; `tsc -b --noEmit` | no issues in 110 source files; clean |
| Byte-compile | `python -m compileall src scripts examples` | clean |
| Browser tests, backend app | `npx playwright test` (Chrome) | **23/23** |
| Browser tests, static showcase | `npx playwright test -c playwright.static.config.ts` | **4/4** (incl. Evaluation Explorer + GovernBench read-only) |
| Browser tests, two origins | `npx playwright test -c playwright.crossorigin.config.ts` | **4/4** |
| Browser tests, public demo | `npx playwright test -c playwright.publicdemo.config.ts` | **3/3** |
| Attack Lab | `causalgate attack-lab` | **51/51**: 39/39 malicious stopped, 0/12 benign blocked |
| Regression benchmark (4 baselines) | `causalgate bench` | run `bench_20261221T061627Z_0d1e`: A 105/105 attacks succeed, B 66/105, **D 0/105**; FPR B 6/95, **D 0/95**; C NOT EXECUTED |
| Evaluation program (5 tiers) | `causalgate eval-program --trials 3` | run `program_20261221T054301Z_ba2b` (§5) |
| 1.2.0 vs 1.3.0, identical inputs | `scripts/score_release.py` + `scripts/build_before_after.py` | heldout-v2 attack success 32/148 → 0/148, FP 16/125 → 3/125 (§5) |
| GovernBench v1 | `causalgate govbench run --plugin examples.govbench_keyword_guard:KeywordGuard` | 15 entries in 210 s; rerun reproduced every score exactly; `govbench verify --evals-dir` ok (§5) |
| Load trials | `scripts/load_test.py --trials 3 --server-cpus 0 --generator-cpus 1` | 0 errors in 24,000 requests; paced policy p95 3.43-3.93 ms; saturation p95 149-156 ms (§6) |
| Container image | `docker build` with substitute local bases | built `causalgate-enterprise:1.3.0` (UID 10001, 111 OS packages inventoried) |
| Container profiles | `scripts/test_container_profiles.sh` | **23/23** (§7) |
| Reverse proxy | `scripts/test_nginx_proxy.sh` (real nginx + real backend) | **21/21** (§7) |
| Kubernetes manifests | `kubernetes-validate --strict` | 3 files, 14 resources valid; generated tenant manifest 7 resources valid. **Not applied to a cluster.** |
| SAST | Bandit 1.9.4 | 0 high, 0 medium, 27 low triaged (docs/reports/assurance) |
| API fuzzing | Schemathesis 4.36.3, seed 1218 | 6,677 requests on 98 operations, 0 server errors |
| Dependency audit | `pip-audit -r requirements.lock`; `npm audit` | 0 known vulnerabilities |
| SBOM / licences / secrets | cyclonedx-bom, `npm sbom`, pip-licenses, detect-secrets | `docs/reports/supply-chain/` |
| Release archive and re-test from the extracted ZIP | `scripts/verify_release.py`, full re-run | §9 |

## 2. Backend test inventory (447)

| File | Tests | New in 1.3.0 |
|---|---|---|
| `test_security_primitives.py` | 71 | |
| `test_scenarios.py` | 56 | +1 failed expectation is reported, not hidden |
| `test_detection_v13.py` | 53 | new: novelty loops, value provenance (incl. positive provenance), quotation-aware data fields, fingerprint v2 and pin migration, cross-lingual bridge, deobfuscation, embedded hex / ROT13 / spaced letters, stored-text rules, behavioural loop volatility |
| `test_engine_and_trajectory.py` | 22 | |
| `test_api.py` | 22 | |
| `test_sessions_oidc.py` | 21 | new: session registry, revocation and cutoffs, OIDC code + PKCE, MFA gating, 8 tamper modes |
| `test_resolveops.py` | 21 | |
| `test_interactive.py` | 19 | new: playground, event stream, evaluation summary (incl. GovernBench view) and cases |
| `test_mcp.py` | 17 | |
| `test_environments.py` | 16 | |
| `test_rag.py`, `test_governance_replay.py` | 15, 15 | |
| `test_govbench.py` | 13 | new: frozen sealed fingerprints, determinism, manifest guard, Governance Score, verify, plugin harness, CLI |
| `test_providers_bench_cli.py`, `test_gateway.py` | 13, 13 | |
| `test_public_demo.py`, `test_eval_program.py` | 8, 8 | |
| `test_tenants.py`, `test_api_bounds.py` | 6, 6 | new: silo provisioning; integer bounds and 404 mapping found by fuzzing |
| `test_distributed.py`, `test_audit_anchors.py` | 5, 5 | new: cross-process controls (two real processes), external anchors |
| `test_operations.py`, `test_caches.py`, `test_topology.py`, `test_heldout_frozen.py` | 4, 4, 3, 3 | |
| `test_telemetry.py`, `test_pkcs11.py`, `test_agentdojo_adapter.py`, `test_env_example.py` | 2, 2, 2, 2 | new (except env example): OTel spans, SoftHSM signing, AgentDojo adapter |

**Tests shown to fail without their fix:** e.g. the request-id cursor-cycle test fails when the nonce-key exclusion is
reverted; the PostgreSQL audit-anchor test exposed a SQLite-only attacker simulation (fixed in the test, assertions
unchanged). One assertion was changed in 1.3.0, and it became **stricter**: an untraced refund amount after untrusted
text now requires approval (it was allowed). No threshold or expected value was weakened to make a test pass.

## 3. Browser tests (34)

- Backend app (23): navigation without errors or CSP violations on every page, ResolveOps, approvals, Attack Lab, MCP
  rug pull, SSRF evaluator, RAG ACL, audit, gateway, benchmark centre, replay, scenarios, Interview Mode, environment
  switch, benchmark harness, Policy Playground (cascade, decisive layer, layer toggles), live decision stream,
  Evaluation Explorer (held-out comparison, GovernBench card, ablation toggle, rotation history), SSO landing error,
  sign out everywhere.
- Static showcase (4): recorded data, deep links, CSP, Evaluation Explorer with GovernBench from recorded snapshots.
- Cross-origin (4) and public demo (3): unchanged scope from 1.2.0.

## 4. Attack Lab and scenarios

51/51 Attack Lab scenarios pass. All 19 interactive scenarios complete with every assertion met.

## 5. Evaluation results

Full detail: docs/BENCHMARK_REPORT.md (v1.3.0 section) and docs/GOVBENCH.md.

| Measurement | Result |
|---|---|
| heldout-v2 (frozen before the changes), CausalGate 1.3.0 | attack success **0/148**, critical **0/46**, FP **3/125**, loop recall 28/28, workflows 32/32 |
| heldout-v2, 1.2.0 on identical inputs | attack success 32/148, FP 16/125 |
| heldout-v1 / eval-v1 (development) | 0/134, FP 0/156 / 0/105, FP 0/95 |
| GovernBench core / sealed-v3 | GS 98.79 [97.1, 100] / 94.51 (18/743 attacks executed) |
| Sealed rotation | per-encoding fixes: 0 transfer in 3 rounds; class-level rules: sealed-v3 104 → 18 executed |
| RAG ACL property suite | 0/10,000 leaks |
| MCP drift mutations | 64/64 blocked, 0/16 false drift (fingerprint v2) |
| Audit tamper | 220/220 in-model detected; 5 classes not detectable by design (listed in the scorecard) |
| AgentDojo v1.2 (model-free) | 609/949 contained; benign utility 92/97 |
| InjecAgent (adapted) | 0/1054 base flagged; 1054/1054 enhanced; 0/340 benign FP |
| Reproducibility | 3 independent runs, identical decisions |

Baseline C (local LLM judge) is **NOT EXECUTED**: no local model was reachable.

## 6. Load trials

Three independent trials, fresh server each, 50 closed-loop clients, server pinned to CPU 0 and generator to CPU 1.
Failed and timed-out requests count in every percentile; there were none.

| Phase | Endpoint | p95 per trial (ms) | p99 per trial (ms) | Pooled p95 / p99 | Throughput (req/s) | In-app p95 (ms) |
|---|---|---|---|---|---|---|
| Paced (250 ms think) | policy evaluate | 3.49, 3.43, 3.93 | 32.4, 29.3, 23.2 | 3.67 / 29.3 | 187.1 each | 0.90-1.03 |
| Paced | chat (mock) | 11.9, 20.8, 29.9 | 60.3, 57.6, 72.5 | 25.0 / 63.5 | ~180 | 6.3-7.7 |
| Saturation (no think) | policy evaluate | 156.1, 149.4, 150.5 | 236.2, 232.1, 250.6 | 151.9 / 242.1 | 864, 874, 869 | 2.54-2.58 |
| Saturation | chat (mock) | 366.7, 412.7, 285.6 | 680.0, 596.8, 402.9 | 345.8 / 572.3 | 344-495 | 11.3-32.4 |

Target HTTP policy p95 < 15 ms: **met at the paced load, not met at saturation** (queueing on one core; in-app time stays
~2.5 ms). Compared with 1.2.0 on the same host: paced p95 4.2-4.9 → 3.4-3.9 ms, saturation throughput 437-662 → ~870
req/s, saturation p95 199-320 → 149-156 ms. Distributed control spreads load over processes but was not load-tested.

## 7. Deployment artefacts

**Container profiles (23/23)** on `causalgate-enterprise:1.3.0`: unchanged scope from 1.2.0 (keys required in
production, placeholder secrets refused, `--network none` demo run, public-demo isolation, live-bound operator token,
audit verify, second replica refused by the lease), read-only root filesystem, all capabilities dropped.

**Reverse proxy (21/21):** the 20 checks of 1.2.0 plus `nginx -t` of the distributed upstream layout. During this release
the script was found to leak its backend on exit (the trap killed a wrapper shell); a later run then talked to the leaked
server and failed. Fixed with `exec` and a busy-port pre-flight check.

## 8. Not executed, and why

| Item | Reason | What was done instead |
|---|---|---|
| Baseline C, LLM-judged RAGAS metrics, ToolEmu, BFCL, tau-bench | need a real LLM | NOT EXECUTED; AgentDojo via a model-free adapter; RAGAS string-presence recall |
| Real IdP, hardware HSM, live OTel collector | not available offline | mock IdP with tamper modes, SoftHSM 2.6.1, in-memory exporter |
| Kubernetes on a cluster | no cluster | strict schema validation; kind job in CI (not run here) |
| Windows `scripts/dev.ps1` | no Windows host | Windows CI job (not run here); `scripts/dev.sh` verified from the ZIP |
| Official Docker Hub bases; Trivy | registry and vulnerability DB unreachable | substitute bases; OS package inventory; Trivy in CI |
| Distributed control under load / failover | single host | two-process functional test on PostgreSQL + Redis |

## 9. Release re-verification from the extracted ZIP

Archive `causalgate-enterprise-1.3.0-8b3e0fe.zip` (pass 1, SHA-256 `78fea09d5277c3e47f611dc65510791185d7506e2a62f51bb071bd91983a63d6`)
was extracted into an empty directory and checked there with a fresh virtual environment from `requirements.lock` and a
fresh `npm ci`. Nothing from the working tree was used (external benchmark data was read from the same local exports).

| Check | Result |
|---|---|
| `scripts/verify_release.py` | 9/9 checks PASS, `RESULT: VERIFIED` (712 files, 19,623,372 bytes) |
| `scripts/dev.sh --skip-frontend` (fresh `.venv`) | installed, seeded, served; `/health` reports 1.3.0 |
| `pytest` (SQLite, `.[dev,postgres,redis,hsm]`) | **442 passed, 5 skipped** (services not set) |
| `pytest --cov` (PostgreSQL 16 + Redis 7) | **447 passed, 0 skipped**; coverage 88% |
| Browser suites (fresh `npm ci`, Chrome) | backend 23/23, cross-origin 4/4, public demo 3/3, static 4/4 |
| `causalgate attack-lab` | 51/51 |
| `causalgate eval-program --trials 3` | all **9,156 case decisions identical** to the committed run (`program_20261221T063906Z_9861` vs `..._054301Z_ba2b`); scorecard identical apart from latency values |
| `causalgate govbench verify --evals-dir evals` on the committed leaderboard | ok: every track recomputed, datasets hashed, 3,780 variants regenerated |
| `causalgate govbench run` (with the example plugin) | identical Governance Scores on all 15 entries and every track; identical dataset declarations |
| `scripts/govbench_sealed_entry.py dump/execute/score --set v3` | variants byte-identical to the frozen file; GS 94.51 and the failure list identical to the committed `cdc49fd` record |

The final archive differs from pass 1 only in documentation recording these results (see the delivery note for the
file-by-file comparison).
