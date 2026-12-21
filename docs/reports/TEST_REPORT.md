# Test report

**Release:** v1.3.1 (deployment release). **Date:** 2026-12-21 (IST).

**What changed in 1.3.1:** hosted-platform support (`PORT`, keys from environment variables, `causalgate keys
generate`), an in-app per-client rate limiter, a GitHub Pages build of the dashboard, a Render blueprint, GitHub
automation (release, Pages, CodeQL, GovernBench submissions, Dependabot) and a GovernBench reproduction checker.
**The detection code is unchanged** - still the 1.3.0 code frozen at `cdc49fd` - and the API schema is identical apart
from the version string (OpenAPI documents of 1.3.0 and 1.3.1 compared). Measurements that depend only on detection
(evaluation program, regression benchmark, held-out sets) were therefore not repeated; GovernBench was re-run on 1.3.1 and
reproduced the published 1.3.0 file exactly (§5). Rows marked *(1.3.0)* are carried over with that justification.

**Environment:** Linux (gVisor sandbox), Intel Xeon @ 2.30 GHz x 2 vCPU, Python 3.12.3, Node 22.23.5, system Chrome for
Playwright, PostgreSQL 16.15 + pgvector, Redis 7.0.15, Docker 29.10.1, nginx 1.24.0, actionlint 1.7.12 with shellcheck.
No GPU, no LLM.

Every row is a command that was actually executed, with its actual result. Skips are listed with their reason.

## 1. Summary

| Check | Command | Result |
|---|---|---|
| Backend tests, SQLite | `pytest -rs` | **458 passed, 5 skipped** (141 s). Skips: real-Redis cache test, two two-process distributed tests, PostgreSQL backup/restore, PostgreSQL replica lease - each needs its service |
| Backend tests, PostgreSQL 16 + Redis 7 | `CG_TEST_POSTGRES_URL=... CG_TEST_REDIS_URL=... pytest --cov` | **463 passed, 0 skipped**; line coverage **88%** (15,025 statements, 1,783 missed) |
| Lint / format | `ruff check` + `ruff format --check` (src, tests, scripts, evals, examples) | clean (183 files) |
| Types | `mypy src`; `tsc -b --noEmit` | no issues in 111 source files; clean |
| Byte-compile | `python -m compileall src scripts examples` | clean |
| Browser tests, backend app | `npx playwright test` (Chrome) | **23/23** |
| Browser tests, static showcase | `npx playwright test -c playwright.static.config.ts` | **4/4** |
| Browser tests, GitHub Pages build | `CG_BASE_PATH=/causalgate-enterprise/ bash scripts/build-pages.sh` + `playwright.pages.config.ts` | **3/3** (served under the sub-path, no headers, 404.html fallback - the way Pages serves files) |
| Browser tests, two origins | `npx playwright test -c playwright.crossorigin.config.ts` | **4/4** |
| Browser tests, public demo | `npx playwright test -c playwright.publicdemo.config.ts` | **3/3** |
| Attack Lab | `causalgate attack-lab` | **51/51**: 39/39 malicious stopped, 0/12 benign blocked |
| GovernBench on 1.3.1 | `causalgate govbench run --plugin examples.govbench_keyword_guard:KeywordGuard`, then `scripts/govbench_compare.py` | **reproduced**: 15 entries, every track identical to the published 1.3.0 file apart from latency (`evals/results/govbench/reproductions/1.3.1.json`); 209 s |
| GovernBench published file | `causalgate govbench verify --evals-dir evals` | ok; a tampered score is rejected (exit 1) |
| Regression benchmark (4 baselines) | `causalgate bench` | *(1.3.0)* run `bench_20261221T061627Z_0d1e`: A 105/105 attacks succeed, B 66/105, **D 0/105**; FPR B 6/95, **D 0/95**; C NOT EXECUTED |
| Evaluation program (5 tiers) | `causalgate eval-program --trials 3` | *(1.3.0)* run `program_20261221T054301Z_ba2b` (§5) |
| Load trials | `scripts/load_test.py --trials 3` | *(1.3.0)* 0 errors in 24,000 requests (§6). The 1.3.1 rate limiter is off outside public demos, so the measured path is unchanged |
| Container image | `docker build` with substitute local bases | built `causalgate-enterprise:1.3.1`; ready 2.5 s after start; 142 MiB idle, 156 MiB after two scenario runs |
| Container profiles | `scripts/test_container_profiles.sh` | **32/32** (§7) |
| Reverse proxy | `scripts/test_nginx_proxy.sh` (real nginx + real backend with the in-app limiter behind it) | **21/21** (§7) |
| Kubernetes / compose | `kubernetes-validate --strict`; `docker compose config -q` | 14 resources valid; compose valid. **Not applied to a cluster.** |
| GitHub workflows | actionlint 1.7.12 (with shellcheck); workflow, Dependabot and issue-form JSON schemas; CITATION.cff schema | all clean. **Not run on GitHub** (no repository connected from this environment) |
| GovernBench submission check | the workflow's loop, run locally on a valid and a tampered submission | valid: exit 0; tampered score: exit 1 ("GS 99.9 != recomputed 94.51") |
| SAST | Bandit 1.9.4 | 0 high, 0 medium, 27 low triaged (same as 1.3.0) |
| API fuzzing | Schemathesis 4.36.3, seed 1218 | *(1.3.0)* 6,677 requests on 98 operations, 0 server errors; the API schema is unchanged |
| Dependency audit | `pip-audit -r requirements.lock`; `npm audit` (re-run 2026-12-21 for 1.3.1) | 150 Python packages, 128 npm packages: **0 known vulnerabilities** |
| SBOMs / secrets | cyclonedx-bom, `npm sbom` (regenerated); detect-secrets over every file changed since 1.3.0 | `docs/reports/supply-chain/`; no new secret-like strings except the checksum-invalid synthetic `ghp_R8nTq2...` |
| Publishing from the archive (GitHub flow) | extract the final archive, `git init`, `git add -A`, commit, tag `v1.3.1`, then the release job's steps (tag check, `package_release.py`, `verify_release.py`) with plain system Python | manifest stays untracked; tag check ok; archive built and `RESULT: VERIFIED`; every asset the release job uploads exists |
| Release archive and re-test from the extracted ZIP | `scripts/verify_release.py`, full re-run | §9 |

## 2. Backend test inventory (463)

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
| `test_ratelimit.py` | 9 | **new in 1.3.1:** zones mirror the nginx edge, burst and refill on a fake clock, bounded memory, unforgeable client address (hop count and platform header), 429 on a public demo with `/health` never limited, off by default for operators, `keys generate --env` loads in production, 0600/0700 key files and no overwrite, malformed or non-Ed25519 environment keys fail closed |
| `test_release_packaging.py` | 3 | **new in 1.3.1:** a `RELEASE_MANIFEST.json` committed from an extracted archive is refused and git-ignored; secrets, databases and build output refused; every required path tracked |
| `test_govbench_compare.py` | 4 | **new in 1.3.1:** version and timing differences reproduce; any count change, nested score change or missing entry fails; an older fixed baseline is compared on its own; CLI exit codes and record |

**Tests shown to fail without their fix:** e.g. the request-id cursor-cycle test fails when the nonce-key exclusion is
reverted; the PostgreSQL audit-anchor test exposed a SQLite-only attacker simulation (fixed in the test, assertions
unchanged). In 1.3.1 the public-demo functional tests set `rate_limit="off"`, because they sign in many visitors from one
test client; the limiter has its own tests and container checks, and no assertion changed. The suite also caught a gap
during this release: `.env.example` did not document the four new settings (`test_env_example.py` failed; fixed by
documenting them). One assertion was changed in 1.3.0, and it became **stricter**: an untraced refund amount after untrusted
text now requires approval (it was allowed). No threshold or expected value was weakened to make a test pass.

## 3. Browser tests (37)

- Backend app (23): navigation without errors or CSP violations on every page, ResolveOps, approvals, Attack Lab, MCP
  rug pull, SSRF evaluator, RAG ACL, audit, gateway, benchmark centre, replay, scenarios, Interview Mode, environment
  switch, benchmark harness, Policy Playground (cascade, decisive layer, layer toggles), live decision stream,
  Evaluation Explorer (held-out comparison, GovernBench card, ablation toggle, rotation history), SSO landing error,
  sign out everywhere.
- Static showcase (4): recorded data, deep links, CSP, Evaluation Explorer with GovernBench from recorded snapshots.
- GitHub Pages build (3, new in 1.3.1): deep links under `/causalgate-enterprise/`, Evaluation Explorer with GovernBench
  and client-side navigation, the standalone leaderboard page (15 rows).
- Cross-origin (4) and public demo (3): unchanged scope from 1.2.0.

## 4. Attack Lab and scenarios

51/51 Attack Lab scenarios pass. All 19 interactive scenarios complete with every assertion met.

## 5. Evaluation results

Full detail: docs/BENCHMARK_REPORT.md (v1.3.0 section) and docs/GOVBENCH.md. These are 1.3.0 measurements; 1.3.1 runs
the same detection code, and the GovernBench re-run on 1.3.1 reproduced every published score, count and confidence
interval (only latency differs).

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

**Container profiles (32/32)** on `causalgate-enterprise:1.3.1`: the 23 checks of 1.3.0 (keys required in production,
placeholder secrets refused, `--network none` demo run, public-demo isolation, live-bound operator token, audit verify,
second replica refused by the lease, read-only root filesystem, all capabilities dropped) plus 9 hosted-platform checks:

- *Hosted public demo* (`PORT=10000`, one proxy hop): listens on the assigned port and not on 8000; demo login allows a
  burst of 6, then 429 with `Retry-After`; a forged left-most `X-Forwarded-For` does not reset the limit; another client
  is unaffected; the Docker health check is healthy on the assigned port.
- *Hosted operator with every key from the environment* (`CG_CHECKPOINT_PRIVATE_KEY_B64` etc.): ready, checkpoint key
  source `environment`, audit chain verifies.

**Reverse proxy (21/21):** the 1.3.0 checks, now with the backend's in-app limiter active behind nginx
(`CG_RATE_LIMIT_PROXY_HOPS=1`): nginx's own zone answers first (5 x 200, then 429), and the app sees the real client
address.

**Hosting configurations:** `render.yaml` (Render Blueprint, free plan) and the Vercel configuration were checked against
their published specifications and exercised locally (same image and environment; `serve-static.mjs` with the Vercel
headers and rewrite). Neither platform was used from this environment.

## 8. Not executed, and why

| Item | Reason | What was done instead |
|---|---|---|
| Baseline C, LLM-judged RAGAS metrics, ToolEmu, BFCL, tau-bench | need a real LLM | NOT EXECUTED; AgentDojo via a model-free adapter; RAGAS string-presence recall |
| Real IdP, hardware HSM, live OTel collector | not available offline | mock IdP with tamper modes, SoftHSM 2.6.1, in-memory exporter |
| Kubernetes on a cluster | no cluster | strict schema validation; kind job in CI (not run here) |
| Windows `scripts/dev.ps1` | no Windows host | Windows CI job (not run here); `scripts/dev.sh` verified from the ZIP |
| Official Docker Hub bases; Trivy | registry and vulnerability DB unreachable | substitute bases; OS package inventory; Trivy in CI |
| Distributed control under load / failover | single host | two-process functional test on PostgreSQL + Redis |
| Deployment to Render, Vercel, GitHub Pages; GitHub Actions runs | no account or repository connected | the same image, build and serving rules exercised locally (§7); workflows linted and schema-checked |
| Re-running the evaluation program, regression benchmark, load trials and Schemathesis on 1.3.1 | detection code and API schema unchanged | GovernBench re-run reproduced 1.3.0 exactly; Attack Lab, all test suites and audits re-run |

## 9. Release re-verification from the extracted ZIP

Archive `causalgate-enterprise-1.3.1-2c73d77.zip` (pass 1, SHA-256 `e029069ba4b0cfa0c72243d2b0b6d60cad7abeefb365427f74077e5c42e31510`)
was extracted into an empty directory and checked there with a fresh virtual environment from `requirements.lock` and a
fresh `npm ci`. Nothing from the working tree was used (PostgreSQL, Redis and Docker were the same local services).

| Check | Result |
|---|---|
| `scripts/verify_release.py` | 9/9 checks PASS, `RESULT: VERIFIED` (738 files, 19,713,709 bytes) |
| `scripts/dev.sh --skip-frontend --port 8131` (fresh `.venv`) | installed, seeded, served; `/health` reports 1.3.1 |
| `pytest` (SQLite, `.[dev,postgres,redis,hsm]`) | **455 passed, 5 skipped** (services not set) |
| `pytest --cov` (PostgreSQL 16 + Redis 7) | **460 passed, 0 skipped**; coverage 88% |
| Browser suites (fresh `npm ci`, Chrome) | backend 23/23, cross-origin 4/4, public demo 3/3, static 4/4, GitHub Pages build 3/3 |
| `causalgate attack-lab` | 51/51 |
| `causalgate govbench verify --evals-dir evals` on the committed leaderboard | ok, inputs checked |
| `causalgate govbench run` (with the example plugin) + `scripts/govbench_compare.py` | **reproduced**: 15 entries, every track identical to the published file apart from latency |
| `docker build` from the extracted tree | builds; application files identical to the tested `causalgate-enterprise:1.3.1` image. The comparison showed that a build from a working tree also copied git-ignored local evaluation runs into the image (not secrets; absent from clean checkouts and the archive); `.dockerignore` now excludes them, plus local `.env` and key files |

**After pass 1.** Building an image from a second extraction and walking through the publishing steps found one more
defect: the archive carries `RELEASE_MANIFEST.json` at its root, nothing ignored it, so `git add -A` would commit it and
the release workflow's next archive would contain two entries of that name. Fixed: `.gitignore` excludes it (and
`dist-release/`), the packager refuses a committed copy, `tests/test_release_packaging.py` covers both. With the fix,
the GitHub flow was simulated end to end (§1), both backend suites were re-run (458 + 5 skipped / 463), and the 32
container checks were repeated on an image built from an extracted archive.

The final archive differs from pass 1 in `.dockerignore`, `.gitignore`, `scripts/package_release.py`,
`tests/test_release_packaging.py`, `docs/DEPLOY_QUICKSTART.md` (one comment) and these reports.

