# Test report

**Release:** v1.3.2 (pre-deployment release candidate). **Date:** 2026-12-23 (IST). **Baseline:** v1.3.1 `c1d9ff6`
(archive SHA-256 `30f293f8...4363e`, verified before any change).

**Environment:** Linux (gVisor sandbox), Intel Xeon @ 2.30 GHz x 2 vCPU, 8 GB, Python 3.12.3, Node 22.23.5, system
Chrome for Playwright, PostgreSQL 16.15 + pgvector, Redis 7.0.15, Docker 29.10.1, nginx 1.24.0. No GPU, no LLM, no
Windows host.

Every row is a command that was executed, with its actual exit code and counts. Skips are listed with reasons. The full
per-command table (versions, log paths, what each result proves and does not prove) is section E of
`docs/reports/RELEASE_1.3.2_REPORT.md`; logs are in the evidence bundle delivered with the archive.

## 1. Summary (final tree)

| Check | Command | Exit | Result |
|---|---|---|---|
| Backend, SQLite | `pytest -rs` | 0 | **622 passed, 5 skipped** (each skip needs PostgreSQL and/or Redis) |
| Backend, PostgreSQL 16 + Redis 7 | `CG_TEST_POSTGRES_URL=... CG_TEST_REDIS_URL=... pytest --cov` | 0 | **627 passed, 0 skipped**; line coverage 88%; security modules 87-100% (rate limiter 100%) |
| Lint, format, types, compile | `ruff check`, `ruff format --check`, `mypy src`, `tsc -b --noEmit`, `compileall` | 0 | clean (194 files; 112 source files typed) |
| Browser: dashboard + API | `npx playwright test` | 0 | 23/23 |
| Browser: two origins / public demo | `-c playwright.crossorigin.config.ts` / `-c playwright.publicdemo.config.ts` | 0 | 4/4 / 3/3 |
| Browser: static showcase + accessibility | `-c playwright.static.config.ts` | 0 | 6/6 (4 recorded-data tests; axe-core WCAG 2.1 AA on 14 views: 0 critical/serious; keyboard test) |
| Browser: GitHub Pages build | `build-pages.sh` + `-c playwright.pages.config.ts` | 0 | 3/3 |
| Attack Lab | `causalgate attack-lab` | 0 | 51/51 (39/39 malicious stopped, 0/12 benign blocked) |
| SSRF regression set | `python scripts/eval_ssrf_hostforms.py` | 0 | 77/77 hostile, 17/17 benign, 0 exceptions (1.3.1: 54/77, 17/17, 1) |
| Evaluation program | `CG_INJECAGENT_DIR=... causalgate eval-program --trials 3` | 0 | scorecard identical to 1.3.0 on 23/24 rows (all detection rows); latency row differs (host noise) |
| GovernBench | `govbench run --plugin ...` + `scripts/govbench_compare.py` | 0 | reproduced: 15 entries, all tracks identical apart from timing |
| Load (SQLite, PostgreSQL, PostgreSQL + Redis) | `scripts/load_test.py --trials 3 --server-cpus 0 --generator-cpus 1` | 0 | 0 errors in every run; paced p95 4.5-6.1 ms (MET); saturation p95 214-336 ms (NOT MET); same-day 1.3.1 overlaps |
| Public-demo abuse | `python scripts/public_demo_abuse_test.py` | 0 | 6/6 expectations (flood 2,816/3,000 refused, bystander 25/25, 4/10 streams, burst 6, healthy, RSS 172 -> 193 MiB) |
| API fuzzing | Schemathesis 4.36.3 (CI command) | 0 | 6,677 requests on 98 operations, 0 server errors |
| Container image | `docker build` (substitute local bases) | 0 | `causalgate-enterprise:1.3.2`, label version 1.3.2; ready 3.2 s cold / 3.1 s warm; 143 MiB idle |
| Container profiles | `scripts/test_container_profiles.sh causalgate-enterprise:1.3.2` | 0 | **33/33** (adds production HSTS/permissions-policy) |
| nginx edge | `scripts/test_nginx_proxy.sh` | 0 | **22/22** (adds "exactly one HSTS header") |
| Stage equivalence | `scripts/verify_container_stages.sh` | 0 | ALL STAGES VERIFIED |
| Manifests / workflows / scripts | `kubernetes-validate --strict`, `docker compose config -q`, actionlint 1.7.12, shellcheck | 0 | 14 resources valid; compose and public-demo profile valid; workflows clean; all scripts clean |
| Vercel modes | `node web/scripts/configure-vercel.mjs static|backend --api-origin ...` | 0 / 2 | static: `connect-src 'self'`; backend: exactly the API origin; `*` and `http://` origins refused (exit 2) |
| Deployment preflight | `causalgate preflight --profile public-demo` (Render settings) | 0 | `RESULT: READY (0 fail, 0 warn)`, `NOTE storage`; Live enabled -> exit 1 |
| Release preflight | `python scripts/release_preflight.py --archive <zip>` | 0 | section 9 |
| SAST | Bandit 1.9.4 | 0 | 0 high, 0 medium, 27 low |
| Dependencies | `pip-audit`, `npm audit` (2026-12-23) | 1 / 0 | Python: 1 advisory (Pillow, not reachable, accepted); npm: 0 |
| Secrets | detect-secrets 1.5.0 over every changed file | 0 | placeholders, test fixtures, hashes and the AWS documentation key only |
| SBOM | cyclonedx-bom, `npm sbom` | 0 | CycloneDX 1.6 (150 components) / 1.5 (46 components) |

## 2. Regression tests added in 1.3.2

`tests/test_ssrf_hostforms.py` (107), `tests/test_ratelimit.py` (+13), `tests/test_preflight.py` (18),
`tests/test_release_preflight.py` (4), `tests/test_scenario_cards.py` (20), `tests/test_public_demo_routes.py` (1),
`tests/test_api.py` (+1 production HSTS, header assertions extended), `tests/test_public_demo.py` (pause added), browser
`web/e2e-static/a11y.spec.ts` (2). Changed expectation: `tests/test_scenarios.py` evidence version `1.0.0 -> 1.0.1`
(the card was intentionally re-versioned). No assertion was weakened; no test was deleted or skipped to pass.

Defects found by the new tests during this release: the production HSTS bug (the container check failed, then a unit
test reproduced it), and the evaluation runner's crash on a malformed port (F-10).

## 3. Not executed, and why

| Item | Reason | Instead |
|---|---|---|
| GitHub Actions on GitHub, Pages/Render/Vercel deployments | no account or repository connected; the brief forbids deploying | workflows linted; builds, serving rules and settings exercised locally |
| Windows / PowerShell | no Windows host; PowerShell download not permitted | Linux twin `preflight.sh` run; exact owner-side commands in DEPLOY_QUICKSTART |
| Official Docker Hub base images | registry unreachable | substitute local bases; CI builds with the official ones |
| Trivy, CodeQL, Semgrep | scanner binaries may not be downloaded and executed here | CI jobs configured; Bandit, pip-audit, npm audit, detect-secrets, Schemathesis run |
| Real IdP, hardware HSM, live OTel collector, real LLM provider, LLM judge, RAGAS/ToolEmu/BFCL/tau-bench with a model | not available; no paid services | mock IdP, SoftHSM, in-memory exporter, mock provider; reported NOT EXECUTED |
| Kubernetes on a cluster | no cluster | strict schema validation only |
| Base-image builder after its shellcheck fix | rebuilds base images from scratch | syntax and shellcheck clean; images from the previous run used |
| Independent security assessment | cannot be self-certified | checklist in the release report |

## 9. Release re-verification from the extracted ZIP

Archive `causalgate-enterprise-1.3.2-0c31b1c.zip` (pass 1, SHA-256 `7116dbf7493402bf30148bb8dc2281cf2a5fe83543b349dc671dcc8219eef6f1`,
775 files) was extracted into an empty directory and checked there with a fresh virtual environment from
`requirements.lock` and a fresh `npm ci`. Nothing from the working tree was used (PostgreSQL, Redis and Docker were the
same local services).

| Check | Exit | Result |
|---|---|---|
| `scripts/verify_release.py` | 0 | 9/9 PASS, `RESULT: VERIFIED` |
| `scripts/release_preflight.py --archive` (in the repository at the archive's commit) | 0 | `RESULT: READY TO RELEASE`: 14 version declarations agree, clean tree, required files and release report present, no forbidden files, sidecar/CRC/manifest/version/commit/name match |
| `scripts/dev.sh --skip-frontend --port 8132` | 0 | installed, seeded, served; `/health` reports 1.3.2 |
| ruff, mypy | 0 | clean |
| `pytest` (SQLite) | 0 | **622 passed, 5 skipped** |
| `pytest --cov` (PostgreSQL 16 + Redis 7) | 0 | **627 passed, 0 skipped** |
| Browser suites (fresh `npm ci`) | 0 | dashboard 23/23, cross-origin 4/4, public demo 3/3, static + accessibility 6/6, Pages 3/3 |
| Attack Lab / SSRF set / GovernBench verify | 0 | 51/51 / 77/77 + 17/17 / ok |
| `scripts/public_demo_abuse_test.py` | 0 | 6/6 expectations (2,816/3,000 refused, 4/10 streams) |
| `causalgate preflight --profile public-demo` | 0 / 1 | READY with the Render settings; `FAIL live-plane` and exit 1 with the Live plane enabled |
| `docker build` from the extracted tree + `test_container_profiles.sh` | 0 | image label 1.3.2, user 10001; **33/33** |
| `test_nginx_proxy.sh` | 0 | **22/22** (first attempt 20/22 because the dashboard build had been deleted before the image build; rebuilt, then 22/22) |
| detect-secrets over every file in the archive, compared with the 1.3.1 archive | 0 | 5 new (file, type) pairs, all known benign: a `user:password` URL template, SHA-256 hashes in the SSRF results and runner, a test keyword; the only Stripe-format value is the frozen heldout-v2 entry |

The final archive differs from pass 1 only in this report and `RELEASE_1.3.2_REPORT.md`, which record these results
(file-by-file comparison in the delivery note).
