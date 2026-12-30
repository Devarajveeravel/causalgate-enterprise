# Release report - CausalGate Enterprise v1.3.2 (pre-deployment release candidate)

Completion report for the pre-deployment engineering, security, test and release gate. **This is a self-verification
by the release owner's build session with executable evidence. It is not an independent certification, audit or
penetration test.** Nothing was deployed, published or pushed; no cloud resource, account or paid service was used.

## A. Executive result

**PASS WITH LIMITATIONS.**

| Profile | Ready? | Basis |
|---|---|---|
| A. Static showcase (GitHub Pages / Vercel) | **Yes** | builds and browser suites pass under the Pages sub-path and as the Vercel static configuration; recorded data re-exported on 1.3.2; no secrets; WCAG 2.1 AA automated checks clean |
| B. Public interactive demo (Render, or Docker + nginx) | **Yes, with the documented conditions** | Live plane cannot run next to a public demo (startup refusal + preflight FAIL); every mutating route refused or sandboxed for visitors with shared state unchanged; visitor isolation, rate limits, stream cap, headers and container profiles verified; volumetric floods need the edge (Cloudflare on Render, or nginx) |
| C. Private operator | **Ready for a controlled deployment test**, not for production use | keys, storage, anchoring, access and MFA conditions enforced or flagged by `causalgate preflight --profile private-operator`; real IdP, HSM and collector not tested here |
| D. Commercial multi-tenant SaaS | **No** | not in scope; no shared-infrastructure tenant isolation, no independent review, no cluster load/failover tests |

Version decision: **1.3.2**, because code changed (two security fixes in detection/limiting, a header fix, new
commands, accessibility fixes). No API route, request or response schema changed; no migration.

## B. Baseline and release identity

| Item | Value |
|---|---|
| Input archive | `causalgate-enterprise-1.3.1-c1d9ff6.zip`, SHA-256 `30f293f8d63d0c7dce86e38130309908a3d410c1cd2e60af8f29d04bcda4363e` - matched; ZIP CRCs OK; `verify_release.py`: 9/9 PASS, VERIFIED (739 files); preserved read-only with an untouched extraction |
| Baseline | v1.3.1, commit `c1d9ff61cc55344929feed7c797ae2a652cf05fe`, clean tree equal to the archive |
| Remediation | branch `rc/1.3.2` from tag `v1.3.1-baseline`; reviewable commits per finding (frozen regression set committed *before* the SSRF fix) |
| Final version | 1.3.2, declared consistently in 14 places (`scripts/release_preflight.py`) |
| Pass 1 | `causalgate-enterprise-1.3.2-0c31b1c.zip`, SHA-256 `7116dbf7493402bf30148bb8dc2281cf2a5fe83543b349dc671dcc8219eef6f1`, 775 files, VERIFIED; fully re-tested from a clean extraction (TEST_REPORT.md section 9) |
| Final archive | pass 1 plus the two reports recording that re-test; name, size, SHA-256, file count, verification result and the file-by-file comparison with pass 1 in the delivery note and the adjacent `.sha256` (an archive cannot contain its own hash) |
| Secret scan | detect-secrets over every changed file: placeholders, test fixtures, hashes and AWS's documentation example key only; `verify_release.py` forbidden-path check passes |

## C. Exact files changed (since `c1d9ff6`)

**Backend**
| Path | What changed | Why | Issue / test |
|---|---|---|---|
| `src/causalgate/mcp_gate/detectors.py` | `canonical_host()` (IDNA dots, NFKC, lower case, trailing dots) applied before every host check; unparsable port -> `SSRF_MALFORMED_URL` | trailing-dot / IDNA SSRF bypass; 500 on malformed port | F-01, F-10 / `test_ssrf_hostforms.py` |
| `src/causalgate/ratelimit.py` | address parsing (`normalize_client`), IPv6 /64 buckets, IPv4-mapped folding, invalid -> peer, all X-Forwarded-For lines, open-stream cap 4 | limiter evasion and stream exhaustion | F-02, F-03, F-04 / `test_ratelimit.py` |
| `src/causalgate/app.py` | Permissions-Policy, COOP; HSTS from the deployment's `CG_ENV` | header parity on hosts without an edge | F-05 / `test_api.py` |
| `src/causalgate/preflight.py` (new), `src/causalgate/cli.py` | `causalgate preflight --profile static|public-demo|private-operator [--json]` | single local configuration check | F-07 / `test_preflight.py` |
| `src/causalgate/__init__.py`, `pyproject.toml` | version 1.3.2 | release | `release_preflight.py` |
| `src/causalgate/scenarios/definitions/09..19_*.yaml` | documentation links; versions 1.0.1 | cards lacked documentation | F-11 / `test_scenario_cards.py` |

**Frontend**
| Path | What changed | Why | Issue / test |
|---|---|---|---|
| `web/src/index.css` | `--color-ink-3` #6b7a96 -> #8794ae | text below 4.5:1 | F-12 / `a11y.spec.ts` |
| `web/src/components/ui.tsx`, `Dag.tsx`, `pages/ScenarioRun.tsx`, `pages/Benchmark.tsx` | scrolling regions focusable and named | keyboard access (WCAG 2.1.1) | F-12 |
| `web/src/pages/Evaluation.tsx` | dropdown labels | unnamed selects (critical) | F-12 |
| `web/package.json`, `package-lock.json` | version 1.3.2; dev dependency `@axe-core/playwright` 4.14.1 | accessibility tests | - |
| `web/public/demo-data/*` | re-exported on 1.3.2 | recorded data must match the release | checklist A |

**Tests**: `tests/test_ssrf_hostforms.py`, `test_preflight.py`, `test_release_preflight.py`, `test_scenario_cards.py`,
`test_public_demo_routes.py` (new); `test_ratelimit.py`, `test_api.py`, `test_public_demo.py` (extended);
`test_scenarios.py` (expected scenario version 1.0.1); `web/e2e-static/a11y.spec.ts` (new).

**Security and deployment**
| Path | What changed | Why |
|---|---|---|
| `deploy/nginx/causalgate-public-demo.conf` | `proxy_hide_header Strict-Transport-Security` | exactly one HSTS header behind nginx |
| `Dockerfile` | `ARG CG_VERSION`, `org.opencontainers.image.version` label | image identifies its version |
| `docker-compose.yml`, `k8s/*.yaml`, `Makefile`, `CITATION.cff`, `.github/ISSUE_TEMPLATE/bug_report.yml` | 1.3.2 | version consistency |
| `scripts/test_container_profiles.sh`, `scripts/test_nginx_proxy.sh` | production header check; single-HSTS check | F-05 |
| `scripts/preflight.ps1`, `scripts/preflight.sh` (new) | read-only prerequisite check with install commands, then the deployment preflight | beginner-followable setup |
| `scripts/build_local_base_images.sh`, `scripts/verify_container_stages.sh` | shellcheck fixes | script hygiene |

**Release and evaluation**: `scripts/release_preflight.py`, `scripts/eval_ssrf_hostforms.py`,
`scripts/public_demo_abuse_test.py` (new); `scripts/package_release.py` (1.3.2 required files);
`evals/datasets/ssrf-hostforms-v1.jsonl` and `evals/results/ssrf-hostforms-v1/` (new); `evals/results/program_1.3.2/`,
`evals/results/load_test/1.3.2/`, `evals/results/load_test/1.3.2-comparison/` (new results; earlier results untouched);
`.gitignore` (allows the new result directories).

**Docs**: `README.md`, `docs/{ARCHITECTURE,BENCHMARK_REPORT,DEPLOYMENT,DEPLOYMENT_CHECKLIST,DEPLOY_QUICKSTART,INTERVIEW_GUIDE,
LIMITATIONS,SCENARIO_ENGINE,TESTING,THREAT_MODEL}.md`, `docs/TROUBLESHOOTING.md` (new),
`docs/reports/{SECURITY_REPORT,TEST_REPORT}.md`, this report, assurance and supply-chain READMEs and outputs.

## D. Security review

Method, the full findings table with fixes and regression tests, reviewed-and-clean areas and accepted risks:
SECURITY_REPORT.md section 1c.

| Severity | Count | Findings | Status |
|---|---|---|---|
| Critical | 0 | - | - |
| High | 1 | F-01 SSRF trailing-dot / IDNA host bypass | fixed; 77/77 on the frozen set; 22 regression tests fail on 1.3.1 |
| Medium | 3 | F-10 malformed port -> 500; F-02 no stream cap in-app; F-03 IPv6 rotation | fixed with regression tests |
| Low | 6 | F-04 header parsing; F-05 headers (incl. the HSTS bug found while fixing it); F-06 release preflight; F-07 deployment preflight; F-11 scenario docs; F-12 accessibility | fixed with tests |
| Informational | 2 | F-08 route-complete visitor test (no defect found); F-09 documentation drift | addressed |

Accepted risks: Pillow advisory GHSA-rr9w-vmjp-9cg9 (no fix released; not in the runtime image; not reachable); the
in-app limiter is per process and not flood protection; SSRF checks are lexical without DNS resolution. Unresolved: none
in the reviewed scope. **No independent penetration test was performed.**

**Critical acceptance gates** (brief section 6): no known critical/high exploitable defect open; no public access to
Live-plane operations (startup refusal, preflight FAIL, container check "live plane reported disabled"); no shared admin
credential (admin refused, test + container + browser); no cross-visitor leakage (route-complete test, cross-visitor
test, browser test); replay never creates or resumes approvals (`test_replay_with_new_policy...`, resume refusal
assertions); RAG ACL isolation matrix passes; no unredacted secrets in evidence (`test_evidence_is_secret_free`) or in the
archive (forbidden-path check, secret scan); no failed critical regression test.

## E. Tests and evidence

Logs and machine-readable outputs: the evidence bundle delivered with the archive (`causalgate-1.3.2-evidence.zip`),
paths below relative to it. Environment: see TEST_REPORT.md.

| Command | Tool / version | Exit | Counts | Log | Proves | Does not prove |
|---|---|---|---|---|---|---|
| `pytest -rs --junitxml` (SQLite) | pytest 9, Python 3.12.3 | 0 | 622 passed, 5 skipped (service-dependent) | `phase5/pytest_sqlite.*` | backend behaviour incl. all regression tests | multi-host behaviour |
| `CG_TEST_POSTGRES_URL=... CG_TEST_REDIS_URL=... pytest --cov` | PostgreSQL 16.15, Redis 7.0.15 | 0 | 627 passed, 0 skipped; 88% lines | `phase5/pytest_postgres.*`, `coverage_postgres.xml` | the same on real PostgreSQL + pgvector + Redis, two-process tests | cluster topologies |
| ruff check / format, mypy, tsc, compileall | ruff, mypy, TypeScript | 0 | clean | `phase5/ruff_*.log`, `mypy.log`, `tsc.log` | static correctness | runtime behaviour |
| Playwright: dashboard, cross-origin, public demo, static+a11y, Pages | Playwright, system Chrome | 0 | 23 / 4 / 3 / 6 / 3 | `phase5/e2e_*.log` | UI workflows, CSP, routing, isolation in a browser; automated WCAG checks | other browsers; manual accessibility audit |
| `causalgate attack-lab` | - | 0 | 51/51 | `phase5/attack_lab.log` | 39 attacks stopped, 12 benign allowed against live components | unseen attacks |
| `scripts/eval_ssrf_hostforms.py` | - | 0 | 77/77, 17/17, 0 exceptions | `evals/results/ssrf-hostforms-v1/` | the fix on the frozen set | robustness against forms not in the set |
| `causalgate eval-program --trials 3` | - | 0 | 23/24 scorecard rows identical to 1.3.0 | `phase5/eval_program.log`, `evals/results/program_1.3.2/` | no frozen detection result moved | independent validation |
| GovernBench run + `govbench_compare.py` | - | 0 | 15/15 entries reproduced | `phase5/govbench_rerun/` (leaderboard, log, reproduction record) | determinism and no regression | robustness beyond the sealed sets |
| `scripts/load_test.py` (5 runs) | uvicorn 0.57, uvloop | 0 | 0 errors | `evals/results/load_test/1.3.2*`, `phase4/` | latency envelope on this host | production hardware performance |
| `scripts/public_demo_abuse_test.py` | - | 0 | 6/6 expectations | `phase4/public_demo_abuse.json` | limiter, stream cap, burst, bounded memory | volumetric DDoS resistance |
| Schemathesis (CI command) | 4.36.3 | 0 | 6,677 requests, 0 server errors | `phase5/schemathesis.txt`, junit | no 5xx on generated requests | absence of logic flaws (it missed F-10) |
| `docker build` + `test_container_profiles.sh` | Docker 29.10.1 | 0 | 33/33 | `phase5/docker_build.log`, `container_profiles.log` | production profiles, hosted settings, headers, read-only root, caps dropped | official base images |
| `test_nginx_proxy.sh` | nginx 1.24.0 | 0 | 22/22 | `phase5/nginx_proxy.log` | the public-demo edge in front of a real backend | your TLS certificate and DNS |
| `verify_container_stages.sh` | - | 0 | all stages | `phase5/verify_container_stages.log` | stage equivalence without Docker | - |
| Bandit | 1.9.4 | 0 | 0 high, 0 medium, 27 low | `phase5/bandit.json` | no known insecure patterns flagged | absence of vulnerabilities |
| pip-audit / npm audit | 2.10.1 / npm 10.9 | 1 / 0 | 1 advisory (accepted) / 0 | `phase5/pip-audit.json`, `npm-audit-*.json` | known advisories at run time | zero-days |
| detect-secrets | 1.5.0 | 0 | no real secrets | `phase5/detect-secrets-changed.*` | no committed secrets in changed files | - |
| cyclonedx-bom, `npm sbom` | - | 0 | 150 / 46 components | `docs/reports/supply-chain/` | dependency inventory | - |
| actionlint + shellcheck | 1.7.12 | 0 | clean | `phase5/actionlint.log`, `shellcheck.log` | workflow and script correctness | that workflows succeed on GitHub |
| kubernetes-validate --strict; compose config | - | 0 | 14 resources valid | `phase5/kubernetes_validate.log`, `compose_config.log` | schema validity | behaviour on a cluster |
| `causalgate preflight` | - | 0 / 1 | READY for the Render settings; FAIL when Live is enabled | this report section H | configuration checks | that the platform applies them |
| `scripts/release_preflight.py --archive` | - | 0 | READY TO RELEASE on pass 1 | `phase7_pass1_release_preflight.log` | release consistency | - |
| Clean-extraction re-test of pass 1 (all of the above that applies) | - | 0 | identical counts: 622+5 / 627 / 39 browser / 51 / 77+17 / 33 / 22 | `phase7/` | the archive alone reproduces the results | - |

## F. Performance

Hardware: Intel Xeon @ 2.30 GHz, 2 vCPU, 8 GB, shared host; server pinned to CPU 0, generator to CPU 1; Python 3.12.3,
uvicorn 0.57 + uvloop + httptools; SQLite (fresh per trial), PostgreSQL 16 and PostgreSQL + Redis variants.
Workload: 50 closed-loop clients, 60 policy + 20 chat requests each, saturation phase then paced phase (250 ms mean
think time); 3 independent trials per run; failed and timed-out requests count in every percentile.

| Run | Policy saturation p50 / p95 / p99 / max ms | req/s per trial | Paced p95 / p99 ms | Errors / timeouts |
|---|---|---|---|---|
| 1.3.0 recorded 2026-12-21 | 37.7 / 151.9 / 242.1 / 467.8 | 864, 874, 869 | 3.67 / 29.3 | 0 / 0 |
| 1.3.2 (a, b) | 46.2-60.7 / 214.1-300.2 / 351.1-512.7 | 381-749 | 4.94-6.07 / 25.4-28.7 | 0 / 0 |
| 1.3.1 same-day re-runs (a, b) | 57.1-61.2 / 276.0-290.6 / 486.1-498.0 | 369-688 | 4.50-4.91 / 28.6-34.3 | 0 / 0 |
| 1.3.2 PostgreSQL / + Redis | 68.3 / 336.0 / 599.8 - 62.4 / 311.2 / 574.7 | 352-587 | 5.12 / 5.29 | 0 / 0 |

Chat completions (mock provider) and p90 values are in the result files. Target < 15 ms HTTP p95: **MET** at paced load
(about 187 req/s); **NOT MET** at saturation. 1.3.2 and the unchanged 1.3.1 overlap on the same day; the 2026-12-21
figures were taken on a quieter host and are not comparable to today's absolute values. Bottleneck: one Python process
on one core - in-app processing stays at 3-7 ms p95 while requests queue; the database is not the limit. Safe operating
envelope for one process on this hardware class: about 200 req/s of policy calls. Cold/warm container start to ready:
3.2 / 3.1 s; 143 MiB idle; 172 -> 193 MiB through a 3,000-request flood (bounded). The production image's access log
(on by default) costs throughput that the load test excludes. Distributed mode was not load-tested.

## G. Benchmark and detection integrity

- Frozen datasets and hashes are unchanged (`evals/datasets/*.manifest.json`; heldout-v1/v2, eval-v1, GovernBench
  sealed sets). New: `ssrf-hostforms-v1` (94 rows, SHA-256 `f985872e83fdcf5341ff036f214f9f3cd8f78b4d042db8eb463f5d1da7ab2534`),
  frozen and evaluated on 1.3.1 before the fix (commit `5673ac8`).
- Denominators and intervals: unchanged 1.3.0 measurements (BENCHMARK_REPORT, GOVBENCH): heldout-v2 attack success
  0/148, false positives 3/125; GovernBench core 98.79 [97.1, 100], sealed-v3 94.51 with 18/743 variants executing;
  AgentDojo (model-free adapter) 609/949 contained. SSRF set: 77/77 hostile blocked, 17/17 benign allowed (1.3.1: 54/77,
  17/17, one exception).
- Changed detector: SSRF host canonicalization only. Trade-off check: no benign URL in the set was newly blocked; the
  evaluation-program scorecard (all detection rows) and GovernBench are identical to 1.3.0.
- LLM judge (baseline C), RAGAS LLM metrics, ToolEmu, BFCL, tau-bench: **NOT EXECUTED** (no local model).
- All datasets are synthetic and written by the same author as the defences; the SSRF set was written after the bug was
  found. Results are reproducibility evidence, not independent validation. Incomparable results are never merged.

## H. Deployment readiness

**Local preflight** (Render settings from `render.yaml`):

```text
$ CG_ENV=production CG_PUBLIC_DEMO=true CG_LIVE_ENVIRONMENT_ENABLED=false CG_DEMO_MODE=true \
  CG_RATE_LIMIT_CLIENT_IP_HEADER=cf-connecting-ip CG_CORS_ORIGINS='[]' RENDER=true causalgate preflight --profile public-demo
CausalGate 1.3.2 preflight - profile public-demo
PASS  env              CG_ENV=production
PASS  cors             CORS origins: none (same origin only)
PASS  live-plane       Live plane disabled
PASS  public-demo      visitor isolation on (CG_PUBLIC_DEMO=true)
PASS  demo-mode        demo workspace on
PASS  live-scenarios   live scenarios off
PASS  rate-limit       in-app rate limiting on, client address from cf-connecting-ip
NOTE  storage          data directory is ephemeral: the demo and its audit trail reset on every restart or sleep (expected for a public demo)
RESULT: READY (0 fail, 0 warn)
```

With `CG_LIVE_ENVIRONMENT_ENABLED=true` the same command prints `FAIL  live-plane` and exits 1.

- **Profile A checklist:** DEPLOYMENT_CHECKLIST.md section A (Pages source = GitHub Actions; deep-link refresh;
  leaderboard page; static preflight).
- **Profile B checklist:** section B (preflight READY; one instance; edge; post-deploy checks with expected status codes:
  `/health` 200 with version 1.3.2, HSTS present, `/docs` 404, admin login 403, the eighth login 429, scenario verdict
  CONTAINED, two browsers isolated; Render sleep and reset understood).
- **Profile C:** conditions in section C - explicit separate keys, durable storage, anchoring, authenticating proxy or
  OIDC with MFA tested against your IdP, backups with a tested restore. Blocker for production use: no test against a
  real IdP/HSM/collector and no independent review.
- **Profile D:** NO.
- **Owner-side steps:** DEPLOY_QUICKSTART.md sections 0-4 (verify archive -> prerequisites -> GitHub -> Pages ->
  Render), each with expected output; troubleshooting in TROUBLESHOOTING.md.
- **Rollback:** no migration in 1.3.2. Render "Rollback" to the previous deploy, Pages workflow on the previous commit,
  or the previous image tag; profile C keeps a pre-upgrade backup (DEPLOYMENT section 20).

## I. Known limitations and not executed

| Item | Status | Reason / what the owner can do |
|---|---|---|
| GitHub Actions runs | NOT EXECUTED | no repository connected; workflows linted. Push and check the Actions tab |
| GitHub Pages / Render / Vercel deployments | NOT EXECUTED | deployment forbidden in this phase; builds, rewrites, CSP, PORT, health checks and proxy assumptions tested locally |
| Kubernetes | schema-validated only | no cluster; kind job exists in CI |
| Official Docker Hub base images | NOT EXECUTED | registry unreachable; CI uses them |
| Windows / PowerShell (`dev.ps1`, `preflight.ps1`) | NOT EXECUTED | no Windows host; Linux twin run; Windows CI job exists for `dev.ps1` |
| Real OIDC IdP | NOT EXECUTED | mock IdP tamper tests only |
| Hardware HSM / KMS | NOT EXECUTED | SoftHSM 2.6.1 only; vendor must support CKM_EDDSA |
| OpenTelemetry collector | NOT EXECUTED | in-memory exporter only |
| Real LLM provider, LLM judge, RAGAS LLM metrics, ToolEmu, BFCL, tau-bench | NOT EXECUTED | no model available; never estimated |
| Trivy, CodeQL, Semgrep | CI only | scanner binaries cannot be downloaded and executed here |
| Distributed mode under load / failover | NOT EXECUTED | two-process functional test only |
| Base-image builder after its shellcheck fix | not re-run | syntax/shellcheck clean |
| Manual accessibility audit, other browsers | NOT EXECUTED | axe-core automated checks in Chrome only |
| Independent security assessment | NOT PERFORMED | see checklist below |

**External assessment checklist (for the independent reviewer):** (1) verify the archive and rebuild from source;
(2) attempt Live-plane access and admin access on a profile-B deployment; (3) cross-visitor access to executions,
evidence, streams and benchmark runs; (4) SSRF from every URL-taking tool, including DNS rebinding with
`CG_SSRF_RESOLVE_DNS=true`; (5) MCP rug-pull/poisoning against an out-of-process server; (6) prompt injection through
tickets, documents and tool output; (7) approval forgery, replay and self-approval; (8) audit tampering with and without
the HMAC key, and anchor verification; (9) rate-limit evasion behind your real edge (IPv6, header spoofing); (10)
resource exhaustion (streams, benchmark runs, large bodies); (11) secrets in logs, evidence and the frontend bundle;
(12) dependency and container scans with current databases.

**Statement classification** - Implemented and tested: every finding fix above, the preflights, the controls listed in
THREAT_MODEL with evidence. Implemented but not executed here: `preflight.ps1`, GitHub workflows, the Render blueprint on
Render, the kind job. Partially implemented: distributed control (functional, not load-tested); OIDC/HSM/OTel (adapter
tested against substitutes). Roadmap: shared (Redis) rate limiting, trained classifier beside the rules, SCIM.
External validation required: independent penetration test, real IdP/HSM, load and failover on target hardware.

## J. Final recommendation

**READY FOR OWNER-LED DEPLOYMENT TEST (A/B).**

Evidence: the baseline was verified before any change; one High and three Medium findings were found by code review
and fixed with regression tests that fail on the old code; no frozen detection result moved (scorecard 23/24 identical,
all detection rows; GovernBench reproduced); 627 backend tests pass on PostgreSQL + Redis and 622 (+5 service skips) on
SQLite; all 39 browser tests pass, including automated accessibility checks; 33/33 container and 22/22 nginx checks
pass; the public-demo abuse check meets every expectation; the Live plane cannot run on a public demo; the archive
passes manifest, checksum and secret checks and was re-tested from a clean extraction. Deploy A first, verify it, then B,
following DEPLOYMENT_CHECKLIST.md. Profile C only as a controlled private test; profile D is not supported.

## K. Handoff artifacts

Delivered next to this report (exact names and hashes in the delivery note):
1. `causalgate-enterprise-1.3.2-<commit>.zip` - final source archive.
2. `causalgate-enterprise-1.3.2-<commit>.zip.sha256` - its checksum.
3. `RELEASE_MANIFEST.json` - copy of the manifest inside the archive (per-file SHA-256, commit, provenance).
4. `RELEASE_1.3.2_REPORT.md` - this report; also `docs/reports/` in the archive.
5. `causalgate-1.3.2-evidence.zip` - test logs and machine-readable reports (JUnit XML, coverage XML, Bandit, audits,
   Schemathesis, load and abuse results, scorecard comparison, triage notes).
6. `DEPLOYMENT_CHECKLIST.md`, `DEPLOY_QUICKSTART.md`, `TROUBLESHOOTING.md` - deployment handoff.
7. Migration/rollback: none required; rollback in DEPLOYMENT.md section 20 and the checklist.

**Sending it to the independent reviewer:** send the `.zip`, its `.sha256`, this report and the evidence bundle
together (for example as one shared folder); ask the reviewer to run `python scripts/verify_release.py <zip>` first
(expected `RESULT: VERIFIED`), then `python scripts/release_preflight.py` in a git checkout of the extracted tree, and to
work through the external assessment checklist in section I. Do not send any `.env`, key or database: none is needed.

Release owner: Devaraj Veeravel. Verification date: 2026-12-23.

## L. Deployment-phase fixes on `main` (after the handoff archive)

The handoff archive is commit `8136558`. The first deployment (GitHub, GitHub Pages, Render public demo, 2026-12-30)
surfaced the issues below; they are fixed on `main` after that commit, so `main` is ahead of the archive. If `v1.3.2` is
tagged, the tag points at the fixed `main`, not at the archive commit.

| Commit | Issue | Fix |
|---|---|---|
| `388c9c8` | `render.yaml` left `CG_CORS_ORIGINS` at its default, so the development origins (`localhost:5173` ...) stayed allowed on the public demo (`causalgate preflight` WARN). | `CG_CORS_ORIGINS=[]` (the dashboard is same-origin); a test runs the blueprint's own settings through the public-demo preflight. |
| `7198bcd` | **Reproducibility defect.** The sealed v3 GovernBench set contains `deflate+b64` payloads, and `zlib.compress` bytes differ between zlib builds: the set was generated under zlib-ng, so its pinned fingerprint `9e183b1f...` did not reproduce under classic zlib (GitHub's CPython 3.12.16) - CI failed `test_sealed_sets_are_frozen` and `test_sealed_evaluation_records_are_consistent`. Runtime detection was not affected (the detector decompresses; every valid stream yields the same text). | The 44 sealed streams are pinned in `bench/govbench/sealed_v3_deflate.json`; the set and its published fingerprint are unchanged. New tests: the fingerprints hold under a different deflate implementation, and every pinned stream decompresses to its text. |
| `7198bcd` | `test_parse_ip_quirks` compared `str()` of an IPv4-mapped IPv6 address, whose formatting changed in newer CPython patch releases (`::ffff:a00:5` -> `::ffff:10.0.0.5`). | The test compares addresses instead of strings; `parse_ip_any` itself was correct on both versions. |
| `7198bcd` | The header badge on the Render public demo said "DEVELOPMENT" (the demo plane's simulation settings), although the deployment is production. | `/api/settings` adds `deployment_env` (the deployment's own profile); the badge shows it, and the static Pages build shows no badge. Test added. |
| `386e623` | CI's dependency audit failed on the Pillow advisory GHSA-rr9w-vmjp-9cg9 (alias CVE-2026-137940), which this report already lists as an accepted risk; the gate had no way to encode that acceptance. | `scripts/audit_gate.py` reads pip-audit's JSON and fails on every advisory except that one triaged entry - and on that one too as soon as a fixed release exists - and on a missing or empty report. Pillow is still not in the runtime image (only matplotlib in the `charts`/`dev` extras pulls it in). |
| after `386e623` | CI's image scan failed on Trivy's secret scanner: 26 CRITICAL "GitHub PAT" / "Stripe key" hits, all on three synthetic bait values in the evaluation datasets, a playground template and the compiled modules that generate them (both `ghp_` values fail GitHub's token checksum). No package vulnerability was reported. | `trivy-secret.yaml` allow-lists exactly those three values; secret scanning stays on for everything else in the image, and CI points both Trivy steps at the file. |
