# Release report - CausalGate Enterprise v1.3.1

**Baseline:** v1.3.0 (`5971dd4`, archive `causalgate-enterprise-1.3.0-5971dd4.zip`). **Result:** v1.3.1, a deployment
release: the product can now be published on GitHub and hosted on free platforms without hand edits. Archive, checksum
and manifest: §H.

**Version decision:** 1.3.1 (patch). No API, schema or detection changes; new deployment capabilities that are off or
inert unless configured (the in-app rate limiter turns on only for public demos, where the nginx edge already applied
the same limits). Operators upgrading from 1.3.0 need no migration.

**Nature of this review:** a self-verification by the author with executable evidence. It is not an independent
certification, audit or penetration test, and none is claimed.

---

## A. Release decision

| Profile | Decision | Conditions |
|---|---|---|
| A. Static portfolio showcase | **YES** | GitHub Pages (`pages.yml`, sub-path build tested) or Vercel (`web/vercel.json`, full security headers). Recorded data only. |
| B. Public interactive demo | **YES, with conditions** | Live plane disabled, `CG_PUBLIC_DEMO=true`, TLS, per-client rate limiting: the nginx edge, or on Render the in-app limiter keyed on `CF-Connecting-IP` (`render.yaml`). Free hosting sleeps and has no persistent disk; the demo resets on restart. |
| C. Private live use | **YES, for a trusted internal team, with conditions** | Unchanged from 1.3.0: authenticating proxy or OIDC with MFA, strong keys (`causalgate keys generate`), short TTL, backups, audit anchoring; never the token login on a public address. |
| D. Commercial enterprise production / multi-tenant SaaS | **NO** | Unchanged from 1.3.0: no independent security validation; OIDC, HSM and distributed control verified only against substitutes. |

## B. What changed and why

| Area | Change | Driven by |
|---|---|---|
| Hosting | container listens on `$PORT` (health check too); `render.yaml` Blueprint for a free public demo; static showcase buildable under a sub-path for GitHub Pages | "deploy the best": PaaS hosts assign ports and Pages serves under `/<repo>/` |
| Abuse limits without nginx | in-app per-client rate limiter mirroring the nginx edge's zones; client address from a platform header or a trusted hop count | a PaaS has no nginx of yours in front; without it the public demo would have quotas but no rate limits |
| Keys on env-only hosts | `CG_CHECKPOINT_PRIVATE_KEY_B64`; `causalgate keys generate --env / --out` | PaaS secret stores hold variables, not files |
| GitHub | SHA-pinned CI on current action releases with lock-constrained installs and GovernBench verification; release workflow (verified archive, SBOMs, GHCR image, provenance attestations); Pages, CodeQL, GovernBench-submission workflows; Dependabot; SECURITY, CONTRIBUTING, CODE_OF_CONDUCT, CITATION.cff, issue forms, PR template | publishing as a maintained open-source project |
| GovernBench reach | public leaderboard page published with the showcase; PR-based submissions verified by CI; reproduction checker (`scripts/govbench_compare.py`) and a committed 1.3.1 reproduction record; citation metadata | make the benchmark usable and checkable by others |
| Push protection | playground template switched from Stripe's documentation key to a checksum-invalid GitHub-format synthetic token | GitHub blocks pushes with provider-format secrets |
| Docs | docs/DEPLOY_QUICKSTART.md; DEPLOYMENT §18; LIMITATIONS (hosted platforms); README deploy and contributing sections | |

## C. Implementation notes

- `RateLimitMiddleware` is the outermost ASGI middleware, so a refused request costs a dictionary lookup. Buckets are an
  LRU-bounded ordered dict (50,000 clients). Zones and paths mirror `deploy/nginx/causalgate-public-demo.conf`; a test
  fails if they drift apart.
- The client address never comes from the left of `X-Forwarded-For`. With `CG_RATE_LIMIT_PROXY_HOPS=N` it is the N-th
  entry from the right (the one your own proxy appended); with `CG_RATE_LIMIT_CLIENT_IP_HEADER` it is a header the
  platform's edge overwrites (Render is behind Cloudflare and only appends to `X-Forwarded-For`, so `CF-Connecting-IP`
  is used there).
- Version 1.3.1 measurements are not relabelled: the leaderboard keeps "CausalGate 1.3.0", because that is the version
  the published numbers were measured on. The 1.3.1 re-run is recorded separately.

## D. Verification

Full detail: TEST_REPORT.md. All on the final 1.3.1 tree:

| Check | Result |
|---|---|
| Backend, SQLite / PostgreSQL 16 + Redis 7 | 458 passed, 5 skipped (each needs a service) / **463 passed, 0 skipped**, coverage 88% |
| Lint, types, byte-compile | ruff clean (183 files); mypy clean (111 files); tsc clean; compileall clean |
| Browser suites | backend 23/23, static 4/4, **GitHub Pages build 3/3**, cross-origin 4/4, public demo 3/3 |
| Attack Lab | 51/51 |
| GovernBench | re-run on 1.3.1 reproduces the published file: 15 entries, all tracks identical apart from latency; `govbench verify` ok; tampered submission rejected |
| Container | image `causalgate-enterprise:1.3.1`; **32/32** profile checks incl. hosted public demo (assigned port, 429 per client, unforgeable address) and hosted operator (keys only from env); ready 2.5 s, 142-156 MiB |
| nginx edge | 21/21, with the in-app limiter behind it |
| Workflows / manifests | actionlint + shellcheck clean; schemas valid; Kubernetes strict-valid; compose valid |
| GitHub publish flow (simulated) | extracted archive -> `git init` / `add -A` / commit / tag -> release job steps: tag check ok, archive built and verified, all release assets present |
| SAST / dependencies | Bandit 0 high, 0 medium; pip-audit 150 and npm audit 128 packages: 0 known vulnerabilities (2026-12-21) |
| Extracted pass-1 ZIP (`2c73d77`) | verified 738 files; quick start healthy; 455 + 5 skipped / 460 passed; 37/37 browser; Attack Lab 51/51; GovernBench reproduced; image builds (TEST_REPORT.md §9) |

Found and fixed during this release: `.env.example` did not document the four new settings (caught by
`test_env_example.py`); the first version of the reproduction checker merged the fixed "CausalGate 1.2.0" baseline into
the current entry (caught by comparing entry counts, fixed, regression test added); the container image had been built
while the static snapshots were being re-exported (rebuilt from the committed tree); an image built from a working tree
picked up git-ignored local evaluation runs (`.dockerignore` now excludes them, plus local `.env` and key files); and
the archive's `RELEASE_MANIFEST.json` would have been committed by `git add -A` when publishing from an extracted archive,
giving the release workflow's next archive two entries of that name (now git-ignored and refused by the packager; the
whole publish-and-release flow was then simulated on a fresh repository and verified).

## E. Performance

No change to the decision path. Container start to ready: 2.5 s; memory 142 MiB idle, 156 MiB after two scenario runs
(fits a 512 MB free instance). The 1.3.0 load trials apply: the limiter is off outside public demos.

## F. Security

SECURITY_REPORT.md §1b. Residual risks added: the in-app limiter is per process and in memory; a client-address setting
the edge does not guarantee would let clients pick their own bucket; free hosting loses the demo's audit trail on restart.

## G. Deployment

docs/DEPLOY_QUICKSTART.md: GitHub publishing (including push protection), GitHub Pages, Vercel, Render, GHCR image,
private operator. Free-tier facts were checked on 2026-12-21 and are cited there; they change often.

## H. Release integrity

- **Version:** 1.3.1 (`pyproject.toml`, `causalgate.__version__`, `web/package.json`, image tag, compose, manifests,
  CITATION.cff). The release workflow refuses a tag that does not match `pyproject.toml`.
- **Archive:** `causalgate-enterprise-1.3.1-<short commit>.zip` with `RELEASE_MANIFEST.json` (every file's size and
  SHA-256, the commit, provenance); the ZIP's SHA-256 is in the adjacent `.sha256` file.
- **Verification:** `python scripts/verify_release.py <zip>`; on GitHub, also `gh attestation verify <zip> -R <owner>/<repo>`.
- **Pass 1:** `causalgate-enterprise-1.3.1-2c73d77.zip`, SHA-256
  `e029069ba4b0cfa0c72243d2b0b6d60cad7abeefb365427f74077e5c42e31510`, 738 files, `RESULT: VERIFIED`, fully re-tested from
  extraction (TEST_REPORT.md §9).
- **Final archive:** pass 1 plus the `.dockerignore` and release-manifest fixes (with their test) and the reports
  recording the re-test; the delivery note gives its hash, its verification result and the file-by-file comparison
  with pass 1.

## I. Known remaining work

**Not executed from this environment:** deployment to Render, Vercel or GitHub Pages; GitHub Actions runs (no
repository connected); Kubernetes on a cluster; Windows paths; official Docker Hub bases; baseline C and LLM-judged
metrics (no local model).

**Blockers for commercial enterprise production (unchanged):** independent penetration test; real IdP, hardware HSM and
live OTel collector; cluster-level load and failover tests; shared-infrastructure multi-tenancy.

**Roadmap:** independent GovernBench sealed sets and submissions from other teams; a shared (Redis) rate-limit backend
for multi-process public demos; the 1.3.0 roadmap items.

## Sign-off

Every check in §D was run on the final tree and again from the extracted archive (TEST_REPORT.md §9). Within the scope
and conditions above, the release is ready to publish as an open-source project: profiles A and B for public use,
profile C for trusted internal teams. This is a self-verification of the project, not an independent certification.

Release owner: Devaraj Veeravel. Verification date: 2026-12-21.
