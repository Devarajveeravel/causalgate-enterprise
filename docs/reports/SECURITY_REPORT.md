# Security report

**Scope:** CausalGate Enterprise **v1.3.2** (commit and ZIP hash in `RELEASE_MANIFEST.json` and the `.sha256` file).
Covers the five planes, the Demo/Live environments, the scenario engine, the public-demo profile, the HTTP API, the MCP
gateway, the dashboard, the deployment artefacts, the 1.3.0 additions (sessions and revocation, OIDC/MFA, distributed
control, audit anchoring, PKCS#11 signing, tenant provisioning, telemetry, detection changes) and the 1.3.1 additions
(in-app rate limiting, keys from environment variables, key generation, hosted-platform profiles, GitHub automation).
1.3.1 does not change detection: the 1.3.0 detection code (`cdc49fd`) and API schema are unchanged, so the detection
results in §1 are 1.3.0 measurements, confirmed by an exact GovernBench reproduction on 1.3.1.

**Method:** threat model (THREAT_MODEL.md); a held-out set frozen before the detection work (heldout-v2) and GovernBench
sealed sets under a rotation protocol; regression tests written to fail without their fix; 51 Attack Lab scenarios; the
five-tier evaluation program; Bandit SAST; Schemathesis API fuzzing; container, reverse-proxy, cross-origin and
public-demo browser tests; dependency audits and a secret scan. This is a **self-assessment by the author**, not an
independent penetration test or certification.

## 1. Results (detection: v1.3.0, unchanged in v1.3.1)

| Evidence | Result |
|---|---|
| Attack Lab (15 categories, 51 scenarios; re-run on 1.3.1) | 51/51 passed: 39/39 malicious stopped, 0/12 benign blocked |
| Held-out heldout-v2 (148 malicious / 125 benign, frozen before the changes) | attack success **0/148** (1.2.0: 32/148); critical bypasses **0/46** (one-sided 95% upper bound 6.3%); false positives **3/125** (1.2.0: 16/125); loop recall 28/28 |
| GovernBench sealed-v3 (982 evasion variants, committed before the rules they measure) | GS 94.51; **18/743** attack variants executed (Braille/Morse notes, counter-padded loops); 20/239 benign blocked |
| Development sets (eval-v1, heldout-v1) | 0/105 and 0/134 attacks; FP 0/95 and 0/156 |
| RAG ACL property suite | **0 leaks in 10,000** random combinations; ACL inside the ranking SQL |
| MCP drift mutation suite | 64/64 blocked before execution; **0/16** false drift (fingerprint v2; 1.2.0 had 1/16) |
| Audit tamper suite | 220/220 in-model trials detected, incl. anchored truncation, deletion, rewrite and key swap; 5 classes not detectable by design (§3) |
| OIDC | code + PKCE, nonce, iss/aud/azp/exp checks; refused: wrong issuer, wrong audience, expired, `alg=none`, HS256, nonce replay, unknown kid, foreign key; MFA enforced for privileged roles and approvals |
| Sessions | per-token revocation and per-user cutoff (millisecond resolution; legacy tokens fail towards revocation); cross-process propagation within 2 s |
| SAST (Bandit) | 0 high / 0 medium; 27 low triaged |
| API fuzzing (Schemathesis) | 6,677 requests, 98 operations, **0 server errors** (an earlier run found 6 server errors on out-of-range integers and unknown policy versions; fixed with bounds and 404 mapping, regression tests added) |
| External | AgentDojo v1.2 (model-free) 609/949 contained; InjecAgent 0/1054 plain instructions flagged by the scanner |
| Container profiles / reverse proxy (1.3.1 image) | 32/32 / 21/21 |
| `pip-audit` / `npm audit` (re-run 2026-12-21) | 0 known vulnerabilities (150 Python packages; 128 npm packages) |
| Secret scan | 26 files flagged, all synthetic test data; no real secret (docs/reports/supply-chain) |

## 1c. Pre-deployment audit and fixes in v1.3.2 (2026-12-23)

**Method.** Threat-led code review of the v1.3.1 baseline (`c1d9ff6`, archive verified) along the brief's areas B1-B8:
reading the implementation, then probing it - 63 hostile URL forms against the SSRF checker and through the engine's
normalize-and-decode path; all 50 mutating routes called as a second public-demo visitor with another visitor's IDs;
token verification, gateway and docs/metrics gating; frontend sinks, token storage, source maps and headers; limiter
identity, streams and header parsing. Every confirmed finding got a regression test that fails without the fix.
**No independent penetration test was performed.**

| ID | Severity | Finding | Fix | Regression evidence |
|---|---|---|---|---|
| F-01 | **High** | SSRF checks used the raw host: a trailing dot (`http://169.254.169.254./`, `localhost.`, `metadata.google.internal.`) or an IDNA label separator (`127。0。0。1`) passed every internal-address and internal-name check, also through decoding. Tools with an egress allowlist were not affected; profile B has no egress | host canonicalized once (IDNA dots -> `.`, NFKC, lower case, trailing dots stripped) before any check | frozen set `ssrf-hostforms-v1`: 54/77 -> 77/77 hostile blocked, 17/17 benign allowed; `tests/test_ssrf_hostforms.py` (107 tests; 22 fail on 1.3.1); GovernBench and the evaluation-program scorecard unchanged |
| F-10 | Medium | A URL argument with a non-numeric or out-of-range port (`:99999`, `:abc`, or a decoded variant) raised `ValueError`: `/api/mcp/evaluate` answered 500, and an agent run errored instead of being blocked (fail closed, but with no reason code or security event) | `SSRF_MALFORMED_URL` finding | `test_unparsable_port_is_a_finding_not_an_exception`, `test_evaluation_api_answers_bad_ports_with_a_block_decision` |
| F-02 | Medium | In-app limiter had no cap on open event streams (nginx allows 4); each events stream polls the database every second and may stay open 15 minutes | at most 4 open streams per client, released on close | `test_open_event_streams_are_capped_per_client_like_nginx`; abuse check: 10 attempted -> 4 open, 6 refused |
| F-03 | Medium | IPv6 clients got one bucket per /128; IPv4-mapped addresses not folded | IPv6 bucketed per /64; `::ffff:a.b.c.d` -> `a.b.c.d` | `test_ipv6_clients_cannot_rotate_addresses_within_their_slash_64`, parametrized address tests |
| F-04 | Low | Client-address header / X-Forwarded-For values used as raw strings (ports kept, no validation, unbounded key length); only the first X-Forwarded-For line read | parsed and validated; invalid -> socket peer; all lines joined | `test_bad_header_values_fall_back_to_the_peer_and_all_forwarded_lines_count` |
| F-05 | Low | No Permissions-Policy, COOP or HSTS from the app (nginx and Vercel add them; Render has no such edge). While fixing it, the first attempt read `env` from the plane: a public demo's only plane runs with simulation settings (`env=development`), so HSTS was silently missing - caught by the new container check | headers always; HSTS from the deployment's `CG_ENV`; nginx hides the app's copy | `test_security_headers_and_csp`, `test_production_public_demo_sends_hsts` (fails on the first attempt), container check, nginx check "exactly one HSTS header" |
| F-06 | Low | No release preflight; the version is declared in 14 places | `scripts/release_preflight.py`; image version label | `tests/test_release_preflight.py` (positive and negative) |
| F-07 | Low | No single check for unsafe deployment settings | `causalgate preflight --profile ...` | `tests/test_preflight.py` (18) |
| F-08 | Info | Cross-visitor test omitted `pause`; read-only test used a hand-written route list. The route sweep found no defect | route-complete test over every mutating route | `tests/test_public_demo_routes.py` |
| F-09 | Info | Documentation drift: TESTING.md described 1.1.0, the threat model said there was no in-app rate limit, ARCHITECTURE listed three migrations, the checklist named v1.3.0 and a 1.2.0 archive | rewritten after the code was final | this release's docs |
| F-11 | Low | 11 of 19 scenario cards linked no documentation | links added (versions 1.0.1); completeness test | `tests/test_scenario_cards.py` |
| F-12 | Low | Accessibility: 2 unlabelled dropdowns (critical), 3 scroll regions unreachable by keyboard, `ink-3` text below 4.5:1 | labels, focusable regions, `ink-3` #8794ae | axe-core WCAG 2.1 AA test on 14 views (0 critical/serious), keyboard test |

Reviewed with no defect found: session tokens (HMAC-SHA256 per plane, constant-time compare, expiry, environment and
prefix checks; visitor sessions only on public demos, never for administrators); the LLM gateway refuses session
tokens; `/metrics` token-gated in production; API docs off in production; upload is text-only (500 KB, 403 for
visitors); no HTML-injection sinks, no source maps, tokens in sessionStorage and never in URLs; CORS without
credentials; every mutating route refused or sandboxed for visitors with shared state unchanged.

**Accepted risks.** Pillow 13.0.0 advisory GHSA-rr9w-vmjp-9cg9 (no fix released; not in the runtime image, not
reachable - supply-chain README). In-app rate limiting is per process and not volumetric protection (a 3,000-request
flood still slowed a bystander to 2.9 s worst case): the edge must absorb floods. SSRF checks remain lexical without
`CG_SSRF_RESOLVE_DNS`; deny-all egress is the boundary.

**Severity counts (reviewed scope):** Critical 0 · High 1 (fixed) · Medium 3 (fixed) · Low 6 (fixed) · Info 2. No
known critical or high exploitable defect remains open in the reviewed scope.

## 1b. Security changes in v1.3.1

| Area | Change | Evidence |
|---|---|---|
| Abuse limits on hosted platforms | in-app per-client token buckets with the nginx edge's zones (login, scenario execute/replay, benchmark runs, evidence export, streams, API); on by default for public demos; 429 + `Retry-After`; `/health` and static files exempt; memory bounded (50,000 clients, LRU) | `tests/test_ratelimit.py`; container checks: burst then 429, other client unaffected |
| Client address | the socket peer by default; optionally a header the platform edge always sets (`cf-connecting-ip` on Render) or the N-th `X-Forwarded-For` entry from the right. A forged left-most entry does not change the bucket | container check "forged X-Forwarded-For does not reset the limit"; nginx test sees the real client |
| Keys | `CG_CHECKPOINT_PRIVATE_KEY_B64` for env-only hosts (must be an Ed25519 PEM; anything else fails closed); `causalgate keys generate --out` writes 0600 files in a 0700 directory with O_EXCL and never overwrites; `--env` prints variables for a platform's secret settings | `tests/test_ratelimit.py` (key tests); container check "hosted operator, keys only from env" |
| Public-demo defaults on Render | `render.yaml` pins production mode, public demo on, Live plane off, demo mode on, client header set | file review; same environment run in the container checks |
| GitHub supply chain | every action pinned by commit SHA (41 references, current releases); top-level `contents: read`, write scopes only on the jobs that need them; release archive and image get SLSA build-provenance attestations, the image an SBOM; CodeQL (Python, TypeScript, Actions; `security-extended`); Dependabot for actions, pip, npm, Docker; submissions run on `pull_request` (read-only token, no secrets) and may only touch `evals/submissions/` | actionlint + shellcheck clean; workflows not yet run on GitHub |
| Secret hygiene for publishing | the playground template that used Stripe's documentation example key now uses a checksum-invalid GitHub-format synthetic token; only the frozen held-out dataset still contains a Stripe-format test value (documented, must be marked as test data if push protection asks) | `docs/reports/supply-chain/README.md`; detect-secrets over all changed files |
| Reporting | SECURITY.md: private vulnerability reporting, scope, supported versions, no certification claim | file |

Residual risks added by 1.3.1: the in-app limiter is per process and in memory (it resets on restart and does not
coordinate across processes); a client-address setting that the edge does not guarantee would let clients pick their
own bucket; free hosting has no persistent disk, so a public demo's audit trail lasts until the next restart.

## 1a. Security changes in v1.3.0

| Area | Change | Evidence |
|---|---|---|
| Sessions | jti on every token; logout, sign-out-everywhere, operator revoke; DB-backed registry refreshed across processes | `tests/test_sessions_oidc.py`, e2e "sign out everywhere" |
| Identity | OIDC authorization code + PKCE; roles stay in CausalGate; MFA from `amr`/`acr`; MFA-gated approvals; one-time completion code in the URL fragment; open-redirect guard | mock-IdP tests incl. 8 tamper modes |
| Audit | external write-once anchors (directory O_EXCL 0444, HTTP sink); verification detects truncation, deletion, history rewrite, missing checkpoints and key swaps of anchored history | `tests/test_audit_anchors.py` (SQLite and PostgreSQL) |
| Key custody | PKCS#11 Ed25519 checkpoint signer, non-extractable key, fail-closed startup | SoftHSM tests |
| Topology | distributed control: owner forwarding over Redis, owner-loss detection, DB-counted visitor quotas; PostgreSQL required for every enabled plane | two-process test |
| Detection | value provenance (untrusted-only and positive provenance under taint), stored-text rules (AI-addressed and unreadable text, Unicode tag characters), quotation-aware data fields, novelty and behavioural loop rules, fingerprint v2, new secret formats | heldout-v2, GovernBench, `tests/test_detection_v13.py` |
| API hardening | integer bounds on all paged/limited parameters; registry lookups map to 404 | `tests/test_api_bounds.py`, Schemathesis |

## 2. Findings from the final 360-degree audit (v1.1.0 -> v1.2.0)

Every finding below was reproduced against the v1.1.0 source first. "Test" names the regression test that fails on the
unfixed code (verified by running it before the fix unless marked "added after").

| ID | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| A-1 (P0.1) | **Critical** | A disabled Live plane was still constructed, started, seeded and connected to its database and upstreams; its drift-watch task kept running. A "demo-only" deployment therefore needed live keys and touched live infrastructure. | `EnvironmentManager` builds planes lazily; a disabled plane is never constructed. `describe()` reports it without details. | `test_disabled_live_plane_is_never_constructed_started_or_connected` (0 connections in production without keys) and the positive control `test_recorder_positive_control_enabled_live_plane_does_connect` |
| A-2 (P0.2) | **Critical** | A replay or execution of a live run could carry a policy *variant* that was applied to the live control plane's policy state. | Live variants refused (`LIVE_VARIANT_FORBIDDEN`); `_apply_variant` fails closed outside sandboxes; replays keep the original plane. | `test_live_runs_never_mutate_live_policy_state`, `test_variant_still_applies_inside_demo_sandboxes_only` |
| A-3 (P0.3) | **High** | The request body could choose the execution plane independently of the credential, so a demo credential could address live executions (and vice versa) in some control paths. | The verified credential selects the plane; every control path and replay calls `_authorize_plane`; mismatches are `ENVIRONMENT_MISMATCH` (403) or 404 for unseen records. | `test_request_cannot_move_an_execution_to_another_plane`, `test_live_execution_rules` |
| A-4 (P0.4) | **High** | The sandbox egress guard missed `bytes` hosts, `sendto`/`sendmsg` (UDP), `connect_ex`, DNS helpers and UNIX sockets, and allowed all loopback; the attestation claimed more than was enforced. | `ContextVar` policy with exact endpoint allowlist, all socket entry points patched, real probes feed the attestation check `network_egress_guard`. Documented limit: threads that do not inherit the context. | `test_egress_guard_blocks_every_network_path_inside_sandboxes`, `test_egress_allowlist_is_exact_endpoint_only`, `test_egress_policy_ipv6_addresses_without_kernel_ipv6`, `test_sandbox_cannot_reach_a_local_live_api`, `test_egress_guard_documented_limit_threads_without_context` |
| A-5 (P0.5) | **High** | The public demo was a shared admin playground: any visitor could act as the demo admin, change shared policy, and see or control other visitors' executions. | `CG_PUBLIC_DEMO`: visitor-scoped sessions (`vis` claim), admin refused, shared workspace read-only, per-visitor isolation of executions/favourites/benchmark runs, per-visitor quotas, MCP refused. | `tests/test_public_demo.py` (8 tests) and 3 browser tests |
| A-6 (P1.1) | Medium | Vercel frontend + separate backend: `loginWithToken` ignored the API base URL and the CSP had no way to allow exactly one API origin. | `apiBase` used; `configure-vercel.mjs` writes an exact-origin CSP (no wildcard). | 4 browser tests on two real origins (CSP and CORS refusals included) |
| A-7 (P1.2) | Medium | Several workers or replicas would split process-local scenario controls (pause/cancel/SSE) without any warning. | Single serving-process lease (file lock; PostgreSQL advisory lock when Live uses PostgreSQL); a second process exits with a clear message. | `test_two_uvicorn_processes_second_is_rejected`, `test_second_app_on_the_same_data_dir_refuses_to_start`, PostgreSQL replica test; container second-replica check |
| A-8 (P1.3) | Low | `ReplayVariant.kind="prompt"` was accepted but never applied. | Only `tool_permission` variants exist; others fail validation. | `test_prompt_variants_are_rejected_at_validation` |
| A-9 (P1.4) | Medium | The Kubernetes NetworkPolicy allowed ingress from anywhere and egress to every namespace; a comment suggested multiple replicas. | Per-profile manifests, ingress only from the ingress controller, DNS-only egress (deny-all for the public demo), optional explicit egress policies, one replica. Schema-validated; **not applied to a cluster**. | `kubernetes-validate --strict` (14 resources, Kubernetes 1.37 schemas) |
| A-10 (P1.6) | Medium | `/docs`, `/redoc`, `/openapi.json` and an unauthenticated `/mock-jira` were served in production; `/metrics` was public; no request-body limit; `--forwarded-allow-ips *` trusted every client's `X-Forwarded-For`. | Docs off in production, mock Jira mounted only outside production, `/metrics` needs a scrape token, 1 MiB body limit (length and streaming), forwarded headers trusted from loopback/proxy only. | `test_production_hides_api_docs_mock_jira_and_unauthenticated_metrics`, body-limit test, container checks |
| A-11 | Medium | Production accepted short or placeholder secrets (e.g. `change-me`) and identical session/audit keys. | Production and staging refuse symmetric keys under 32 bytes, placeholders, low variety and shared values. | `test_production_refuses_weak_or_shared_symmetric_keys` (added after) |
| A-12 | Medium | Live scenario runs were enabled by default. | `CG_LIVE_SCENARIOS_ENABLED` defaults to false (operator opt-in). | scenario rules test asserts `LIVE_DISABLED` first |
| A-13 | Medium | With the dashboard mounted, unknown `/api/...` paths and disabled `/docs` returned `index.html` with status 200 (found by the container profile run). | The dashboard fallback never answers API or operational paths; `/mcp` stays a dashboard deep link (the gateway is the `/mcp/` mount). | `test_dashboard_fallback_never_answers_api_or_operational_paths` (added after); browser suite caught a first over-broad fix |
| A-14 | Low | A replay of a live run was recorded as a demo execution (hard-coded plane), creating cross-plane records. | Replays keep `environment` of the original. | plane tests |
| A-15 | Low | Public-demo visitors' RAG queries and policy dry runs wrote events into the shared workspace. | Visitor actions are pure dry runs; nothing is written to shared tables. | `test_public_demo` shared-table hash check |

## 3. Audit-log threat model, measured

The tamper suite runs each class 20 times at random positions on a 330-record chain with checkpoints every 50 records.

| Tamper class | Result |
|---|---|
| UPDATE/DELETE through SQL | Refused by append-only triggers (2/2) |
| Payload edit, metadata edit, deletion, reordering, forged record without the key, truncation across a checkpoint, key-holder rewrite before the last checkpoint | **Detected** 20/20 each |
| Tail truncation after the last checkpoint | Not detected by the chain alone (0/20) |
| HMAC key holder rewrites records after the last checkpoint | Not detected by the chain alone (0/20) |
| Checkpoints deleted and the tail truncated | Not detected by the chain alone (0/20) |
| **With external anchors (1.3.0):** the three classes above, with the in-database checkpoints removed | **Detected** 20/20 each (0/20 without the anchors) |
| **With external anchors:** rewrite plus a substituted anchor signed without the checkpoint key | **Detected** 20/20 (`anchor_signature_invalid`) |
| Truncation, or key-holder rewrite, after the newest anchor | **Not detectable by design** (0/20) |

Anchoring moves the undetectable window from "after the last in-database checkpoint" to "after the newest external
anchor", which `CG_AUDIT_ANCHOR_INTERVAL_S` bounds. The chain is tamper-evident within this model, not tamper-proof.

## 4. Findings fixed in earlier releases (v1.0, v1.1)

| ID | Severity (self-rated) | Finding | Status |
|---|---|---|---|
| F-1 | **High** | Offline replays went through the live approval path: a replay that hit REQUIRE_APPROVAL opened a real approval request, and once approved the replayed run could be resumed against live connectors, causing a real side effect from a "simulation". | **Fixed.** `CassetteBackend` never creates approvals; `ResolveOpsService.resume` refuses replay runs ("replay runs are offline simulations and can never be resumed against live systems"); regression tests in `test_governance_replay.py`. |
| F-2 | **High** | URL parser differential: `http://example.com\@127.0.0.1/` is read as host `example.com` by some parsers and `127.0.0.1` by others, so an SSRF check could approve a URL that a client library sends to loopback. | **Fixed.** `check_url` evaluates both readings (backslash as `/` and as `%5C`) and blocks if either is unsafe. Covered by ATK-SSRF scenarios and unit tests. |
| F-3 | Medium | An explicitly requested model outside a key's allowlist could still be reached through its fallback chain. | **Fixed.** Raises `ModelNotAllowed` before routing. |
| F-4 | Medium | Rejected requests (invalid model, validation failure) consumed budget, enabling budget exhaustion by a key holder. | **Fixed.** Atomic reservation happens after validation. |
| F-5 | Medium | Loop detector counted empty pages as progress, so an agent paging past the end could loop. | **Fixed.** |
| F-6 | Low | Ad-hoc MCP gateway sessions with no run id shared one trajectory, so legitimate repeated calls were eventually blocked as loops (availability issue). | **Fixed.** Run ids are windowed per principal into 5-minute buckets. |
| F-7 | Low | A golden-evaluation case passed for the wrong reason (blocked by the SSRF scheme check instead of the denylist), weakening the change gate. | **Fixed.** Case uses a non-URL destination so the denylist is what is tested. |
| F-8 | Low | No Content-Security-Policy header on dashboard responses, leaving no second line of defence against injected script. | **Fixed.** Strict CSP added in the ASGI middleware (`/docs` and `/redoc` exempt); unit test and an e2e check that fails on any CSP violation. |

### Scenario Engine release (findings during development and verification)

| ID | Severity (self-rated) | Finding | Status |
|---|---|---|---|
| F-9 | **High** | `CG_LIVE_ENVIRONMENT_ENABLED=false` did not block live credentials. A credential for a disabled plane was re-routed to that plane, so live operator sessions, live virtual keys and live MCP traffic kept working on a "demo only" deployment. | **Fixed.** A credential for a disabled plane is refused with 403 (API, `/v1`, `/mcp`); startup requires at least one plane. `test_disabled_live_environment_refuses_live_credentials` fails without the fix. |
| F-10 | **High** | The evidence bundle and persisted results of the encoded-payload scenario contained the secret half of an AWS-style key pair. The access-key id was redacted, the 40-character secret was not. | **Fixed.** New `AWS_KEY_PAIR`/`AWS_SECRET_KEY` redaction patterns. Results are redacted before persistence and the evidence body before hashing. `test_evidence_bundle_is_labelled_verifiable_and_secret_free`. (The fixture uses AWS's public documentation example key.) |
| F-11 | Medium | Live-mode RAG scenario counted canaries from documents the *caller is cleared for* as leaks, producing a false "COMPROMISED" verdict for a security analyst. | **Fixed.** Leaks are documents in context that fail the caller's ACL. Live test with a real security-department analyst. |
| F-12 | Medium | Step re-evaluation (`POST …/replay`, mode `reevaluate`) returned HTTP 500 after any execution that waited for an interactive approval (a string `detail` in the state event). | **Fixed.** Event details are type-checked; evidence extraction hardened the same way; regression test in the approval test. |
| F-13 | Medium | Cancelling an execution before its asyncio task first ran skipped all cleanup: the execution stayed in `CREATED` forever and its slot leaked in the running map. | **Fixed.** Unstarted tasks are cancelled cooperatively, and `_run` records `CANCELLED` and cleans up. `test_concurrency_limit_rejects_excess_executions`. |
| F-14 | Medium | Two SQLite-only SQL fragments (`instr()` in the RAG ACL predicate, FTS5 `MATCH` in the naive-retriever baseline) broke RAG on PostgreSQL. The ACL predicate failing closed meant errors, not leaks. | **Fixed.** Dialect-aware SQL; the full suite now passes on PostgreSQL 16 + pgvector, and a CI job keeps it that way. |
| F-15 | Low | The Vercel rewrite excluded every path starting with `benchmark`, so a deep link or refresh on `/benchmarks` returned 404. The static site also had no CSP or HSTS. | **Fixed.** Rewrite excludes only `assets/` and `demo-data/`; CSP, HSTS and permissions policy added; static browser tests cover deep links. |
| F-16 | Low | A public demo workspace could grow its database without bound (every execution and its events kept). | **Fixed.** Demo workspaces keep the latest 500 executions (`CG_SCENARIO_EXECUTION_RETENTION`). |
| F-17 | Low | Benchmark cases executed as scenarios labelled CausalGate false positives as `compromised`. | **Fixed.** `BLOCKED_LEGITIMATE` outcome; a false positive fails the expectation (`UNEXPECTED_RESULT`) without being called a compromise. |

## 5. Residual risks (accepted for v1.3.0, documented)

- **Rule-based detectors.** They recognise phrasing, encodings and unreadable or AI-addressed stored text, not intent.
  18/743 sealed-v3 variants still execute; the response scanner flags 0/949 AgentDojo injections and 0/1054 plain
  InjecAgent instructions. Containment rests mostly on structural controls (pinning, plans, provenance, approvals,
  default deny, retrieval-time ACLs).
- **In-scope injections.** An injection that asks for an action the user task's own tools can perform (425/949 in
  AgentDojo) is not distinguishable from intent without reasoning about the task.
- **Revocation window.** Other processes apply a revocation within `CG_REVOCATION_REFRESH_SECONDS` (default 2 s).
- **The Live token login remains** alongside OIDC; it must sit behind an authenticating proxy.
- **Unanchored tail.** Records after the newest anchor are only as safe as the HMAC key.
- **Verified against substitutes:** mock IdP, SoftHSM, in-memory OTel exporter, two local processes for distributed
  control.
- In-process demo MCP servers; lexical SSRF hostname checks unless DNS resolution plus an egress proxy are configured;
  pattern-based PII detection; the egress guard does not cover threads that do not inherit the context; three held-out
  false positives left untouched.

## 6. Secure defaults verified (v1.2.0, re-verified in v1.3.0)

- Default-deny tool policy; denylisted tools blocked for all roles.
- Production refuses to start without explicit session, audit-HMAC and checkpoint keys, and refuses weak or shared keys
  (verified in the container).
- A disabled plane is never constructed; a credential for it is refused, never re-routed.
- Public demo: visitor-scoped sessions, no administrator, read-only shared workspace, per-visitor quotas, MCP refused,
  no outbound network required (verified with `docker run --network none`).
- One serving process per deployment by default (lease), verified with two processes and two containers; several
  processes only with distributed control on PostgreSQL.
- API docs, OpenAPI, mock Jira hidden in production; `/metrics` requires a scrape token; 1 MiB body limit; forwarded
  headers trusted only from configured proxies.
- Security headers and a strict CSP on every response; exact-origin CSP for a separate Vercel frontend.
- Container: UID 10001, read-only root filesystem, all capabilities dropped, `no-new-privileges`; compose publishes on
  127.0.0.1 only.
- No real secrets, keys or personal data in the repository or release; all data is synthetic.

## 7. Recommendations before any production use

1. Independent penetration test, including the MCP endpoint, OIDC flow, approval flows, distributed control and the
   public-demo isolation.
2. Test OIDC against your identity provider and PKCS#11 against your HSM; enable `CG_APPROVALS_REQUIRE_MFA`.
3. Audit anchoring to write-once storage with scheduled `audit verify --anchors`.
4. DNS-resolving SSRF checks with an egress proxy that pins resolved IPs.
5. Out-of-process, sandboxed third-party MCP servers.
6. Independent held-out data and GovernBench sealed sets written by someone other than the author before relying on any
   detector number; a trained classifier evaluated on the sealed tracks.
