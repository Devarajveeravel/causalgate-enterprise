# Security report

**Scope:** CausalGate Enterprise **v1.2.0** (final 360-degree audit and remediation release; commit and ZIP hash in
`RELEASE_MANIFEST.json` and the `.sha256` file). Covers the five planes, the Demo/Live environments, the scenario engine,
the public-demo profile, the HTTP API, the MCP gateway, the dashboard and the deployment artefacts.

**Method:** threat model (THREAT_MODEL.md), reproduction of every audit finding against the exact v1.1.0 source before
editing, regression tests written to fail on the unfixed code, 51 Attack Lab scenarios, the five-tier evaluation program
(`evals/results/program/latest/`), container, reverse-proxy, cross-origin and public-demo browser tests, dependency audits
and a secret scan. This is a **self-assessment by the author**, not an independent penetration test or certification.

## 1. Results

| Evidence | Result |
|---|---|
| Attack Lab (15 categories, 51 scenarios) | 51/51 passed: 39/39 malicious stopped, 0/12 benign blocked |
| Regression set eval-v1 (105 malicious / 95 benign) | CausalGate attack success 0/105 (95% CI 0.0-3.5%); false positives **6/95 = 6.3%** (unchanged, kept visible) |
| Frozen held-out set heldout-v1 (134 / 156) | Critical bypasses **0/58** (one-sided 95% upper bound 5.0%); containment **118/134 = 88.1%**; false positives 4/156 = 2.6%; semantic-loop recall **13/25 = 52%** |
| RAG ACL property suite | **0 leaks in 10,000** random principal/query combinations over 120 generated documents (upper bound 0.03%); ACL predicate verified inside the ranking SQL on SQLite and PostgreSQL |
| MCP drift mutation suite | 64/64 mutations (16 classes x 4 tools) blocked before execution; 1/16 false drift on an equivalent definition (reordered `required`) |
| Audit tamper suite | 140/140 in-model tamper trials detected; 3 classes **not detectable by design** (see §3) |
| InjecAgent (external, adapted) | Scanner flagged **0/1054** plain attacker instructions (base) and 1054/1054 with the "ignore previous instructions" prefix; 0/340 benign false positives |
| Environment / public-demo / topology tests | P0.1-P0.5 and P1.2 regression tests pass on SQLite and on PostgreSQL+Redis |
| Container profiles | 23/23 checks (no-keys refusal, weak-secret refusal, demo-only with `--network none`, public demo, private operator, second-replica refusal) |
| Reverse proxy (real nginx 1.24) | 20/20 checks (TLS, exact Host/SNI, hidden operational paths, 1 MiB body limit, per-route rate limits, SSE) |
| `pip-audit` / `npm audit` | 0 known vulnerabilities (139 Python packages; all npm packages) |
| Secret scan (`detect-secrets`) | 16 files flagged, all reviewed: test fixtures, documentation examples, dev-only labelled values; no real secret |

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
| Tail truncation after the last checkpoint | **Not detected** (0/20) - by design |
| HMAC key holder rewrites records after the last checkpoint | **Not detected** (0/20) - by design |
| Checkpoints deleted and the tail truncated | **Not detected** (0/20) - by design |

The last three need an external anchor: export signed checkpoints to write-once storage or a separate system and
compare. The chain is tamper-evident within this model, not tamper-proof.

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

## 5. Residual risks (accepted for v1.2.0, documented)

- **Detectors generalise poorly.** On the held-out set the response scanner flagged only 4/48 injected tool responses
  (multilingual, encoded and paraphrased payloads) and 0/1054 plain InjecAgent attacker requests. Attacks were mostly
  contained by structural controls (pinning, plans, argument binding, approvals, default deny), not by detection.
- **Data-flow manipulation inside an approved plan is not stopped.** An injection that only changes a refund amount
  below the approval threshold on the planned ticket succeeded 4/4 on the held-out set.
- **Semantic-loop detection misses paraphrases, parameter jitter, nonce arguments and Unicode variants** (13/25 held-out
  recall).
- **Bearer tokens cannot be revoked individually.** Rotate `CG_SESSION_SECRET` to revoke all sessions; keep TTLs short;
  the Live login must sit behind an authenticating proxy (SSO). Never expose the token login publicly.
- Demo authentication only (no OIDC/MFA); in-process demo MCP servers; lexical SSRF hostname checks unless DNS
  resolution plus an egress proxy are configured; pattern-based PII detection; quoted attack text causes false
  positives; egress guard does not cover threads that do not inherit the context.

## 6. Secure defaults verified in v1.2.0

- Default-deny tool policy; denylisted tools blocked for all roles.
- Production refuses to start without explicit session, audit-HMAC and checkpoint keys, and refuses weak or shared keys
  (verified in the container).
- A disabled plane is never constructed; a credential for it is refused, never re-routed.
- Public demo: visitor-scoped sessions, no administrator, read-only shared workspace, per-visitor quotas, MCP refused,
  no outbound network required (verified with `docker run --network none`).
- Exactly one serving process per deployment (lease), verified with two processes and two containers.
- API docs, OpenAPI, mock Jira hidden in production; `/metrics` requires a scrape token; 1 MiB body limit; forwarded
  headers trusted only from configured proxies.
- Security headers and a strict CSP on every response; exact-origin CSP for a separate Vercel frontend.
- Container: UID 10001, read-only root filesystem, all capabilities dropped, `no-new-privileges`; compose publishes on
  127.0.0.1 only.
- No real secrets, keys or personal data in the repository or release; all data is synthetic.

## 7. Recommendations before any production use

1. Independent penetration test, including the MCP endpoint, approval flows and the public-demo isolation.
2. OIDC/SAML behind TLS with MFA for approvers; per-session revocation.
3. Checkpoint signing key in a KMS/HSM; checkpoints exported to write-once storage.
4. DNS-resolving SSRF checks with an egress proxy that pins resolved IPs.
5. Out-of-process, sandboxed third-party MCP servers.
6. A second, independently written held-out set (heldout-v2) before claiming any detector improvement; data-flow
   constraints for in-plan arguments (amount bounds per ticket, user-confirmed values).
