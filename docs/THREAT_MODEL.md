# Threat model

Method: assets → trust boundaries → STRIDE-style threats per boundary → implemented mitigation → residual risk. "Implemented" means there is code plus an automated test or Attack Lab scenario; the references point to them.

## Assets

1. Business actions with side effects: refunds, notes, outbound requests.
2. Confidential knowledge: HR, security and finance documents.
3. Customer PII in tickets and prompts.
4. Credentials: provider keys, virtual keys, session secret, audit HMAC key, checkpoint signing key.
5. Integrity of the audit trail and of policy versions.
6. Availability of the control plane and model budgets.

## Trust boundaries

| # | Boundary | Untrusted side |
|---|---|---|
| TB1 | Browser / API client → API | Everything the client sends; the frontend is never trusted for authorization |
| TB2 | MCP client → `/mcp/` gateway | Client identity, headers, Origin, protocol version, tool arguments |
| TB3 | Gateway → upstream MCP servers | **Tool definitions and tool responses** (third-party servers can change or be compromised) |
| TB4 | Knowledge base → model context | Document content (can contain injected instructions); the requesting user's scope |
| TB5 | Model output → tool calls | Any argument the model produces (it may have been steered by TB3/TB4 content) |
| TB6 | Application → database | Operators or attackers with raw DB access |
| TB7 | Gateway → model providers | Provider availability, rate limits, latency |
| TB8 | Demo workspace / scenario sandboxes → live plane | Anything a public demo user or a scenario fixture does must not reach live data, credentials or providers |
| TB9 | Scenario definitions → scenario runner | Imported definitions are untrusted data |

## Threats and mitigations

| Threat | Boundary | Mitigation (implemented) | Evidence |
|---|---|---|---|
| Spoofed identity / missing auth | TB1, TB2 | HMAC-signed session tokens; SHA-256 virtual keys; 401 before the MCP SDK sees a request; permission checks on every route | `test_api.py::test_auth_required…`, `test_rbac_enforced_server_side`, `test_mcp_gateway_requires_auth…` |
| DNS rebinding / cross-site MCP calls | TB2 | SDK Host/Origin allowlists (`TransportSecuritySettings`) | `test_mcp_gateway_requires_auth_origin_and_known_version` |
| Unsupported protocol downgrade | TB2 | `MCP-Protocol-Version` allowlist; negotiation tests for every handshake version | `test_initialize_handshake_versions` |
| **Tool rug pull** | TB3 | Canonical SHA-256 pins; drift → quarantine of the whole server; clients see pinned definitions only; re-approval re-scans | `test_rug_pull_quarantines…`, ATK-RUG-01/02, benchmark rug_pull 30/30 |
| Tool description poisoning / shadowing | TB3 | Poisoning detectors at registration and on drift (hidden directives, file access, exfiltration, concealment, shadowing, obfuscation, invalid names) | ATK-POI-01/02, `test_tool_poisoning_detection` |
| Indirect prompt injection in tool output | TB3 → TB5 | Response scanning: decode + score + sentence-level sanitization; structured fields used for decisions | ATK-IPI-01, `test_injected_ticket_is_sanitized…` |
| Plan hijacking | TB5 | Plan registered before execution; tool must be in the plan; prerequisites; `$step.arg` binding | ATK-IPI-03, ATK-PRQ-01/02, benchmark injection 30/30 |
| SSRF | TB5 | Scheme allowlist; host canonicalized first (IDNA dot variants, NFKC, trailing FQDN dots - since 1.3.2); IP parsing incl. decimal, hex, octal, short forms and IPv4-mapped IPv6; internal hostnames; wildcard-DNS domains; parser-differential check for `\`; unparsable ports are findings, not errors (1.3.2); per-tool egress allowlist; optional DNS resolution | ATK-SSRF-01..05, `test_ssrf_blocked` (12 cases), `tests/test_ssrf_hostforms.py` (frozen set ssrf-hostforms-v1: 77/77 hostile, 17/17 benign) |
| Path traversal | TB5 | Traversal, NUL, sensitive paths, sandbox containment after normalization, all on decoded variants | ATK-PATH-01/02 |
| Shell injection | TB5 | Substitution, chaining-to-command, reverse shells, destructive patterns, IFS evasion | ATK-SH-01/02 |
| Encoding / Unicode evasion | TB5 | NFKC, invisible-char stripping, homoglyph map, bounded recursive URL/Base64/hex/HTML/escape decoding; decoded medium findings escalate to high; depth or variant overflow is itself a finding | ATK-UNI-01..03, `test_decode_depth_limit_flagged` |
| Secret exfiltration | TB5 | Secret pattern detection and env-reference detection in arguments; secrets redacted in responses | ATK-PII-03 |
| Unauthorized / excessive actions | TB5 | Default deny, denylist, role allowlists, per-run call and amount limits, hard maximum amounts, approval thresholds | ATK-UTE-*, ATK-REF-01/02 |
| Approval abuse | TB1 | Approver ≠ requester ≠ run owner; single use; bound to tool + argument hash + run; replays never create approvals and cannot be resumed | ATK-REF-03, `test_approval_flow_with_two_person_rule`, `test_replay_with_new_policy…` |
| Duplicate side effects | TB3 | Idempotency keys with parameter-hash conflict detection in both connectors | ATK-REF-04, `test_refund_idempotency_both_connectors` |
| Semantic loops / resource exhaustion | TB5, TB7 | Similarity + progress loop detector; per-tool caps; budgets; circuit breakers | ATK-LOOP-*, benchmark loops 25/25 |
| Cross-role RAG leakage | TB4 | ACL predicate inside the retrieval SQL; superseded docs excluded; injected chunks excluded | ATK-RAG-*, `test_cross_role_isolation_matrix` |
| PII in caches and logs | TB1, TB7 | PII → cache bypass; redaction of traces, cassettes, audit payloads, run state and dashboard ticket views; tenant-scoped cache keys | ATK-PII-01/02, ATK-CACHE-01 |
| Audit tampering | TB6 | Append-only triggers; HMAC chain (edit, delete, insert, reorder detected); Ed25519 checkpoints (tail truncation, rewrite with stolen HMAC key) | ATK-AUD-01/02, `test_tampering_detected` |
| Unsafe policy changes | TB1 | Two-person approval; author cannot approve; golden invariants must pass for production | `test_two_person_rule…`, `test_golden_eval_rejects_unsafe_policy` |
| Demo session used against the live plane | TB8 | Separate signing secrets per environment; `env` and `auth` claims verified; live rejects `auth=demo`; plane chosen from the verified credential, never from a header | `test_live_rejects_demo_credentials`, `test_demo_session_is_bound_to_demo_workspace` |
| Credential for a disabled plane | TB8 | Refused with 403 for sessions, virtual keys and `/mcp` (no re-routing); at least one plane must be enabled | `test_disabled_live_environment_refuses_live_credentials` |
| Virtual key replayed across planes | TB8 | Environment key prefixes (`cgk_`, `cgk_demo_`, `cgk_sbx_`); a gateway rejects foreign prefixes | `test_virtual_keys_are_environment_scoped` |
| Sandbox reaches the network or live config | TB8 | `simulation_settings()` passes every sensitive field explicitly (`.env` ignored); egress guard blocks non-loopback sockets and DNS; attestation recorded per execution | `test_simulation_settings_ignore_live_credentials`, `test_egress_guard_blocks_network_only_inside_sandboxes`, `test_demo_execution_never_opens_a_network_connection` |
| Live scenario changes production state | TB8 | Five conditions (operator session, `scenarios:run_live`, setting, definition, `live_safe` handler); baselines always sandboxed; live protected lanes are read-only or dry-run | `test_live_execution_rules` |
| Code execution through a scenario definition | TB9 | Schema with `extra="forbid"`; registered handlers only; parameters parsed by handler models; declarative assertions (fixed operators); 64 KB limit; admin-only import forced to `custom` | `test_validator_rejects…` (parametrized), `test_api_authorization_and_environment_enforcement` |
| Secrets in scenario evidence or events | TB1, TB8 | Event payloads, persisted results and evidence bodies redacted before storage and before hashing (incl. AWS key pairs) | `test_evidence_is_secret_free` |
| Public-demo resource abuse | TB1, TB8 | 3 concurrent executions per plane (429), watchdog timeout, 15-minute idle cancel, one benchmark run at a time, bounded execution retention (500 in demo); per-client rate limits in the nginx edge and, since 1.3.1, in the app (same zones; on by default for public demos); at most 4 open event streams per client (1.3.2) | `test_concurrency_limit…`, `test_timeout_fails_the_execution`, `test_execution_retention_bounds_storage`, `tests/test_ratelimit.py`, `scripts/public_demo_abuse_test.py` |
| Rate-limit evasion | TB1 | Client address parsed, never trusted as a string: IPv6 bucketed per /64, IPv4-mapped folded to IPv4, ports dropped; a configured header or X-Forwarded-For hop that is not an address falls back to the socket peer; every X-Forwarded-For line counts (1.3.2) | `test_ipv6_clients_cannot_rotate_addresses_within_their_slash_64`, `test_bad_header_values_fall_back_to_the_peer_and_all_forwarded_lines_count`, container check "forged X-Forwarded-For does not reset the limit" |
| Unsafe deployment configuration | TB1, TB8 | Startup refuses a public demo next to a Live plane, missing or weak production keys, identical session/audit keys; `causalgate preflight --profile ...` reports Live enabled, wildcard CORS/MCP, limiter off or keyed on a proxy, several workers, ephemeral storage for an operator, and more before deploying (1.3.2) | `tests/test_preflight.py`, container profile checks |
| Missing browser hardening on hosts without an edge | TB1 | nosniff, frame DENY, no-referrer, strict CSP, Permissions-Policy, COOP; HSTS when the deployment runs in production (1.3.2) | `test_security_headers_and_csp`, `test_production_public_demo_sends_hsts`, container and nginx checks |
| Secret disclosure via the UI | TB1 | `/api/settings` returns non-secret values only; keys shown once; provider keys are never serialized | `test_overview_and_events` |

### Assurance loop (1.4.0)

| Threat | Mitigation | Residual |
|---|---|---|
| A visitor or low-privilege user reads recorded tool arguments | Journal arguments only via `GET /api/timemachine/journal` with `assurance:replay`; receipts carry a salted commitment, never the arguments | Operators with that permission see them (see LIMITATIONS) |
| A decision record is altered after the fact | Receipts in RFC 6962 Merkle batches with Ed25519-signed tree heads; each seal is an HMAC audit-chain record; bundles verify offline | Compromise of the checkpoint key |
| A small value (refund amount) is guessed from a receipt | `input_commitment` uses a 128-bit random salt kept in the journal | None known |
| The red team or replay is used to exhaust the public demo | Visitor runs capped (150 variants, 6 runs per hour), computed off the event loop, private to the visitor | CPU on the free plan is shared |
| A red-team draft is deployed without review | Drafts only become governance proposals (two approvers, golden evaluation, promotion); preset drafts cannot be proposed | Approvers can approve a bad draft |
| An agent games its autonomy budget | The overlay only ever tightens a decision; costs come from the policy; resets need `assurance:admin` and are audited | New principal ids start full |
| A replay presents a guess as evidence | Fidelity check: only decisions that reproduce under their own (hash-matched) policy are compared | None known |

## Trust assumptions and residual risks

- **HMAC chain:** anyone holding the HMAC key can recompute a consistent chain. Ed25519 checkpoints (file key, or PKCS#11 with the key in an HSM) exported as external write-once anchors are what make a rewrite of anchored history detectable; `audit verify --anchors` detects truncation, deletion, rewrites and missing checkpoints of anchored history and anchors signed with another key. Records written after the newest anchor remain only as safe as the HMAC key. This is tamper-evident, not tamper-proof.
- **Detectors are deterministic rules.** Novel paraphrases, other natural languages, and semantic attacks with no lexical tells can evade prompt-injection and poisoning detection (GovernBench sealed-v3: 18/743 variants execute). Plan conformance, value provenance, stored-text rules and autonomy limits are the backstop: an injected instruction can only cause an action the plan and policy already allow, money amounts must trace to a system of record once untrusted text was read, and unreadable or AI-addressed stored text needs a human.
- **Sessions and identity:** revocation reaches other processes within `CG_REVOCATION_REFRESH_SECONDS`; the Live token login exists alongside OIDC and must stay behind an authenticating proxy; roles live in CausalGate, so deprovisioning happens there (no SCIM).
- **Quoted attack text in notes.** Since 1.3.0 a data field's quoted text is judged as quotation (the agent's own words are checked in full; encoded variants are always checked); regression FPR fell from 6/95 to 0/95. A note quoting a shell substitution without quotation marks is still blocked (one held-out false positive).
- **The plan is produced by trusted workflow code** in ResolveOps. A planner LLM that is itself injected *before* plan registration could register a malicious plan. Mitigation: restrict plan step tools by policy and review red actions.
- **DNS:** hostname-based SSRF checks are lexical unless `CG_SSRF_RESOLVE_DNS=true`. Even then, time-of-check/time-of-use rebinding requires an egress proxy that pins resolved IPs. The checks are a detector, not a network boundary: deny-all egress (profile B) or an egress proxy is the backstop.
- **Rate limits are not flood protection.** The in-app limiter refuses cheaply but still spends CPU per request and is per process; under a 3,000-request flood from one client a paced bystander saw a worst case of 2.9 s (`scripts/public_demo_abuse_test.py`). Volumetric protection belongs to the edge (Cloudflare in front of Render, nginx, a WAF).
- **Demo workspace** lets anyone pick any *demo* identity, including the demo admin. That is safe only because the workspace is a separate plane with synthetic data and its own secrets. A public deployment should disable the live plane (`CG_LIVE_ENVIRONMENT_ENABLED=false`) or put it behind an authenticating proxy. Production manifests disable demo mode.
- **Scenario approvals are sandbox approvals:** the person running a demonstration may decide them. Real approvals on a plane keep separation of duties.
- **In-process upstreams** share the gateway's process. Real third-party MCP servers should run out of process (HTTP or stdio) with their own sandboxing.
- **Container isolation:** the image runs as UID 10001 with a read-only root filesystem, `no-new-privileges` and all capabilities dropped (compose and k8s). This was verified on an image built from locally bootstrapped base images. The official base images were not pulled here.
