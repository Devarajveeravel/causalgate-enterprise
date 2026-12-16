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
| SSRF | TB5 | Scheme allowlist; IP parsing incl. decimal, hex, octal, short forms and IPv4-mapped IPv6; internal hostnames; wildcard-DNS domains; parser-differential check for `\`; per-tool egress allowlist; optional DNS resolution | ATK-SSRF-01..05, `test_ssrf_blocked` (12 cases) |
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
| Secret disclosure via the UI | TB1 | `/api/settings` returns non-secret values only; keys shown once; provider keys are never serialized | `test_overview_and_events` |

## Trust assumptions and residual risks

- **HMAC chain:** anyone holding the HMAC key can recompute a consistent chain. Ed25519 checkpoints exported off-host (or a signing key kept in a KMS/HSM) are what make a rewrite detectable. Truncation after the last exported checkpoint cannot be detected. This is tamper-evident, not tamper-proof.
- **Detectors are deterministic rules.** Novel paraphrases, other natural languages, and semantic attacks with no lexical tells can evade prompt-injection and poisoning detection. Plan conformance and autonomy limits are the backstop: an injected instruction can only cause an action the plan and policy already allow.
- **Legitimate quoted attack text is blocked.** For example, a support note quoting a phishing email. The benchmark measures this at 6.3% FPR on its benign set.
- **The plan is produced by trusted workflow code** in ResolveOps. A planner LLM that is itself injected *before* plan registration could register a malicious plan. Mitigation: restrict plan step tools by policy and review red actions.
- **DNS:** hostname-based SSRF checks are lexical unless `CG_SSRF_RESOLVE_DNS=true`. Even then, time-of-check/time-of-use rebinding requires an egress proxy that pins resolved IPs.
- **Demo mode** lets anyone pick any identity. It must be disabled outside demos (`CG_DEMO_MODE=false`; production manifests do so).
- **In-process upstreams** share the gateway's process. Real third-party MCP servers should run out of process (HTTP or stdio) with their own sandboxing.
- **Container isolation:** the image runs as UID 10001 with a read-only root filesystem, `no-new-privileges` and all capabilities dropped (compose and k8s). The image itself was not built in the development sandbox (registry blocked).
