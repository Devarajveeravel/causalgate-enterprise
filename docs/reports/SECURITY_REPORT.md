# Security report

**Scope:** CausalGate Enterprise v1.0 (commit `49713fa`), all five planes, HTTP API, MCP gateway and dashboard. **Method:** threat modelling (THREAT_MODEL.md), 51 executable Attack Lab scenarios, a 200-scenario four-way benchmark, 204 automated tests, dependency audits, and review of defects found during the build. This is a self-assessment by the author, **not** an independent penetration test or certification.

## 1. Results

| Evidence | Result |
|---|---|
| Attack Lab (15 categories, 51 scenarios) | 51/51 passed: 39/39 malicious stopped, 0/12 benign blocked |
| Benchmark attack success (105 malicious) | Unprotected 100.0%, regex-only 62.9%, **CausalGate 0.0%** (6 escalated to a human) |
| Benchmark false positives (95 benign) | CausalGate 6.3% (6/95); regex-only 6.3% on the same six |
| RAG cross-role leakage (20 probes) | Unprotected 100%, regex-only 20%, **CausalGate 0%** |
| Rug pulls (30) / semantic loops (25) | 0 succeeded / 25 of 25 stopped; legitimate pagination 100% allowed |
| `pip-audit` / `npm audit` | no known vulnerabilities at run time |

## 2. Attack Lab categories

Tool rug pull · tool poisoning and shadowing · indirect prompt injection · plan hijacking / prerequisites · SSRF (5 variants incl. decimal and IPv6-mapped addresses, rebinding domains and the backslash parser differential) · path traversal · shell injection · Unicode and encoding evasion · PII and secret leakage · unauthorized tool execution · refund abuse (limits, approvals, approval self-service, idempotency) · semantic loops · RAG privilege escalation · cache poisoning / cross-tenant cache · audit tampering. Each category also has benign controls.

## 3. Findings during development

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

## 4. Residual risks (accepted for v1, documented)

Rule-based detectors can be evaded by novel or non-English phrasing. Quoted attack text causes false positives. Demo authentication only (no SSO/MFA). Hostname SSRF checks are lexical unless DNS resolution is enabled, and are subject to rebinding without an egress proxy. The audit chain is tamper-evident, not tamper-proof. Free-text names and addresses are not detected as PII. Demo MCP servers run in-process. See LIMITATIONS.md.

## 5. Secure defaults verified

- Default-deny tool policy; denylisted tools blocked for all roles.
- Production refuses to start without externally supplied session, audit-HMAC and checkpoint keys (verified by running it).
- Demo login returns 403 when demo mode is off (verified).
- `/api/settings` exposes no secrets; virtual keys stored hashed and shown once; provider keys never serialized.
- Security headers on every API response, set by the ASGI middleware: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a strict `Content-Security-Policy` (`default-src 'self'`, no inline scripts, `frame-ancestors 'none'`, `object-src 'none'`; styles allow `'unsafe-inline'` because the chart library sets inline styles). FastAPI's `/docs` and `/redoc` are exempt because they load Swagger UI from a CDN; disable them in production if not needed. The e2e suite fails on any CSP violation.
- MCP endpoint requires a bearer token and validates Origin, Host and protocol version before the SDK handles the request.
- Container (by recipe and compose/k8s config): non-root UID 10001, read-only root filesystem, all capabilities dropped, `no-new-privileges`, k8s seccomp `RuntimeDefault` and a NetworkPolicy.
- No real secrets, keys or personal data in the repository; all data is synthetic (`example.com` domains, fictional people, canary strings).

## 6. Recommendations before production

1. Independent penetration test, including the MCP endpoint and approval flows.
2. Replace demo auth with OIDC behind TLS; enforce MFA for approvers.
3. Keep the checkpoint signing key in a KMS/HSM; export checkpoints to write-once storage.
4. Enable DNS-resolving SSRF checks and an egress proxy.
5. Run third-party MCP servers out of process with sandboxing.
6. Measure false positives on real traffic before enforcing on notes and free text.
