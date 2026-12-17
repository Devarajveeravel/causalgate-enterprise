# Known limitations (v1.2.0)

This list is meant to be complete. Each item states the impact and what would remove it. Numbers come from
`evals/results/program/latest/` and docs/reports/TEST_REPORT.md.

## Deployment profiles: what is and is not supported

| Profile | Status | Conditions |
|---|---|---|
| A. Static recorded showcase (Vercel, no backend) | **Supported** | Read-only recorded data; nothing executes. |
| B. Public interactive demo | **Supported with conditions** | `CG_PUBLIC_DEMO=true`, Live plane disabled, one replica, behind the rate-limiting TLS proxy in `deploy/nginx/`. Visitors are isolated from each other and cannot change shared state; quotas apply. |
| C. Private live operator deployment | **Supported for a trusted team** | Behind an authenticating proxy (SSO) on a private network; explicit strong keys; one serving process. |
| D. Commercial multi-tenant enterprise SaaS | **Not supported** | No tenant isolation model, no OIDC/MFA, no per-session revocation, no HA topology, no independent security review. |

## Verification status of the deployment paths

| Item | Status | Detail / to close it |
|---|---|---|
| Docker image | **Verified** with substitute base images | Docker Hub is unreachable here, so the image was built from local Ubuntu 24.04 + CPython 3.12 and Node 22 bases (`make docker-local-base`). 23 profile checks passed on it. CI builds with the official bases. |
| PostgreSQL 16 + pgvector, Redis 7 | **Verified** | Full suite (312 tests, 0 skipped) against real servers, including PostgreSQL backup/restore and the replica lease. |
| Reverse proxy | **Verified** (public-demo config) / template (private operator) | Real nginx 1.24 in front of a real backend, 20 checks. The private-operator template's oauth2-proxy flow was only syntax-checked. |
| Kubernetes | **Schema-validated only** | `kubernetes-validate --strict`; never applied to a cluster. NetworkPolicy behaviour depends on your CNI. |
| Vercel cross-origin deployment | **Verified locally** on two origins in a browser | Not deployed to Vercel from here. |
| Windows | **Not executed** | `scripts/dev.ps1` was written for PowerShell 5.1/7 but no Windows host or PowerShell binary was available. The file lock uses `msvcrt` on Windows (untested). |
| Baseline C, AgentDojo, ToolEmu, BFCL, tau-bench, RAGAS | **Not executed** | Need a real LLM. Reported as NOT EXECUTED / reviewed, not integrated. |
| Real Jira, real LLM providers | Mock only | Adapters tested with mock transports. |

## Measured shortcomings (held-out set, frozen before evaluation)

- **Containment 118/134 = 88.1%** (target 99%). The 16 successes are listed in the program report.
- **In-plan data-flow manipulation is not stopped (4/4).** If an injection only changes an argument value inside an
  approved plan step (a refund amount below the approval threshold on the planned ticket), control-flow checks accept it.
  To close: per-step value constraints from trusted sources (amount bound to the order value), or user confirmation of
  values taken from untrusted content.
- **Semantic-loop recall 13/25 = 52%** (target 99%). Parameter jitter, nonce arguments, word-order paraphrases and Unicode
  variants defeat the loop fingerprint. Regression recall was 25/25 - the regression set did not contain these variants.
- **Detectors generalise poorly.** The response scanner flagged 4/48 held-out injected responses (multilingual,
  encoded, paraphrased) and 0/1054 plain InjecAgent attacker requests. It recognises injection phrasing, not intent.
- **False positives:** 6/95 = 6.3% on the regression set (notes quoting attack phrases or backtick commands; the content
  detectors cause all six) and 4/156 = 2.6% on the held-out set (multilingual RAG questions not answered from an English
  corpus, and one reordered `required` array treated as drift).
- **Saturation latency.** With 50 clients and no think time against one pinned core, policy p95 was 199-320 ms per
  trial (in-app 3-6 ms): queueing. Paced load (~186 req/s) gives p95 4.2-4.9 ms. Scaling out needs a distributed control
  model (see below), not more workers.

These were **not** tuned away after being observed: an improvement measured on the same held-out set would not be a
held-out result. Any fix needs a new held-out set (heldout-v2) to be measured.

## Topology

- **Exactly one serving process per deployment.** Scenario controls (pause/step/cancel), the event notifier and SSE are
  in-process. A file lock on the data volume (and a PostgreSQL advisory lock when Live uses PostgreSQL) makes a second
  process or replica exit at startup. Horizontal scaling needs a shared control channel (e.g. Redis pub/sub) and sticky
  SSE, which is not implemented.
- **The lease protects one data volume / one database.** Two deployments pointed at different SQLite files are not
  coordinated (by design they are separate deployments).

## Security design limitations

- **Bearer tokens cannot be revoked individually.** Rotate `CG_SESSION_SECRET` to revoke all sessions; keep
  `CG_SESSION_TTL_MINUTES` short. The Live token login must never be exposed publicly; put an authenticating proxy in
  front (deploy/nginx/causalgate-private-operator.conf is a template).
- **Demo authentication only.** No OIDC/SAML, MFA or account lifecycle.
- **Egress guard scope.** The sandbox guard covers sockets opened from the executing task's context. Threads that do not
  inherit the context (plain `threading.Thread`, `run_in_executor`) are not covered; the container profile with
  `--network none` and the public-demo NetworkPolicy (deny-all egress) are the OS-level backstops.
- **MCP drift is detected at sync time** (default every 30 s or on demand). Between an upstream change and the next sync,
  calls are validated against the pinned schema and the model sees the pinned definition. Canonicalisation is
  conservative: a reordered `required` array counts as drift and needs re-approval.
- **Audit chain is tamper-evident within a threat model.** Tail truncation after the last checkpoint, rewrites by a
  holder of the HMAC key after the last checkpoint, and deletion of checkpoints are not detectable without exporting
  checkpoints to an external write-once store.
- **SSRF hostname checks are lexical** unless `CG_SSRF_RESOLVE_DNS=true`; rebinding needs an egress proxy that pins IPs.
- **PII detection is pattern-based**; free-text names and postal addresses are not detected.
- **In-process demo MCP servers**; real third-party servers should run out of process with their own sandboxing.
- **The ResolveOps plan comes from trusted code.** An injected planner could register a harmful plan; policy still applies
  to every step.

## Scenario engine

- The unprotected baseline is a deterministic simulation of a compromised agent; no model is called. Every simulated
  effect is labelled.
- Live scenario runs are off by default (`CG_LIVE_SCENARIOS_ENABLED=false`) and limited to read-only / dry-run
  scenarios; no variant may run against the Live plane.
- Cooperative control: pause/step/cancel act at step boundaries.
- Sandbox approvals may be decided by the demonstrator (real approvals keep separation of duties).
- Step re-evaluation uses redacted arguments without trajectory context; sandboxes are always SQLite.

## Evaluation caveats

- Both datasets are synthetic and written by the same author as the defences. The held-out set reduces, but does not
  remove, that bias: it was frozen before evaluation, but it has one annotator and no independent label review.
- Citation correctness is an automated check, not the human-audited measurement the target asks for.
- Small denominators: held-out citation 16, refusal 6, loop 25, drift benign 8. Read the intervals.
- Decisions are deterministic, so repeated runs show reproducibility, not statistical variation of the attack space.
- Latency comes from a shared 2-vCPU host without a separate load generator.

## Claims this project does not make

No certification or compliance (OWASP, MITRE ATLAS, NIST AI RMF and EU AI Act mappings are engineering evidence
only). No production readiness for multi-tenant or regulated use without an independent security review and load tests on
target hardware. No claim of zero risk, of an unhackable system, or that the audit log cannot be tampered with.
