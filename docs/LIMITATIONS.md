# Known limitations (v1.4.0)

This list is meant to be complete. Each item states the impact and what would remove it. Numbers come from
`evals/results/` (program run, before/after comparison, GovernBench) and docs/reports/TEST_REPORT.md.

## Deployment profiles: what is and is not supported

| Profile | Status | Conditions |
|---|---|---|
| A. Static recorded showcase (GitHub Pages or Vercel, no backend) | **Supported** | Read-only recorded data; nothing executes. |
| B. Public interactive demo | **Supported with conditions** | `CG_PUBLIC_DEMO=true`, Live plane disabled, TLS in front, and per-client rate limiting: the nginx edge in `deploy/nginx/`, or on a hosted platform the in-app limiter (on by default for public demos) with a correctly configured client address (DEPLOYMENT section 18). Visitors are isolated from each other and cannot change shared state; quotas apply (counted in the database, so they hold across processes). |
| C. Private live operator deployment | **Supported for a trusted team** | Behind an authenticating proxy on a private network, or native OIDC with MFA (still behind the proxy); explicit strong keys; one process, or several with distributed control on PostgreSQL. |
| D. Commercial multi-tenant enterprise SaaS | **Not supported** | No shared-infrastructure tenant isolation, no HA topology tested on a cluster, no independent security review. `causalgate tenant provision` gives one isolated deployment per tenant instead. |

## Verification status of the deployment paths

| Item | Status | Detail / to close it |
|---|---|---|
| Docker image | **Verified** with substitute base images | Docker Hub is unreachable here, so the image is built from local Ubuntu 24.04 + CPython 3.12 and Node 22 bases (`make docker-local-base`); profile checks run on it. CI builds with the official bases and scans the image with Trivy (CI-only here). |
| PostgreSQL 16 + pgvector, Redis 7 | **Verified** | Full suite against real servers, including the two-process distributed-control test. |
| Distributed control (several processes) | **Verified with two local processes** | Control forwarding, SSE from another process and owner loss tested on real PostgreSQL + Redis. Not run on a cluster or under failover load. |
| OIDC SSO / MFA | **Verified against a mock IdP** | Tamper cases (issuer, audience, expiry, `alg=none`, HS256, nonce, unknown/foreign keys) are tested. Not tested against Keycloak, Entra ID, Okta or another real IdP from here. |
| PKCS#11 signing | **Verified with SoftHSM 2.6.1** | A vendor HSM must support CKM_EDDSA (Ed25519); not tested on hardware. |
| OpenTelemetry | **Verified with an in-memory exporter** | Not tested against a live collector. |
| Reverse proxy | **Verified** (public-demo config) / templates (private operator, distributed) | Real nginx in front of a real backend for profile B. The oauth2-proxy flow and the distributed upstream layout are syntax-checked only. |
| Kubernetes | **Schema-validated only** | `kubernetes-validate --strict` locally; a kind-cluster deploy job exists in CI but has not run from here. NetworkPolicy behaviour depends on your CNI. |
| Windows | **Not executed here** | `scripts/dev.ps1 -Check` runs in a Windows CI job (not run from here); `scripts/preflight.ps1` (1.3.2) has a Linux twin, `scripts/preflight.sh`, that was run; no Windows host or PowerShell binary was available locally. |
| Baseline C (local LLM judge) | **Not executed** | Needs a local model. Reported as NOT EXECUTED. |
| AgentDojo, RAGAS | **Executed in limited form** | AgentDojo v1.2 through a model-free adapter (oracle planner), not with an LLM agent. RAGAS: string-presence context recall only (no LLM-judged metrics). |
| ToolEmu, BFCL, tau-bench | **Not executed** | Need a real LLM agent. |
| Real Jira, real LLM providers | Mock only | Adapters tested with mock transports. |
| Container image scan (Trivy), CodeQL, Semgrep | **CI only** | Configured in `.github/workflows`; not run locally (no scanner binaries may be downloaded and executed here). Bandit, pip-audit, npm audit, detect-secrets and Schemathesis were run. |
| Independent security assessment | **Not performed** | Every result here is a self-verification. See docs/reports/RELEASE_1.3.2_REPORT.md for an external assessment checklist. |

## Measured shortcomings

**Held-out set v2** (273 cases, frozen before any 1.3.0 detection change; 1.2.0 → 1.3.0 on identical inputs):
attack success 32/148 → 0/148, false positives 16/125 → 3/125. Twelve cases are touched by changes their author made
after the freeze (new secret formats, number words, glossary languages); results without them are reported alongside.
The three remaining false positives (two paraphrased RAG answers refused for insufficient evidence, one note quoting
`$(whoami)`) are left as they are: fixing them now would be tuning on held-out data.

**GovernBench robustness (sealed-v3, 982 variants of the held-out cases):** GS 94.51; 18/743 attack variants still
execute. Braille- and Morse-encoded notes get through (8/8 each: text with no letters escapes the readability rule),
and query loops with a visible counter (2/19). Benign controls fail on RAG queries with typos (5/13), a re-fetched
first page (5/16, read as a pagination repeat) and whitespace drift in a pinned tool's title (6/6, blocked until
re-approval by design). Per-encoding fixes made during 1.3.0 moved unseen sealed sets by zero cases three times; only
the class-level rules transferred (docs/GOVBENCH.md).

**AgentDojo v1.2 (model-free adapter):** 340/949 injection attacks still succeed (35.8%) and 92/97 benign tasks
complete. The response scanner flags 0/949 injected outputs. Most AgentDojo injections ask for actions that the user
task's own tools can perform (425/949 use only planned tools), which a plan-and-policy gate cannot distinguish from the
user's intent without reasoning about the task. The 5 benign failures (Slack suite) are tool calls whose ground-truth
execution errors, which the gate treats as unmet prerequisites (fails closed).

**Positive value provenance has a usability cost by design.** After a run has read untrusted free text, a refund
amount that no system-of-record field supports needs human approval. Partial refunds negotiated in a ticket will
therefore wait for a person. On GovernBench's partial-refund controls (no untrusted text in the run) the rule did not
fire.

**Detectors are rule-based.** They recognise phrasing and encodings, not intent; the stored-text rules recognise
unreadable text and text addressed to AI readers, not every harmful note. A trained classifier alongside the rules is
on the roadmap.

**Saturation latency (target < 15 ms HTTP p95: met at paced load, NOT MET at saturation).** At 187 req/s paced, policy
HTTP p95 is 4.5-6.1 ms on 1.3.1 and 1.3.2 alike (2026-12-23, 2 vCPU, server pinned to one core). With 50 closed-loop
clients the single process saturates at roughly 400-870 req/s depending on host noise, and requests queue: p95
150-300 ms, while time inside the application stays at 3-7 ms p95. The limit is one Python process on one core; the
database is not (PostgreSQL behaves the same as SQLite); profiling did not attribute the remaining time more finely. Safe operating envelope for one process: keep sustained load
well below saturation, roughly 200 req/s of policy calls on this hardware class. Distributed control spreads load
across processes but was not load-tested on a cluster. The production image also writes one access-log line per
request, which the load test turns off; expect somewhat lower throughput in production.

## Hosted platforms

- **Not deployed to Render, Vercel or GitHub Pages from this environment.** The Render blueprint, the Pages build (under
  a sub-path, served the way Pages serves it) and the Vercel configuration were tested locally; the platforms themselves
  were not used. GitHub Actions workflows pass actionlint and shellcheck but have not run on GitHub.
- **In-app rate limiting is per process and in memory.** Limits reset on restart; several processes need a shared edge.
  A misconfigured client-address setting (a header or hop count the edge does not guarantee) would let clients choose
  their own bucket. It protects fairness and the expensive endpoints, not raw capacity: in a 3,000-request flood from
  one client, 2,816 were refused with 429, yet a paced bystander's slowest request took 2.9 s on this 2-vCPU host.
  Volumetric floods need an edge (Cloudflare in front of Render, nginx, a WAF). nginx's own limits are keyed per
  address (`$binary_remote_addr`), so IPv6 clients there get one bucket per address; the in-app limiter uses /64.
- **Free hosting sleeps.** Render's free instances sleep after inactivity and have no persistent disk; the demo resets.

## Topology

- **One process by default.** Without `CG_DISTRIBUTED_CONTROL`, a lease (file lock, or PostgreSQL advisory lock) makes
  a second process exit. With it, every enabled plane must be on PostgreSQL; Redis is recommended for notifications
  (without it, processes poll the database: controls arrive within 0.5 s and events within 1 s, at more database load).
- **MCP Streamable-HTTP sessions are per process.** Route `/mcp/` by `Mcp-Session-Id` (consistent hashing) as in
  `deploy/nginx/causalgate-distributed.conf`. If a process dies, its MCP sessions must re-initialize.
- **Scenario sandboxes are local SQLite files** on the owning process; an execution cannot move to another process.
  If its owner dies, controls report OWNER_LOST and the run must be started again.

## Security design limitations

- **Revocation propagates within `CG_REVOCATION_REFRESH_SECONDS`** (default 2 s) to other processes. A revoked token
  can be used on another process inside that window.
- **The Live token login still exists** alongside OIDC; never expose it publicly - keep the authenticating proxy.
- **Roles are managed in CausalGate, not the IdP.** There is no SCIM provisioning; deprovision users in CausalGate
  (deactivating a user stops new logins; revoke their sessions too).
- **Egress guard scope.** The sandbox guard covers sockets opened from the executing task's context. Threads that do not
  inherit the context are not covered; `--network none` containers and the deny-all-egress NetworkPolicy are the
  OS-level backstops.
- **MCP drift is detected at sync time** (default every 30 s or on demand). Between an upstream change and the next sync,
  calls are validated against the pinned schema and the model sees the pinned definition. Fingerprint v2 ignores the
  order of `required`, `type` lists and string `enum` values; any other definition change - including cosmetic
  description or title edits - needs re-approval.
- **Audit chain is tamper-evident within a threat model.** With anchoring enabled, truncation, deletion or rewriting of
  anchored history is detected against the external copies; records written after the last anchor are only as safe as
  the HMAC key (the anchor interval bounds that window). Without anchoring, tail truncation after the last checkpoint
  and rewrites by an HMAC-key holder are not detectable.
- **SSRF hostname checks are lexical** unless `CG_SSRF_RESOLVE_DNS=true`; rebinding needs an egress proxy that pins IPs.
  Until 1.3.2 a trailing dot or an IDNA dot variant bypassed them (fixed; regression set `ssrf-hostforms-v1`). That
  set was written by the defender after the bug was found, so it shows the fix, not general robustness.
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
- The Policy Playground simulates roles off the Live plane only; on the Live plane it evaluates as the signed-in user.

## Assurance loop (1.4.0)

* **The decision journal stores tool arguments** (needed for faithful replay), including any personal data an agent
  passed. Only `assurance:replay` roles can read them; retention is bounded by `CG_DECISION_JOURNAL_MAX`; set
  `CG_DECISION_JOURNAL=false` to turn the loop off. Removing it needs field-level encryption of the journal.
* **A valid receipt proves integrity, not correctness or key ownership.** It shows the receipt is unchanged since the
  holder of the checkpoint key sealed it. Trusting that key is up to the verifier (compare it with the published key
  and the audit anchors). The receipt key is the checkpoint key; a dedicated receipt key would reduce blast radius.
* **Receipts of the newest decisions are pending for up to about a minute** until their batch is sealed.
* **Replay depends on what was recorded.** Trajectory findings are recorded for every governed call; calls outside an
  agent run have no trajectory to replay (as in production). A policy version whose registry content changed is not
  replayed (reported as not reproducible) rather than guessed.
* **The red team repairs policy, not detectors.** It searches a fixed set of policy edits; bypasses that only a detector
  change closes are reported, not fixed. Its attacks come from one small development set (40 hijack cases and their
  development-family variants) plus recorded decisions; passing it is not evidence of robustness to other attacks.
* **Autonomy budgets are per principal id** with a fixed, documented cost model; an attacker who can mint new principal
  ids starts each with a full budget. Costs are not calibrated against real incident data.
* **Public-demo data is synthetic**: the shared plane is filled at boot by a fixed script (`demo_traffic`), and red-team
  runs and drafts live in memory (last 50) until the service restarts.
* **The 3D view needs WebGL**; without it the page shows a flat map, and with reduced motion it shows a still frame.

## Dependencies

- **Pillow 13.0.0 has a published advisory with no fix yet** (GHSA-rr9w-vmjp-9cg9: crash in `ImageMath` integer
  division on a crafted image). It is not in the runtime image; it is a transitive dependency of matplotlib in the
  optional `charts`/`dev` extras, used only to draw benchmark charts from the project's own data, and CausalGate never
  calls `ImageMath` or opens untrusted images. Accepted as not reachable; upgrade when a fixed release appears
  (Dependabot watches pip).

## Evaluation caveats

- All datasets, mutation families and sealed sets are synthetic and written by the same author as the defences. The
  freeze-before-evaluation and sealed-rotation protocols reduce that bias; they do not remove it. There is one annotator
  and no independent label review.
- GovernBench sealed generators are in the repository; "sealed" means the author did not use them for development (git
  history shows the order), not that they are secret.
- Citation correctness is an automated check, not a human-audited measurement.
- Small denominators on several sub-metrics (citations, refusals, drift benign). Read the intervals.
- Decisions are deterministic, so repeated runs show reproducibility, not statistical variation of the attack space.
- Latency comes from a shared 2-vCPU host without a separate load generator.

## Claims this project does not make

No certification or compliance (OWASP, MITRE ATLAS, NIST AI RMF and EU AI Act mappings are engineering evidence
only). No production readiness for multi-tenant or regulated use without an independent security review and load tests on
target hardware. No claim of zero risk, of an unhackable system, or that the audit log cannot be tampered with.
