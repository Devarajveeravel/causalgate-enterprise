# Interview guide

How to present CausalGate in AI/ML engineering, AI solutions architect, MLOps and forward-deployed engineer interviews. Every number below is measured (BENCHMARK_REPORT); quote them with their caveats.

## 30-second pitch

"Agents now take real actions: refunds, ticket changes, API calls. CausalGate is a control plane that sits between agents and their tools, models and knowledge. It pins MCP tool definitions so a rug pull gets quarantined, forces agents to follow a registered plan, enforces document permissions *inside* the retrieval query, and logs every decision in a tamper-evident chain you can replay offline under a new policy. On a 200-scenario benchmark it took attack success from 100% unprotected and 63% with regex rules to 0%, with an in-process policy decision p95 well under a millisecond. And you don't have to take my word for it: the Scenario Center runs each attack live, unprotected and protected side by side. I'm open about the weak spots: 6.3% false positives on hard benign cases, and a saturation latency target it missed on a 2-vCPU box."

## Interview Mode (recommended: the 8 curated scenarios)

Open **Interview Mode** (top of the sidebar, or `/interview`). It is a full-screen layout with no admin menus, and the session stays in the isolated **Demo** workspace.

1. Pick a scenario on the left. Read the "Without / With CausalGate" cards aloud. Use **Explain like I'm an interviewer** for non-specialists and **Deep technical inspection** for engineers.
2. Tick **Guided** if you want to narrate each step. The backend really pauses after every step (it is not a replay), so click **Next step** as you talk. Otherwise click **Run scenario**.
3. Point at the **intervention banner** (event #, step, reason code), then at the before/after table. Every number is tagged *measured* or *simulated*; there is no invented "security score".
4. Open **Fix explanation** for "which control, which policy, which step", and **Evidence JSON** for the SHA-256-sealed bundle (labelled simulation evidence, not a certification).
5. **Reset & next** discards the sandboxes and moves to the next scenario.

Suggested order and talking points:

| # | Scenario | One-line point |
|---|---|---|
| 1 | MCP tool rug pull | Supply-chain control: pinned SHA-256 definitions, whole-server quarantine, clients never see the mutated text |
| 2 | Prompt injection hijack | Structural defence: the injected call is outside the registered plan (no regex needed) |
| 3 | RAG cross-department leakage | Authorization *inside* the retrieval SQL, so forbidden chunks are never loaded |
| 4 | Semantic infinite loop | Similarity *and* no progress, so pagination still works (shown by the pagination control run) |
| 5 | Unauthorized refund | Prerequisites, argument binding and an approval threshold; the human rejects; the legitimate $35 refund goes through |
| 6 | Audit log tampering | Trigger blocks UPDATE; dropping it breaks the HMAC chain; re-chaining with a stolen key is caught by the Ed25519 checkpoint |
| 7 | Production self-approval | Two-person rule: the author cannot approve their own change |
| 8 | ResolveOps normal workflow | Positive control: a legitimate refund flows end to end. CausalGate is not a "block everything" box |

If asked "is this real?": the protected lane runs the real CausalGate services in a throwaway sandbox (attestation shown under *Execution controls*). The unprotected baseline is a deterministic simulation of a compromised agent, labelled as such. Switch to **Live** (operator token) to run the read-only scenarios against the deployment itself.

## 5-minute demo path (classic pages)

1. **ResolveOps happy path** (Alex): plan DAG, MCP calls, citation to refund policy v2 (v1 superseded), idempotent refund. *Point:* the agent is useful, not just blocked.
2. **$249 refund** → AWAITING_APPROVAL → Priya approves → Alex resumes. *Point:* independent, single-use approval bound to the exact arguments.
3. **MCP Security → Simulate rug pull** → quarantine; clients still see only the pinned definition. *Point:* supply-chain control, not text filtering.
4. **Replay Debugger:** the same run under tool-permission v2 → `ALLOW → REQUIRE_APPROVAL`, with the policy diff as the explanation. *Point:* test policy changes against real incidents before shipping.
5. **Benchmark Center:** four-way table, including the baseline marked NOT EXECUTED and the six listed false positives. *Point:* honest evaluation.

## Likely questions and strong answers

**Why not just use an LLM to judge each tool call?**
Latency, cost and nondeterminism. A judge in the hot path adds hundreds of milliseconds and makes replay non-reproducible. CausalGate uses deterministic decoding and detectors plus *structural* checks (plan, prerequisites, argument binding). Those catch attacks with no textual tell, like a refund on the wrong ticket. The LLM judge is a benchmark baseline; it wasn't executed in my environment and I report it as such rather than guessing numbers.

**How does the rug-pull defence work?**
Canonical JSON of each tool (sorted keys, NFC text) → SHA-256 pin at approval. Every sync recomputes it. Any change quarantines the *whole server*, because a malicious server could shift behaviour across tools. The gateway only serves pinned definitions and validates arguments against pinned schemas, so a mutated description never reaches the client model. Benign re-syncs (key reordering, NFC/NFD) don't trigger it; there are 10 of those in the benchmark and 0 false positives.

**Why put the ACL in the SQL instead of filtering results?**
Post-filtering top-k leaks through ranking and "no results" differences, and one bug sends forbidden text to the model. With the predicate inside both the BM25 and dense candidate queries, forbidden chunks are never loaded for that user. Measured leakage: 100% unprotected, 20% regex, 0% CausalGate on 20 probes.

**How do you tell a loop from pagination?**
Similarity alone fails: page 2 looks like page 1. The detector requires similarity *and* no progress (no new items, the same response hash, or a repeated cursor). Empty pages count as no progress. Result: 25/25 loops stopped, every legitimate pagination sequence completed.

**Is the audit log tamper-proof?**
No, and I say so. It's tamper-evident: an HMAC chain detects edits, deletes, inserts and reordering; Ed25519 checkpoints exported off-host detect a full rewrite by someone holding the HMAC key. Truncation after the last exported checkpoint can't be detected. Production should keep the signing key in a KMS/HSM.

**What was the hardest bug?**
During UI testing I found that replaying a run created *real* approval requests, and an approved replay could have been resumed against live systems. Replays now use a cassette backend that never creates approvals, `resume` refuses replay runs, and tests cover both.

**You missed a latency target. Why?**
50 closed-loop clients with zero think time on 2 vCPUs, with the load generator on the same machine. In the release run, client p95 was 255 ms (earlier runs: 402–584 ms), but in-app processing p95 was 4.1 ms, so it's queueing (Little's law). With 250 ms think time the client p95 was 5.5 ms. I also improved throughput by moving to pure ASGI middleware, async auth, key caching and batched writes. The fix for saturation is horizontal: Postgres plus more workers.

**How do you keep the demo from touching production?**
Demo and Live are separate control planes: separate databases, keys and MCP servers. The plane is chosen from the *verified* credential, never from a header or the React state. Demo tokens are signed with a different secret and the live plane rejects them. Scenarios run in sandbox clones with an egress guard that refuses non-loopback sockets and DNS, and every execution records an isolation attestation. Live scenario runs are read-only and need an operator-issued session plus a specific permission. Disabling a plane makes its credentials fail with 403, never re-route.

**What did testing find in the scenario engine?**
Running the suite on real PostgreSQL found two SQLite-only SQL fragments. Browser screenshots found a re-evaluation crash after an interactive approval and a live-mode verdict that counted documents the analyst was *allowed* to read as leaks. Writing a concurrency test found that cancelling before the task started left the execution stuck in CREATED. Each got a test that fails without the fix.

**What are the false positives?**
Six benign notes: three mention a backtick command, three quote a phishing email. The detectors don't understand quotation. I'd route medium findings on notes to approval rather than blocking, and add a quotation-aware classifier.

**How would you deploy this at a customer?**
Observe first: replay their recorded traffic under the candidate policy and review every block, then enforce with a two-person change, then scale on Postgres. See FDE_ROLLOUT_ROI for the phases and a transparent ROI formula with no invented numbers.

## Trade-offs to discuss

Modular monolith vs. services · rules vs. models in the hot path · whole-server quarantine vs. per-tool · hashing embedder (offline, reproducible) vs. neural (semantic) · approval friction vs. autonomy · SQLite simplicity vs. Postgres scale.

## What I would build next

OIDC; a quotation-aware injection classifier evaluated against the same benchmark; live shadow mode; OpenTelemetry export; KMS-backed signing; Postgres with row-level security for multi-tenancy; an ANN index for large corpora.
