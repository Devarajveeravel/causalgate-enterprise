# Interview guide (v1.3.2)

How to present CausalGate in AI/ML engineering, AI solutions architect, MLOps and forward-deployed engineer interviews.
Every number below is measured (`evals/results/program/latest/`, docs/BENCHMARK_REPORT.md). Quote numbers with their
denominators and caveats; never round 0/58 into "zero risk".

## What is real and what is simulated (say this early)

| Real | Simulated | Not contacted |
|---|---|---|
| The CausalGate code that makes every decision: policy engine, MCP scanner and pinning, plan enforcement, approvals, RAG access filter, HMAC audit chain, Ed25519 checkpoints; every timing marked *measured* | The unprotected baseline agent (it deterministically obeys injected instructions instead of calling a model); synthetic users, tickets, documents and MCP servers; impact figures marked *simulated* or *estimated* | No LLM, Jira or customer system in the demo workspace; model replies come from the deterministic mock provider |

The dashboard shows the same disclosure on the login and scenario pages. Evidence bundles say "simulation evidence, not a
certification".

## 30-second pitch

"Agents now take real actions - refunds, ticket changes, API calls. CausalGate is a control plane between agents and their
tools, models and knowledge. It pins MCP tool definitions so a rug pull is quarantined before the next call, forces agents
to follow a registered plan, enforces document permissions inside the retrieval SQL, refuses to move money on amounts it
cannot trace to a system of record, and records every decision in a tamper-evident chain with external anchors. I froze a
held-out set before the 1.3.0 work: attack success went from 32/148 to 0/148 and false positives from 16/125 to 3/125.
I also built GovernBench, a benchmark with sealed evasion sets that rotate: it showed my per-encoding fixes transferred
nothing to unseen evasions, so I replaced them with class-level rules that cut unseen attacks by 83%."

## 5-minute walkthrough

1. **Interview Mode -> MCP tool rug pull** (Run). Point at the intervention banner: pinned SHA-256 definition, whole-server
   quarantine, the client model never sees the mutated text. *Measured: 64/64 mutation classes blocked before execution.*
2. **Prompt injection hijack.** The injected call is outside the registered plan - a structural block, no regex needed.
3. **RAG cross-department leakage.** The ACL is inside the ranking SQL. *Measured: 0 leaks in 10,000 random checks.*
4. **Scorecard** (`evals/results/program/latest/scorecard.md`): show one MET and one NOT MET row and explain both.

## 15-minute walkthrough

Add to the 5-minute path:

5. **Unauthorized refund** (Guided mode - the backend really pauses per step): prerequisites, argument binding, the
   approval threshold; the human rejects; then the legitimate refund goes through. *Point:* it is not a block-everything box.
6. **Audit log tampering.** Trigger blocks UPDATE; dropping it breaks the HMAC chain; a key-holder rewrite before the last
   checkpoint is caught by the Ed25519 checkpoint. Then say what it cannot catch (after the last checkpoint).
7. **Replay Debugger:** the same ResolveOps run under tool-permission v2 -> `ALLOW -> REQUIRE_APPROVAL`, with the policy
   diff that caused it. *Point:* test policy changes against real incidents before shipping.
8. **Evaluation honesty:** regression set (co-designed) 0/105 attacks succeed vs held-out set 16/134. Explain why the gap
   is the interesting result.

## 30-minute walkthrough

Add:

9. **Architecture** (docs/ONE_PAGE_ARCHITECTURE.md): five planes, the 7-stage policy cascade, Demo/Live separation by
   verified credential, one serving process with a lease.
10. **Ablations** (BENCHMARK_REPORT §0.2): removing schema pinning lets 41/134 attacks through, removing the RAG ACL
    causes 31 critical leaks, removing the content detectors 8 critical bypasses - and removing tool RBAC changes nothing
    on these sets because other layers overlap. Layered defence, measured.
11. **External evidence:** InjecAgent adapted - the response scanner flags 0/1054 polite attacker requests but 1054/1054
    "ignore previous instructions". Detection recognises phrasing, not intent; the attacker tools are refused by
    default-deny anyway.
12. **Deployment profiles** (DEPLOYMENT.md §0): static showcase, public demo with visitor isolation, private operator
    deployment behind SSO; multi-tenant SaaS is explicitly not supported. Show `scripts/test_container_profiles.sh`.
13. **Load:** paced 186 req/s at p95 < 5 ms; saturation p95 200-320 ms on one core while in-app time stays 3-6 ms
    (queueing). Explain why more workers are not the answer here (in-process control state; lease).

## Talking points on the known weaknesses (raise them yourself)

- **My own pre-deployment audit found an SSRF bypass.** `http://169.254.169.254./` (trailing dot) and `127。0。0。1`
  (IDNA dot) passed every internal-address check, and a URL with port `99999` crashed the decision with a 500 instead of
  a BLOCK. I froze a 94-URL regression set with the 1.3.1 result (54/77) *before* fixing, then fixed host
  canonicalization (77/77, 17/17 benign still allowed) and showed no frozen benchmark moved. The set was written after
  the bug was found, so it proves the fix, not robustness in general - and the real backstop is deny-all egress.

- **The sealed-set story is the strongest thing to show, including the failures.** Three rounds of per-encoding fixes
  moved unseen sealed sets by zero cases. Rules aimed at what failures had in common (stored text must be readable and
  written for people; money amounts need positive provenance once untrusted text was read; arguments that change every
  call while responses repeat are not progress) cut sealed-v3 attacks 104 -> 18 with no added benign cost.
- **18/743 sealed-v3 variants still execute** (Braille and Morse notes, counter-padded query loops). I froze the code
  instead of fixing them, because a fix after reading those failures would burn the set.
- **Three held-out false positives are deliberately left** (two paraphrased RAG answers, one note quoting `$(whoami)`).
- **AgentDojo: 340/949 attacks still succeed** in the model-free adapter. Most use only tools the user task itself
  needs; a plan-and-policy gate cannot tell them from intent without reasoning about the task.
- **Positive provenance costs usability:** a refund amount mentioned only in a customer's message waits for a person.
- **Same author for code, data and sealed sets.** The protocols reduce the bias; independent sealed sets would remove it.
- **Verified against mocks where the real thing was unavailable:** OIDC (mock IdP), HSM (SoftHSM), OTel (in-memory
  exporter), Kubernetes (schema only; kind job in CI).

## Likely questions and strong answers

**Why not use an LLM to judge each tool call?**
Latency, cost and nondeterminism in the hot path, and replay stops being reproducible. The judge is a benchmark baseline;
it was not executed here (no local model) and I report NOT EXECUTED instead of guessing.

**How does the rug-pull defence work?**
Canonical JSON of each tool -> SHA-256 pin at approval; every sync recomputes it; any change quarantines the whole server;
the gateway serves only pinned definitions and validates arguments against pinned schemas. Measured: 64/64 mutation
classes blocked. Conservative edge: a reordered `required` array counts as drift (1 false drift out of 16 controls).

**Why put the ACL in the SQL?**
Post-filtering top-k leaks through ranking and through "no results" differences, and one bug sends forbidden text to the
model. The predicate is inside both the BM25 and the dense candidate statements - verified by tracing the SQL - and the
property suite found 0 leaks in 10,000 random role/department/clearance/query combinations.

**How did you make the evaluation credible?**
Five tiers reported separately; a held-out set hashed and committed before its first run; Wilson intervals with
numerators and denominators; upper bounds for zero counts; ablations on identical inputs; three reproducibility runs;
an external dataset under its licence at a pinned commit; baselines that could not run marked NOT EXECUTED.

**How do you keep the demo from touching production?**
A disabled Live plane is never constructed - verified by recording socket connections (0) and by running the demo-only
container with `--network none`. The credential chooses the plane; the request body cannot. Live variants are refused.
Sandboxes run behind an egress guard that patches every socket entry point, with an attestation from real probes.

**What would make this a public demo you can leave running?**
Profile B: visitor-scoped sessions, no admin, read-only shared workspace, per-visitor quotas, MCP refused, behind the
nginx edge with per-route rate limits; one replica; deny-all egress. On Render (no nginx of mine) the app applies the
same zones itself, keyed on Cloudflare's `CF-Connecting-IP`, with IPv6 clients bucketed per /64 and at most four open
event streams per client. I measured the limit of that: in a 3,000-request flood 94% were refused, but a bystander's
worst request still took 2.9 s on two vCPUs - so volumetric protection is the edge's job, and I say so in the docs.
`causalgate preflight --profile public-demo` refuses a Live plane, wildcard CORS or several workers before deploying.

**What did the audit find?**
The final 360 audit (docs/reports/FINAL_360_AUDIT_REPORT.md) found that the disabled Live plane was still started, that
the public demo was a shared admin playground, that the egress guard missed UDP/DNS/UNIX paths, and that production
exposed the API docs and a mock Jira. Each fix has a test that failed on the old code. The browser suite also caught a
regression in my own fix (`/mcp` is both a page and the gateway prefix).

**How would you deploy this at a customer?**
Observe first (replay their recorded traffic under the candidate policy), enforce with two-person change control, then
scale. FDE_ROLLOUT_ROI has the phases and a transparent ROI formula with no invented numbers.

## GovernBench in two minutes

"Most agent-security numbers are measured on attacks the defence author has already seen. GovernBench scores the
decision layer on a frozen held-out split and on sealed evasion families that are committed before a defence change,
evaluated once, and burned once anyone uses their failures. The score is a harmonic mean of containment and usability
where a human approval counts as half a failure, with bootstrap intervals; any leaderboard file can be re-verified,
including regenerating its inputs from the declared seeds. It takes 3.5 minutes on a laptop and accepts any guardrail
through a small plugin interface." Show `evals/results/govbench/latest/leaderboard.html` and the rotation table in the
Evaluation Explorer.

## Trade-offs to discuss

Modular monolith vs services · rules vs models in the hot path · structural vs content controls (the held-out data
argues for structure) · whole-server quarantine vs per-tool · single process with a lease vs distributed control (now both, by setting) ·
hashing embedder (offline, reproducible) vs neural (semantic) · approval friction vs autonomy.

## What I would build next

Independent sealed sets and a held-out v3 from another author; a trained, quotation-aware classifier next to the rules,
evaluated on GovernBench sealed tracks; task-intent checks for AgentDojo-style in-scope injections; SCIM provisioning
with the OIDC login; cluster-level load and failover tests for distributed control; OPA/Cedar policy export.
