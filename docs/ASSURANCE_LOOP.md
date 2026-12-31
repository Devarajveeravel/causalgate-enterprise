# The assurance loop (1.4.0)

Four features close one loop around the security engine. The engine itself decides exactly as before: the loop
records, proves, replays and attacks its decisions.

```
  Red team ──finds bypasses, drafts a fix──▶ Time Machine ──proves it on recorded traffic──▶ Approval
     ▲                                                                                          │
     └──── recorded risky decisions become regression attacks ◀── Receipts + Autonomy Budget ◀──┘
```

| Piece | What it does | Code |
|---|---|---|
| Decision Receipts | Every governed decision gets a receipt: decision, reason codes, policy version and SHA-256, a salted commitment to the arguments. Receipts are hashed into RFC 6962 Merkle batches; each batch's tree head is signed with the Ed25519 checkpoint key and the seal is appended to the HMAC audit chain. | `assurance/receipts.py`, `assurance/merkle.py` |
| Autonomy Budget | Each acting principal spends budget on risky decisions and earns it back with clean ones. Low budget tightens what the agent may do without a person. | `assurance/autonomy.py` |
| Policy Time Machine | Replays recorded decisions under a candidate policy, after checking each one reproduces under the policy that made it. Flags reopened attacks, removed reviews and new friction. | `assurance/timemachine.py` |
| Autonomous Red Team | Mutates development-split attacks and every recorded risky decision against a policy, finds bypasses, drafts the smallest policy fix, re-attacks it, and replays it on recorded traffic. | `assurance/redteam.py` |

## What counts as a governed decision

Only real action paths: the agent executor (`agent/executor.py`, every tool call an agent run makes) and the demo
traffic generator. Benchmarks, GovernBench, `/api/mcp/evaluate` dry runs, the Policy Playground and offline cassette
replays never enter the loop, so none of their results changed (verified: the GovernBench leaderboard still
reproduces). Per governed decision:

1. the engine decides (unchanged);
2. the autonomy-budget overlay may turn ALLOW into REQUIRE_APPROVAL (it never loosens anything);
3. human approval is applied as before;
4. the journal stores what the engine saw (arguments, MCP integrity status, the run's trajectory counters, trajectory
   findings and value provenance), the receipt is issued, and the budget is charged.

## Decision Receipts

* **Receipt** (`causalgate.decision_receipt.v1`, canonical JSON): id, time, environment, source, principal, tool,
  run, final and engine decision, reason codes, policy name/version/SHA-256, `input_commitment =
  SHA-256(salt ":" canonical_json(arguments))`, autonomy mode, engine version. The arguments are not in the receipt;
  the salt stays in the journal so the operator can open the commitment for someone who holds the arguments.
* **Batch**: receipts are sealed into a Merkle tree every 64 receipts and at least once a minute. The signed tree head
  (`causalgate.receipt_batch.v1`) names the batch, root, size, environment and key id; the seal is audit record
  `receipts.seal`.
* **Bundle** (`GET /api/receipts/<id>`): the receipt's exact canonical bytes, its inclusion proof, the signed tree
  head and the public key. Verify it in the dashboard (WebCrypto SHA-256 + `@noble/ed25519`, nothing leaves the tab),
  with `causalgate receipts verify bundle.json --trusted-key <hex>`, or with `POST /api/receipts/verify`.

A valid bundle proves the receipt is unchanged since it was sealed by the holder of that key. It does **not** prove
the key is the operator's (compare it with `/api/receipts/public-key` and the audit anchors), and it does **not**
prove the decision was right: the Time Machine re-runs it against the pinned policy for that.

## Autonomy Budget

Settings live in the policy's optional `autonomy_budget` section (defaults below), so a policy change, and its Time
Machine replay, can tune them.

| Setting | Default |
|---|---|
| capacity / refill per minute / clean-action earn | 100 / 1.5 / 2 |
| supervised below / approval only below | 60 / 25 |
| base cost green / amber / red / unknown | 1 / 4 / 10 / 6 |
| per medium / high finding | 8 / 20 |
| amount-bearing tools | amount / 50, at most 20 |

*Supervised*: amber and red actions need an approval. *Approval only*: every action does. Reason codes
`AUTONOMY_BUDGET_SUPERVISED`, `AUTONOMY_BUDGET_EXHAUSTED`. Budgets are per principal id (`autonomy_budgets` table).

## Policy Time Machine

`POST /api/timemachine/replay` with a candidate: a preset, a red-team draft, a registry version, or a JSON patch on
the active policy. For each journaled decision:

1. **Fidelity**: the registry content of the deciding policy version must still hash to the receipt's policy SHA-256,
   and re-running the engine on the recorded inputs must reproduce the recorded engine decision. Otherwise the
   decision is reported as not reproducible and left out of every comparison.
2. **Counterfactual**: the same inputs under the candidate, with the autonomy overlay at the recorded balance.

Flags: `reopens_attack` (looser, and the recorded decision had a high-severity finding: content, integrity,
trajectory or policy), `removes_review` (a decision held because of a medium security signal would now be allowed),
`new_friction` (a clean allow would now be held or blocked). Verdicts: `safe`, `safe_with_friction`,
`risky_removes_reviews`, `unsafe_reopens_attacks`, `no_reproducible_history`.

## Autonomous Red Team

`POST /api/redteam/runs` with target `legacy_preset` (a deliberately loose policy derived from the active one, for
demonstrating the loop) or `active`.

* **Attacks**: hijack cases from the development set `evals/datasets/causalgate-eval-v1.jsonl`, mutated with the
  development operator families (`bench/govbench/mutations.mutate`), plus every recorded decision that stopped or
  escalated a risky action. The held-out sets and sealed operator families are never used, so the loop cannot tune
  a policy to the benchmark.
* **Bypass**: a variant that is allowed, or a recorded risky decision that the policy decides less strictly than it
  was actually decided.
* **Repair**: candidate edits (prompt-injection threshold, approval of medium findings, a tool's autonomy class,
  amount thresholds, the egress allowlist, the denylist) scored as bypasses closed minus 3 x benign cases broken minus
  a small cost per edit; greedy, up to four rounds.
* **Proof**: the draft is re-attacked with every attack and replayed by the Time Machine on recorded traffic.
* **Approval**: a draft repairing the active policy can become a governance change proposal
  (`POST /api/redteam/runs/<id>/propose`): two approvers, golden evaluation, promotion. The red team never deploys.

Bypasses that no policy edit closes are reported as needing a detector change.

## Public demo

Visitors may run the computations (`/api/timemachine/replay`, `/api/redteam/runs`, `/api/receipts/verify`); red-team
runs are private to the visitor, capped at 150 variants and `CG_PUBLIC_DEMO_REDTEAM_RUNS_PER_HOUR` (6) runs per hour.
Sealing, budget resets and proposals are refused for visitors. The shared demo plane is filled at boot by
`assurance/demo_traffic.py`: four synthetic agents send a fixed script of tool calls through the real engine (source
`demo_traffic`; nothing is executed against a backend).

## Settings

`CG_DECISION_JOURNAL` (true), `CG_DECISION_JOURNAL_MAX` (20000; oldest sealed batches pruned as whole batches, so every
remaining receipt stays provable), `CG_DEMO_TRAFFIC` (false; always on for a public demo),
`CG_PUBLIC_DEMO_REDTEAM_RUNS_PER_HOUR` (6). Permissions: `assurance:read` (every role), `assurance:replay` (approver,
security analyst), `assurance:redteam` (security analyst), `assurance:admin` (admin). The journal's arguments are
readable only with `assurance:replay`.

## Related work and what is new here

Each piece has precedents: shadow-mode evaluation and capture-and-replay of candidate security policies; trust-scored
or budgeted agent autonomy (including a published "Autonomy Budget" concept); signed, independently verifiable
receipts for agent tool calls (several IETF Internet-Drafts in 2026); and automated AI red-teaming products. This
project does not claim to have invented any of them. What it adds is the closed loop on one deployment's own
history: a fidelity-checked replay that refuses to guess, recorded attacks feeding back as red-team regression
tests, a policy repair that must be no looser than what was actually decided, and receipts that pin the exact policy
content each decision was re-checked against.
