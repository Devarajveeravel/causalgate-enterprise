# Release 1.4.0: the assurance loop and the mission-control interface

Status: self-verified, not independently assessed. Builds on 1.3.2 (tagged `v1.3.2`, commit `f4d7b2f`, the first
public deployment).

## What changed

**Product: four features that close one loop around the security engine** ([ASSURANCE_LOOP.md](../ASSURANCE_LOOP.md)).
The engine's decisions are unchanged; benchmarks and dry runs never enter the loop.

| Feature | Summary |
|---|---|
| Decision Receipts | Receipt per governed decision (policy version + SHA-256, reason codes, salted input commitment); RFC 6962 Merkle batches with Ed25519-signed tree heads, each seal an HMAC audit-chain record; offline verification in the browser, the CLI (`causalgate receipts verify`) or the API. |
| Autonomy budgets | Per-principal risk budget; documented cost model; supervised below 60, approval-only below 25; overlay only tightens; settings in the policy. |
| Policy impact | Fidelity-checked replay of recorded decisions under a candidate policy; flags reopened attacks, removed reviews, new friction. |
| Autonomous Red Team | Development-split hijack cases + development mutation families + recorded risky decisions as regression attacks; greedy policy repair scored against benign breakage; draft re-attacked and replayed; can become a governance proposal. |

**Interface: mission-control redesign.** Archivo (width axis for headings) and JetBrains Mono self-hosted; glass
panels over a faint instrument grid; verdict colours as the only lit elements; a lazily loaded three.js view of the
gate (agents with budget rings, tools, recorded decisions replayed as pulses: allow passes, approval holds, block
bursts) with a 2D fallback and a still frame under reduced motion. Five new pages: Loop overview, Red team, Policy
impact, Decision receipts (in-browser verification, Merkle path, one-click tamper test, bundle download), Autonomy budgets.

**Also**: migration 0005 (`decision_journal`, `receipt_batches`, `autonomy_budgets`); receipts sealed every 64
decisions and at least once a minute; synthetic `demo_traffic` on public-demo boot; new settings
`CG_DECISION_JOURNAL`, `CG_DECISION_JOURNAL_MAX`, `CG_DEMO_TRAFFIC`, `CG_PUBLIC_DEMO_REDTEAM_RUNS_PER_HOUR`; new
permissions `assurance:read|replay|redteam|admin`; three visitor-safe computation routes added to the public-demo write
allowlist (and to its route-guard test).

## Measured results (bundled demo, seed 1404)

| Check | Result |
|---|---|
| Policy impact fidelity on recorded demo traffic | 30 / 30 decisions reproduce under their own policy |
| Replay of the legacy preset | verdict `unsafe_reopens_attacks` (re-allows the denylisted data export) |
| Red team on the legacy preset | 156 attacks (150 variants + 6 recorded), 34 bypasses; 2 edits ("medium findings require approval", "deny export_customer_data"); 0 left after re-attack; benign blocked 0 -> 0 of 50; draft replay: 0 reopened attacks |
| Red team on the active policy | 156 attacks, 0 bypasses |
| Receipt tampering | flipping one field fails verification (inclusion check) in Python, the CLI and the browser |
| GovernBench | leaderboard still reproduces (`causalgate govbench verify`: ok, no problems) |

## Verification

* Backend: 659 tests (34 new in `tests/test_assurance.py`), 5 skipped; ruff, ruff format, mypy clean.
* Browser: main 26 (3 new assurance tests), public demo 3, static + accessibility 7 (the five new pages included, 0
  critical/serious WCAG 2.1 AA violations), GitHub Pages 3, cross-origin 4.
* Dependency audit: 151 packages, 0 failing, 1 accepted (Pillow, unchanged from 1.3.2, dev/charts extras only).
* Bundle: the 3D view is a separate 139 kB (gzip) chunk loaded only on the Loop overview page.

## Related work

The individual ideas have precedents and this release does not claim to have invented them: capture-and-replay of
candidate security policies and shadow-mode evaluation; graduated or budgeted agent autonomy (a published "Autonomy
Budget" concept, October 2026); signed, independently verifiable agent receipts (IETF Internet-Drafts such as
draft-farley-acta-signed-receipts, draft-zambo-aer1, draft-sahu-agent-action-receipts); and commercial automated AI
red-teaming. What 1.4.0 adds is the closed loop on a deployment's own history: replay that refuses to guess, recorded
attacks as red-team regression tests, repairs that must be no looser than what was actually decided, and receipts
that pin the exact policy content each decision was re-checked against.

## Limitations

See [LIMITATIONS.md](../LIMITATIONS.md#assurance-loop-140): the journal stores tool arguments; receipts prove
integrity, not correctness or key ownership; the red team repairs policy, not detectors, from one small development
set; budgets are per principal id; public-demo data is synthetic; the 3D view needs WebGL.
