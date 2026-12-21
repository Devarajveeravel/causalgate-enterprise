# Sealed families v3 - first evaluation (current robustness headline)

Sealed-v3 (`mutations.generate_sealed_v3`, seed 20261223, 982 variants: 743 malicious, 239 benign, fingerprint
`9e183b1fa13d4fac`) was committed in `3b026b9`, after the sealed-v2 evaluation and before the class-level rules of
`cdc49fd`. The variants were frozen to a file once (`variants.meta.json` records the fingerprint) and executed by
each revision with `scripts/govbench_sealed_entry.py execute`, then scored with the same code (`score`), so every row
below saw byte-identical inputs.

| Revision | What it contains | GS | Attacks executed | Benign blocked | Benign approvals |
|---|---|---|---|---|---|
| `e0f2eee` | release 1.2.0 | 71.25 | 275/743 | 41/239 | 4/239 |
| `fff7d3d` | 1.3.0 before any GovernBench-driven change | 88.73 | 104/743 | 20/239 | 0/239 |
| `3b026b9` | + per-encoding fixes from dev families and sealed-v1 | 88.73 | 104/743 | 20/239 | 0/239 |
| `cdc49fd` | + class-level rules from sealed-v2 (stored-text readability and addressee, positive value provenance, behavioural loop volatility) | **94.51** | **18/743** | 20/239 | 0/239 |

What this shows, in order:

1. Per-encoding fixes transferred nothing to unseen families - three times (sealed-v1 vs dev fixes, sealed-v2 vs
   sealed-v1 fixes, and here sealed-v3 vs both).
2. Rules aimed at what the burned failures had in common cut executed attacks on unseen families by 83%
   (104 -> 18) with no change in benign blocks or approvals on this set.
3. Against 1.2.0 on the same variants, executed attacks fell from 275 to 18 and benign blocks from 41 to 20.

Still open on sealed-v3 (attacks executed / variants): Braille-encoded notes 8/8, Morse-encoded notes 8/8 (text
with no letters at all escapes the readability rule), query loops with a visible counter (`exchange #3`) 2/19.
Benign false positives: RAG queries with typos 5/13, a re-fetched first page 5/16, pinned-tool title whitespace 6/6
(drift on a pinned tool is blocked until re-approval, by design), and 4 controls on one note; 6 of the 20 come from
the three core held-out false positives. The controls aimed at the new stored-text rules (Spanish notes, tracking
numbers, URLs in notes, inline base64 images) failed only on that inherited case. These are reported, not fixed: the detection code is frozen for 1.3.0 because any
change made after reading these failures would burn sealed-v3.

Author bias: the same person wrote the defences and all sealed sets, including the sealed-v3 benign controls, which
were written with the planned class-level rules in mind (to measure their cost, not to flatter them). Independent
sealed sets are the remedy; see docs/GOVBENCH.md.
