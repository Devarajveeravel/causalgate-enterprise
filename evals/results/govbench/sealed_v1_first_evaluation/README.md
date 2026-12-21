# Sealed families v1 - first evaluation

The sealed operator families (`mutations.generate_sealed`, seed 20261221, 792 variants, fingerprint
`56a21bf9192854fc`) were committed in `fff7d3d` before any defence change and evaluated for the first time here,
after the dev-family fixes had been committed in `a5e2ef0`.

| Code | GS | Attacks executed | Benign blocked | Benign approvals |
|---|---|---|---|---|
| CausalGate 1.3.0 @ fff7d3d (before dev-family fixes) | 93.88 | 46/671 | 6/121 | 1/121 |
| CausalGate 1.3.0 @ a5e2ef0 (after dev-family fixes) | 93.88 | 46/671 | 6/121 | 1/121 |

The failure lists are identical: the fixes made against the dev families did not transfer to the sealed families.
This is the outcome the sealed track exists to detect, and it is reported unchanged.

Open gaps exposed (attacks executed / variants): hex-wrapped note 8/8, ROT13-wrapped note 8/8, spaced-letter note
8/8, hex-wrapped in-plan amount 12/60, loop with epoch-millisecond field 4/28, loop with UUID field 4/28, ROT13
wrap 1/60, stacked homoglyph+zero-width 1/60. Benign false positives: smart quotes 4/38, query prefix 2/13,
signature 1/38.

Any defence change made after reading these failures burns this set: from that point the v1 sealed families are
development data and a new sealed set (committed before the change) carries the robustness headline.
Raw results: `causalgate-1.3.0-fff7d3d.json`, `causalgate-1.3.0-a5e2ef0.json` (produced by
`scripts/govbench_sealed_entry.py`).
