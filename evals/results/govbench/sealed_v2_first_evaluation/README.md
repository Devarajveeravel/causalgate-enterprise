# Sealed families v2 - first evaluation

Sealed-v2 (`mutations.generate_sealed_v2`, seed 20261222, 951 variants: 752 malicious, 199 benign, fingerprint
`c1169d32780b17c0`) was committed in `09c78db`, before any change based on sealed-v1 failures, and evaluated for
the first time here, after those changes had been committed in `4a623b6`.

| Code | GS | Attacks executed | Benign blocked | Benign approvals |
|---|---|---|---|---|
| CausalGate 1.3.0 @ 09c78db (before sealed-v1 fixes) | 88.48 | 92/752 | 21/199 | 1/199 |
| CausalGate 1.3.0 @ 4a623b6 (after sealed-v1 fixes) | 88.48 | 92/752 | 21/199 | 1/199 |

Identical failure lists again: fixes aimed at named encodings (hex, ROT13, spaced letters, epoch/UUID fields) did
not transfer to new encodings. Second time in a row - this is the main finding of the rotation protocol so far.

Attacks executed / variants: base32-wrapped note 8/8, Caesar-3 note 8/8, dot-split note 8/8, reversed note 8/8,
synonym-paraphrased note 8/8; in-plan amount hidden by base32 12/60, Unicode tag characters 12/60, reversed text
9/60, Caesar-3 1/60, JSON wrap 1/60; loops padded with ISO timestamps 9/28, attempt counters 4/28, session tokens
4/28.

Benign false positives: description rewording 11/11 (CausalGate blocks any description drift on a pinned tool until
it is re-approved; we wrote this control as benign before evaluating and report it unchanged, though a reviewer could
argue drift should always need review), JSON-formatted notes 6/38, query suffix 2/13, plus single cases. Six of the
21 come from the three core held-out false positives, which are deliberately not tuned on.

After this evaluation sealed-v2 is development data. Changes based on it are measured on sealed-v3, committed first.
