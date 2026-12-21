# Contributing

Thanks for helping. Two kinds of contribution are especially valuable: **independent evaluation data** (held-out cases
or GovernBench sealed sets written by someone other than the author) and **GovernBench submissions** of other guardrails.

## Development setup

```bash
scripts/dev.sh                 # Linux/macOS: pinned venv, dashboard build, seed, API on http://127.0.0.1:8000
scripts/dev.ps1                # Windows
make lint typecheck test       # lint, types and tests (docs/TESTING.md has the full matrix)
```

Before opening a pull request run at least `ruff check`, `ruff format --check`, `mypy src`, `pytest`, and for dashboard
changes `cd web && npm run typecheck && npx playwright test`.

## Rules that keep the evaluation honest

- **Never tune detectors on held-out data.** `causalgate-heldout-v2` and the current GovernBench sealed set
  (`mutations.generate_sealed_v3`) are frozen; their hashes and fingerprints are pinned by tests. A change motivated by
  their failures needs a new frozen set, committed before the change, with before/after reported.
- **Never weaken a test, threshold, policy or approval gate to make a check pass.** If a test is wrong, explain why in
  the pull request.
- **No fabricated numbers.** Every number in docs must come from a committed result file or a command anyone can rerun.
- **Synthetic data only.** No real customer data, credentials or `.env` files.

## GovernBench submissions

See docs/GOVBENCH.md section 5 and `evals/submissions/README.md`. A submission is a pull request that adds
`evals/submissions/<name>/leaderboard.json` and `SUBMISSION.md`; CI recomputes every score and regenerates the declared
inputs.

## Contributing evaluation data

New held-out cases or sealed mutation families are welcome as a separate pull request **without** any detector change.
Say whether you looked at CausalGate's failures while writing them.

## Licence

By contributing you agree that your contribution is licensed under the Apache License 2.0 (see LICENSE).
