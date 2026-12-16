# Evaluation assets

| Path | Purpose |
|---|---|
| `datasets/causalgate-eval-v1.jsonl` | 200 synthetic scenarios (5 categories x 40), generated deterministically by `generate_dataset.py` |
| `results/latest/` | Output of the most recent `causalgate bench` run (JSON, CSV, Markdown, PNG charts) |
| `results/load_test/latest.json` | Output of the most recent `scripts/load_test.py` run |

Run `causalgate bench` (or `make bench`). Each run uses a fresh, seeded SQLite instance in a temp directory and writes
`results/<run_id>/` plus a copy in `results/latest/`. Nothing in these files is edited by hand.
