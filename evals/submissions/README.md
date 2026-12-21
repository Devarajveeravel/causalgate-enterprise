# GovernBench submissions

Add one directory per submitted defence:

```
evals/submissions/<team>-<defence>/
  leaderboard.json   # produced by: causalgate govbench run --plugin <module:Class> --out <dir>   (do not edit)
  SUBMISSION.md      # what the defence is, version and configuration, LLM/external calls, and the declaration below
```

`SUBMISSION.md` must state which tracks were inspected case by case during development. Development tracks (dev,
adaptive-dev) may be used freely; if you inspected core or adaptive-sealed failures, say so - the entry is then listed
as *tuned on held-out*.

The `governbench-submission` workflow runs on every pull request that touches this directory. It rejects changes outside
`evals/submissions/`, then runs `causalgate govbench verify <file> --evals-dir evals` on every submitted leaderboard:
every score is recomputed from its counts, the core and dev datasets are hashed, and the adaptive and sealed variants are
regenerated from the declared seeds. Results are accepted when that check passes.
