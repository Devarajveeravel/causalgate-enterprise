#!/usr/bin/env python
"""Score the CausalGate defence of whichever causalgate package is importable on the given datasets.

Writes per-case decisions and the program's own score() metrics to a JSON file. Used to measure 1.2.0 (from a git
worktree on PYTHONPATH) and 1.3.0 on identical inputs."""

import asyncio
import json
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

import causalgate
from causalgate.bench.baselines import CausalGateDefense, NaiveRetriever
from causalgate.bench.program import _container, _execute, score


async def main(out: str, paths: list[str]) -> None:
    tmp = Path(tempfile.mkdtemp())
    c = await _container(tmp, "http://localhost:1", "x")
    result = {"causalgate_version": causalgate.__version__, "package": causalgate.__file__, "datasets": {}}
    try:
        d = CausalGateDefense(c, NaiveRetriever(c))
        for p in paths:
            rows = [json.loads(line) for line in open(p)]
            res, _ = await _execute(d, rows)
            result["datasets"][Path(p).stem] = {
                "metrics": score(res, {r["id"]: r for r in rows}),
                "cases": [asdict(r) for r in res],
            }
    finally:
        await c.shutdown()
    Path(out).write_text(json.dumps(result, default=str))


asyncio.run(main(sys.argv[1], sys.argv[2:]))
