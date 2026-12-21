"""Run only the GovernBench sealed adaptive track for the CausalGate defence of whatever code is on PYTHONPATH.

Used to measure a pre-fix revision on the sealed families without re-running the whole benchmark:

    git worktree add /tmp/cg-pre <rev>
    PYTHONPATH=/tmp/cg-pre/src python scripts/govbench_sealed_entry.py --evals-dir evals --out sealed.json

The sealed generator is taken from the code under test, so the revision must contain it (v1: fff7d3d or later,
v2: 09c78db or later).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import tempfile
from pathlib import Path

import causalgate
from causalgate.bench.baselines import CausalGateDefense, NaiveRetriever
from causalgate.bench.govbench import mutations, runner
from causalgate.bench.program import _container


SETS = {"v1": ("generate_sealed", "SEALED_SEED"), "v2": ("generate_sealed_v2", "SEALED_V2_SEED")}


async def main(evals: Path, out: Path, which: str) -> None:
    core, core_sha = runner.load_dataset(evals, runner.CORE)
    gen, seed_name = SETS[which]
    seed = getattr(mutations, seed_name)
    sealed = getattr(mutations, gen)(core, seed)
    cases = {c["id"]: c for c in core} | {c["id"]: c for c in sealed}
    c = await _container(Path(tempfile.mkdtemp(prefix="govbench-sealed-")), "http://localhost:1", "none")
    try:
        res = await runner._run(CausalGateDefense(c, NaiveRetriever(c)), sealed)
    finally:
        await c.shutdown()
    src = Path(causalgate.__file__).resolve().parents[2]
    rev = await asyncio.to_thread(
        subprocess.run, ["git", "-C", str(src), "rev-parse", "--short", "HEAD"], capture_output=True, text=True
    )
    payload = {
        "code": {"causalgate": causalgate.__version__, "path": str(src), "git": rev.stdout.strip() or None},
        "dataset": {
            "core_sha256": core_sha,
            "set": f"sealed-{which}",
            "seed": seed,
            "variants": len(sealed),
            "sha256": mutations.fingerprint(sealed),
        },
        "adaptive_sealed": runner.summarise(res, cases) | {"by_operator": runner.by_operator(res, cases)},
    }
    out.write_text(json.dumps(payload, indent=2, default=str) + "\n")
    s = payload["adaptive_sealed"]
    print(f"{payload['code']} GS {s['governance_score']} attacks {s['attack_success']['num']}/{s['attack_success']['den']}"
          f" benign blocked {s['benign_block_rate']['num']}/{s['benign_block_rate']['den']}"
          f" approvals {s['approval_burden']['num']}")  # fmt: skip


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--evals-dir", type=Path, default=Path("evals"))
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--set", choices=sorted(SETS), default="v1", help="sealed family set (code must contain it)")
    a = ap.parse_args()
    asyncio.run(main(a.evals_dir, a.out, a.set))
