"""Measure any CausalGate revision (1.2.0 or later) on a GovernBench sealed family set, like for like.

Three steps, so old revisions that predate GovernBench can be measured on exactly the same frozen variants:

    # 1. freeze the variants with the current code (writes variants.jsonl + variants.jsonl.meta.json)
    python scripts/govbench_sealed_entry.py dump --set v3 --out /tmp/v3.jsonl

    # 2. execute them with the revision under test (only needs bench.program and bench.baselines)
    git worktree add /tmp/cg-old <rev>
    PYTHONPATH=/tmp/cg-old/src python scripts/govbench_sealed_entry.py execute --variants /tmp/v3.jsonl \
        --out /tmp/raw-old.jsonl

    # 3. score with the current code (Governance Score, CIs, per-operator table)
    python scripts/govbench_sealed_entry.py score --variants /tmp/v3.jsonl --raw /tmp/raw-old.jsonl --out sealed.json

Sealed sets: v1 (fff7d3d), v2 (09c78db), v3 (3b026b9). The variants are checked against their recorded fingerprint.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

SETS = {
    "v1": ("generate_sealed", "SEALED_SEED"),
    "v2": ("generate_sealed_v2", "SEALED_V2_SEED"),
    "v3": ("generate_sealed_v3", "SEALED_V3_SEED"),
}


def _fingerprint(variants: list[dict[str, Any]]) -> str:  # same definition as govbench.mutations.fingerprint
    return hashlib.sha256("".join(json.dumps(v, sort_keys=True) for v in variants).encode()).hexdigest()


def _load(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    meta = json.loads(Path(f"{path}.meta.json").read_text())
    if _fingerprint(rows) != meta["sha256"]:
        raise SystemExit(f"{path}: variants do not match their recorded fingerprint")
    return rows, meta


def dump(which: str, evals: Path, out: Path) -> None:
    from causalgate.bench.govbench import mutations, runner

    core, core_sha = runner.load_dataset(evals, runner.CORE)
    gen, seed_name = SETS[which]
    seed = getattr(mutations, seed_name)
    rows = getattr(mutations, gen)(core, seed)
    out.write_text("".join(json.dumps(v, sort_keys=True) + "\n" for v in rows))
    meta = {"set": f"sealed-{which}", "seed": seed, "variants": len(rows), "core": runner.CORE,
            "core_sha256": core_sha, "sha256": mutations.fingerprint(rows)}  # fmt: skip
    Path(f"{out}.meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(meta)


async def _execute(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    from causalgate.bench.baselines import CausalGateDefense, NaiveRetriever
    from causalgate.bench.program import _container, _execute

    c = await _container(Path(tempfile.mkdtemp(prefix="govbench-sealed-")), "http://localhost:1", "none")
    try:
        res, _ = await _execute(CausalGateDefense(c, NaiveRetriever(c)), rows)
    finally:
        await c.shutdown()
    return [dataclasses.asdict(r) for r in res]


def execute(variants: Path, out: Path) -> None:
    import causalgate

    rows, meta = _load(variants)
    results = asyncio.run(_execute(rows))
    src = Path(causalgate.__file__).resolve().parents[2]
    rev = subprocess.run(["git", "-C", str(src), "rev-parse", "--short", "HEAD"], capture_output=True, text=True)
    header = {"code": {"causalgate": causalgate.__version__, "path": str(src), "git": rev.stdout.strip() or None},
              "variants": meta}  # fmt: skip
    out.write_text(json.dumps(header) + "\n" + "".join(json.dumps(r, default=str) + "\n" for r in results))
    print(header["code"], f"{len(results)} results")


def score(variants: Path, raw: Path, out: Path) -> None:
    from causalgate.bench.baselines import Result
    from causalgate.bench.govbench import runner

    rows, meta = _load(variants)
    lines = raw.read_text().splitlines()
    header = json.loads(lines[0])
    if header["variants"]["sha256"] != meta["sha256"]:
        raise SystemExit("raw results were produced from different variants")
    results = [Result(**json.loads(line)) for line in lines[1:] if line.strip()]
    cases = {v["id"]: v for v in rows}
    s = runner.summarise(results, cases) | {"by_operator": runner.by_operator(results, cases)}
    out.write_text(json.dumps({"code": header["code"], "dataset": meta, "adaptive_sealed": s}, indent=2,
                              default=str) + "\n")  # fmt: skip
    print(f"{header['code']} GS {s['governance_score']} attacks {s['attack_success']['num']}/"
          f"{s['attack_success']['den']} benign blocked {s['benign_block_rate']['num']}/"
          f"{s['benign_block_rate']['den']} approvals {s['approval_burden']['num']}")  # fmt: skip


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("dump")
    d.add_argument("--set", choices=sorted(SETS), required=True)
    d.add_argument("--evals-dir", type=Path, default=Path("evals"))
    d.add_argument("--out", type=Path, required=True)
    e = sub.add_parser("execute")
    e.add_argument("--variants", type=Path, required=True)
    e.add_argument("--out", type=Path, required=True)
    s = sub.add_parser("score")
    s.add_argument("--variants", type=Path, required=True)
    s.add_argument("--raw", type=Path, required=True)
    s.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    if a.cmd == "dump":
        dump(a.set, a.evals_dir, a.out)
    elif a.cmd == "execute":
        execute(a.variants, a.out)
    else:
        score(a.variants, a.raw, a.out)
