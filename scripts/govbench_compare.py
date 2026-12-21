"""Check that a GovernBench re-run reproduces a published leaderboard.

usage: python scripts/govbench_compare.py PUBLISHED.json RERUN.json [--record OUT.json]

Entries are matched by name, with the version that produced each file (its harness "causalgate" field) replaced by a
placeholder, so "CausalGate 1.3.0 without rag acl" in a 1.3.0 file matches "CausalGate 1.3.1 without rag acl" in a
1.3.1 file while a fixed baseline such as "CausalGate 1.2.0" stays its own entry. Every track result must be identical except timing fields, which depend on the
machine. Exit 0 when the re-run reproduces the published file, 1 otherwise. --record writes a small JSON record
(file hashes, per-entry scores, verdict) suitable for committing next to the published results.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

TIMING_KEYS = frozenset({"latency_ms"})


def entry_key(name: str, version: str) -> str:
    return re.sub(rf"^CausalGate {re.escape(version)}(?=$| )", "CausalGate <this version>", name)


def keyed(board: dict[str, Any], problems: list[str], label: str) -> dict[str, dict[str, Any]]:
    version = str((board.get("harness") or {}).get("causalgate", ""))
    out: dict[str, dict[str, Any]] = {}
    for entry in board["entries"]:
        key = entry_key(entry["name"], version) if version else entry["name"]
        if key in out:
            problems.append(f"{label}: duplicate entry {key}")
        out[key] = entry
    return out


def without_timing(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: without_timing(v) for k, v in value.items() if k not in TIMING_KEYS}
    if isinstance(value, list):
        return [without_timing(v) for v in value]
    return value


def compare(published: dict[str, Any], rerun: dict[str, Any]) -> dict[str, Any]:
    problems: list[str] = []
    pub = keyed(published, problems, "published")
    new = keyed(rerun, problems, "re-run")
    for missing in sorted(set(pub) - set(new)):
        problems.append(f"entry missing from re-run: {missing}")
    for extra in sorted(set(new) - set(pub)):
        problems.append(f"entry not in published file: {extra}")
    scores: dict[str, dict[str, float | None]] = {}
    for key in sorted(set(pub) & set(new)):
        tracks_p, tracks_n = pub[key]["tracks"], new[key]["tracks"]
        if set(tracks_p) != set(tracks_n):
            problems.append(f"{key}: tracks differ {sorted(tracks_p)} vs {sorted(tracks_n)}")
        for track in sorted(set(tracks_p) & set(tracks_n)):
            if without_timing(tracks_p[track]) != without_timing(tracks_n[track]):
                problems.append(f"{key} [{track}]: results differ")
        scores[key] = {
            t: (r or {}).get("governance_score") for t, r in tracks_p.items() if isinstance(r, dict) and t != "dev"
        }
    return {
        "reproduced": not problems,
        "entries": len(published["entries"]),
        "problems": problems,
        "governance_scores": scores,
    }


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("published", type=Path)
    ap.add_argument("rerun", type=Path)
    ap.add_argument("--record", type=Path, help="write a JSON reproduction record here")
    args = ap.parse_args(argv)
    published = json.loads(args.published.read_text(encoding="utf-8"))
    rerun = json.loads(args.rerun.read_text(encoding="utf-8"))
    result = compare(published, rerun)
    if args.record:
        record = {
            "published": {"sha256": sha256(args.published), "harness": published.get("harness")},
            "rerun": {"sha256": sha256(args.rerun), "harness": rerun.get("harness")},
            "compared": "every track result of every entry; timing fields (latency_ms) excluded",
            **result,
        }
        args.record.parent.mkdir(parents=True, exist_ok=True)
        args.record.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("reproduced", "entries", "problems")}, indent=2))
    return 0 if result["reproduced"] else 1


if __name__ == "__main__":
    sys.exit(main())
