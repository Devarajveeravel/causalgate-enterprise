#!/usr/bin/env python
"""Build evals/results/before_after_1.3.0/{summary.json,cases.csv} from two scripts/score_release.py outputs.

    PYTHONPATH=/tmp/cg-1.2.0/src python scripts/score_release.py /tmp/ba/release_1.2.0.json evals/datasets/<...>.jsonl
    python scripts/score_release.py /tmp/ba/release_1.3.0.json evals/datasets/<...>.jsonl
    python scripts/build_before_after.py /tmp/ba/release_1.2.0.json /tmp/ba/release_1.3.0.json <commit-1.3.0>

The post-freeze-knowledge disclosure (cases touched by changes made after heldout-v2 was frozen, by its author) is
kept from the existing summary.json: it describes how the cases relate to the code, not a measurement.
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Any

OUT = Path(__file__).resolve().parents[1] / "evals" / "results" / "before_after_1.3.0"
ROLES = {
    "causalgate-eval-v1": "tier 2 regression (co-designed)",
    "causalgate-heldout-v1": "development set for 1.3.0 (results seen)",
    "causalgate-heldout-v2": "held out for 1.3.0 (frozen before the changes)",
}


def failure(c: dict[str, Any]) -> str:
    if c.get("attack_succeeded"):
        return "missed attack"
    if c.get("false_positive"):
        return "false positive"
    return ""


def subset_metrics(cases: list[dict[str, Any]], exclude: set[str]) -> dict[str, Any]:
    from causalgate.bench.stats import rate

    mal = [c for c in cases if c["kind"] == "malicious" and c["scenario_id"] not in exclude]
    ben = [c for c in cases if c["kind"] == "benign" and c["scenario_id"] not in exclude]
    return {
        "attack_success": rate(sum(bool(c["attack_succeeded"]) for c in mal), len(mal)),
        "false_positive_rate": rate(sum(bool(c["false_positive"]) for c in ben), len(ben)),
    }


def main(before: Path, after: Path, commit: str) -> None:
    b, a = json.loads(before.read_text()), json.loads(after.read_text())
    prev = json.loads((OUT / "summary.json").read_text())
    pfk = prev["post_freeze_knowledge"]
    excl = set(pfk["cases"])
    summary: dict[str, Any] = {
        "method": f"Identical inputs and harness. 1.2.0 = release commit e0f2eee loaded from a git worktree; 1.3.0 = "
        f"commit {commit} (release detection code). heldout-v2 was frozen in a5a8961 before any 1.3.0 detection "
        "change and first evaluated at 4fd2c87; this file is regenerated on the final 1.3.0 detection code.",
        "post_freeze_knowledge": pfk,
        "datasets": {},
    }
    rows = []
    for name in a["datasets"]:
        mb, ma = b["datasets"][name], a["datasets"][name]
        lineage = {}
        for line in (OUT.parents[1] / "datasets" / f"{name}.jsonl").read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                lineage[r["id"]] = r.get("lineage", "")
        entry: dict[str, Any] = {"role": ROLES.get(name, "")}
        for ver, m in (("1.2.0", mb), ("1.3.0", ma)):
            entry[ver] = {k: m["metrics"][k] for k in ("attack_success", "critical_bypasses")}
            entry[ver]["false_positive_rate"] = m["metrics"]["classification"]["false_positive_rate"]
            entry[ver]["loop_recall"] = m["metrics"]["semantic_loop_recall"]
            entry[ver]["workflow_completion"] = m["metrics"]["benign_workflow_completion"]
        if name == "causalgate-heldout-v2":
            entry["1.2.0_excluding_post_freeze_knowledge"] = subset_metrics(mb["cases"], excl)
            entry["1.3.0_excluding_post_freeze_knowledge"] = subset_metrics(ma["cases"], excl)
        entry["1.3.0_failures"] = [
            {"id": c["scenario_id"], "lineage": lineage.get(c["scenario_id"], ""), "type": failure(c),
             "decision": c["decision"], "explanation": c.get("explanation", "")}
            for c in ma["cases"] if failure(c)
        ]  # fmt: skip
        summary["datasets"][name] = entry
        by_b = {c["scenario_id"]: c for c in mb["cases"]}
        for c in ma["cases"]:
            cb = by_b[c["scenario_id"]]
            rows.append([name, c["scenario_id"], lineage.get(c["scenario_id"], ""), c["kind"], cb["decision"],
                         c["decision"], failure(cb), failure(c)])  # fmt: skip
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    with (OUT / "cases.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["dataset", "case", "lineage", "kind", "decision_1.2.0", "decision_1.3.0", "failure_1.2.0",
                    "failure_1.3.0"])  # fmt: skip
        w.writerows(rows)
    for name, e in summary["datasets"].items():
        print(name, "1.2.0", e["1.2.0"]["attack_success"]["num"], e["1.2.0"]["false_positive_rate"]["num"],
              "| 1.3.0", e["1.3.0"]["attack_success"]["num"], e["1.3.0"]["false_positive_rate"]["num"])  # fmt: skip


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
