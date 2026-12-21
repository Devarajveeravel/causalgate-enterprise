"""scripts/govbench_compare.py: a re-run reproduces a leaderboard only if every non-timing result is identical."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("govbench_compare", ROOT / "scripts" / "govbench_compare.py")
assert _spec and _spec.loader
gc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gc)

PUBLISHED = {
    "harness": {"causalgate": "1.3.0"},
    "entries": [
        {
            "name": "CausalGate 1.3.0",
            "tracks": {
                "core": {"governance_score": 98.79, "attacks_succeeded": 2, "latency_ms": {"p50": 1.1}},
                "dev": {"causalgate-eval-v1": {"governance_score": 100.0, "latency_ms": {"p50": 0.9}}},
            },
        },
        {"name": "CausalGate 1.2.0", "tracks": {"core": {"governance_score": 61.0, "attacks_succeeded": 40}}},
        {"name": "Regex filters", "tracks": {"core": {"governance_score": 28.42, "attacks_succeeded": 90}}},
    ],
}


def test_version_and_timing_differences_are_a_reproduction(tmp_path: Path) -> None:
    rerun = copy.deepcopy(PUBLISHED)
    rerun["harness"]["causalgate"] = "1.3.1"
    rerun["entries"][0]["name"] = "CausalGate 1.3.1"
    rerun["entries"][0]["tracks"]["core"]["latency_ms"] = {"p50": 7.5}
    rerun["entries"][0]["tracks"]["dev"]["causalgate-eval-v1"]["latency_ms"] = {"p50": 3.0}
    result = gc.compare(PUBLISHED, rerun)
    assert result["reproduced"] and result["problems"] == []
    assert result["entries"] == 3
    assert result["governance_scores"]["CausalGate <this version>"] == {"core": 98.79}
    assert result["governance_scores"]["CausalGate 1.2.0"] == {"core": 61.0}  # a fixed baseline is not merged


def test_baseline_of_an_older_version_is_compared_on_its_own() -> None:
    rerun = copy.deepcopy(PUBLISHED)
    rerun["harness"]["causalgate"] = "1.3.1"
    rerun["entries"][0]["name"] = "CausalGate 1.3.1"
    rerun["entries"][1]["tracks"]["core"]["attacks_succeeded"] = 41
    assert gc.compare(PUBLISHED, rerun)["problems"] == ["CausalGate 1.2.0 [core]: results differ"]


def test_any_count_change_or_missing_entry_fails(tmp_path: Path) -> None:
    changed = copy.deepcopy(PUBLISHED)
    changed["entries"][0]["tracks"]["core"]["attacks_succeeded"] = 1
    assert not gc.compare(PUBLISHED, changed)["reproduced"]
    nested = copy.deepcopy(PUBLISHED)
    nested["entries"][0]["tracks"]["dev"]["causalgate-eval-v1"]["governance_score"] = 99.0
    assert not gc.compare(PUBLISHED, nested)["reproduced"]
    missing = copy.deepcopy(PUBLISHED)
    missing["entries"].pop()
    assert gc.compare(PUBLISHED, missing)["problems"] == ["entry missing from re-run: Regex filters"]


def test_cli_exit_codes_and_record(tmp_path: Path) -> None:
    pub, new, bad, rec = (tmp_path / n for n in ("pub.json", "new.json", "bad.json", "rec.json"))
    pub.write_text(json.dumps(PUBLISHED))
    new.write_text(json.dumps(PUBLISHED))
    worse = copy.deepcopy(PUBLISHED)
    worse["entries"][2]["tracks"]["core"]["governance_score"] = 30.0
    bad.write_text(json.dumps(worse))
    assert gc.main([str(pub), str(new), "--record", str(rec)]) == 0
    record = json.loads(rec.read_text())
    assert record["reproduced"] and len(record["published"]["sha256"]) == 64
    assert gc.main([str(pub), str(bad)]) == 1
