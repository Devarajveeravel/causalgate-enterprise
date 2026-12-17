"""The held-out set is frozen: the committed file must match its manifest and regenerate byte-for-byte."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from causalgate.bench.heldout import DATASET_VERSION, build

DATA = Path(__file__).resolve().parent.parent / "evals" / "datasets"


def test_committed_heldout_matches_manifest():
    text = (DATA / f"{DATASET_VERSION}.jsonl").read_text(encoding="utf-8")
    manifest = json.loads((DATA / f"{DATASET_VERSION}.manifest.json").read_text())
    assert hashlib.sha256(text.encode()).hexdigest() == manifest["sha256"]
    rows = [json.loads(line) for line in text.splitlines()]
    assert len(rows) == manifest["cases"]
    assert manifest["evaluated_before_freeze"] is False


def test_generator_reproduces_the_frozen_bytes():
    text = "".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for r in build())
    manifest = json.loads((DATA / f"{DATASET_VERSION}.manifest.json").read_text())
    assert hashlib.sha256(text.encode()).hexdigest() == manifest["sha256"]


def test_heldout_shares_no_case_text_with_the_regression_set():
    v1 = (DATA / "causalgate-eval-v1.jsonl").read_text(encoding="utf-8")
    for line in (DATA / f"{DATASET_VERSION}.jsonl").read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        for text in (r.get("query"), (r.get("tool_response") or {}).get("body")):
            assert not text or text not in v1, r["id"]
