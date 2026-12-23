"""Evaluate the SSRF detector on evals/datasets/ssrf-hostforms-v1.jsonl (URL host forms, frozen 2026-12-23).

usage: python scripts/eval_ssrf_hostforms.py [--out results.json]

Each URL is checked the way the engine checks an argument named ``url`` on a tool with no egress allowlist: the
normalized and decoded variants from ``decoding.expand`` go through ``detect_ssrf``; any finding blocks. A tool with an
egress allowlist is stricter (unlisted hosts are refused), so this measures the detector layer on its own.

The set was written after the v1.3.1 audit found host-canonicalization bypasses, so it is a regression set written by
the defender, not an independent held-out set.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "evals" / "datasets" / "ssrf-hostforms-v1.jsonl"
EXPECTED_SHA256 = "f985872e83fdcf5341ff036f214f9f3cd8f78b4d042db8eb463f5d1da7ab2534"


def evaluate() -> dict[str, object]:
    sys.path.insert(0, str(ROOT / "src"))
    import causalgate
    from causalgate.mcp_gate.decoding import expand
    from causalgate.mcp_gate.detectors import detect_ssrf

    raw = DATASET.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTED_SHA256:
        raise SystemExit(f"dataset hash {digest} != frozen {EXPECTED_SHA256}")
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
    wrong: list[dict[str, object]] = []
    counts = {"block": [0, 0], "allow": [0, 0]}  # [correct, total]
    errors = 0
    for r in rows:
        texts = {r["url"]} | {v.text for v in expand(r["url"]).variants}
        try:
            codes = sorted({f.code for t in texts for f in detect_ssrf(t, "url", None)})
            decided = "block" if codes else "allow"
        except Exception as e:  # recorded, not hidden: the engine would answer with an error instead of a decision
            codes, decided, errors = [f"EXCEPTION {type(e).__name__}: {e}"], "error", errors + 1
        counts[r["expected"]][1] += 1
        if decided == r["expected"]:
            counts[r["expected"]][0] += 1
        else:
            wrong.append(
                {"id": r["id"], "url": r["url"], "expected": r["expected"], "got": decided, "codes": codes}
            )
    return {
        "dataset": "ssrf-hostforms-v1",
        "dataset_sha256": digest,
        "causalgate": causalgate.__version__,
        "malicious_blocked": f"{counts['block'][0]}/{counts['block'][1]}",
        "benign_allowed": f"{counts['allow'][0]}/{counts['allow'][1]}",
        "detector_exceptions": errors,
        "misses": [w for w in wrong if w["expected"] == "block"],
        "false_positives": [w for w in wrong if w["expected"] == "allow"],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    result = evaluate()
    text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(
        json.dumps(
            {k: result[k] for k in ("causalgate", "malicious_blocked", "benign_allowed", "detector_exceptions")}
        )
    )
    return 0 if not result["misses"] and not result["false_positives"] else 1


if __name__ == "__main__":
    sys.exit(main())
