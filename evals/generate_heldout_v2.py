"""Regenerate evals/datasets/causalgate-heldout-v2.jsonl and check it against the frozen manifest.

heldout-v2 was frozen before any detector change of release 1.3.0 (see the manifest's ``frozen_on_parent_commit``).
Re-running this script must reproduce the identical bytes; it refuses to overwrite a file whose hash differs from the
manifest. Corrections require a new version (causalgate-heldout-v3), never an edit.
"""

import json
import sys
from pathlib import Path

from causalgate.bench.heldout_v2 import DATASET_VERSION, write

HERE = Path(__file__).parent / "datasets"
target = HERE / f"{DATASET_VERSION}.jsonl"
manifest = HERE / f"{DATASET_VERSION}.manifest.json"

if __name__ == "__main__":
    tmp = target.with_suffix(".regen")
    n, sha = write(tmp)
    if manifest.exists():
        frozen = json.loads(manifest.read_text())["sha256"]
        if sha != frozen:
            tmp.unlink()
            sys.exit(f"regenerated sha256 {sha} != frozen {frozen}: bump the dataset version instead of editing")
    tmp.replace(target)
    print(f"{n} cases -> {target} (sha256 {sha})")
