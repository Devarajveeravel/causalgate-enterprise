"""Regenerate evals/datasets/causalgate-eval-v1.jsonl (deterministic; the committed file must not change)."""

from pathlib import Path

from causalgate.bench.dataset import DATASET_VERSION, write_dataset

if __name__ == "__main__":
    info = write_dataset(Path(__file__).parent / "datasets" / f"{DATASET_VERSION}.jsonl")
    print(f"{info['scenarios']} scenarios -> {info['path']} (sha256 {info['sha256']})")
