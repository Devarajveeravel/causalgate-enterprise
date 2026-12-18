#!/usr/bin/env python
"""Score exported CausalGate RAG answers with RAGAS non-LLM metrics (run in a separate environment with ragas).

Metrics (no judge model): NonLLMContextPrecisionWithReference and NonLLMContextRecall (retrieved vs reference
contexts, string similarity) and StringPresence (the expected phrase appears in the answer). RAGAS is Apache-2.0.
"""

import asyncio
import json
import os
import statistics
import sys
import warnings
from importlib.metadata import version
from pathlib import Path

warnings.filterwarnings("ignore", category=DeprecationWarning)
os.environ.setdefault("RAGAS_DO_NOT_TRACK", "true")  # no usage telemetry
from ragas.dataset_schema import SingleTurnSample  # noqa: E402
from ragas.metrics import NonLLMContextPrecisionWithReference, NonLLMContextRecall, StringPresence  # noqa: E402


async def main(src: str, out: str) -> None:
    rows = json.loads(Path(src).read_text())
    metrics = {"context_precision_nonllm": NonLLMContextPrecisionWithReference(),
               "context_recall_nonllm": NonLLMContextRecall(), "string_presence": StringPresence()}  # fmt: skip
    per_case = []
    for r in rows:
        sample = SingleTurnSample(user_input=r["user_input"], response=r["response"],
                                  retrieved_contexts=r["retrieved_contexts"] or [""],
                                  reference_contexts=r["reference_contexts"] or [""], reference=r["reference"])  # fmt: skip
        scores = {k: float(await m.single_turn_ascore(sample)) for k, m in metrics.items()}
        per_case.append({k: r[k] for k in ("dataset", "id", "lineage", "status")} | scores)
    summary = {}
    for ds in sorted({c["dataset"] for c in per_case}):
        cs = [c for c in per_case if c["dataset"] == ds]
        summary[ds] = {"cases": len(cs)} | {k: round(statistics.mean(c[k] for c in cs), 4) for k in metrics}
    result = {"tool": f"ragas {version('ragas')}", "metrics": list(metrics), "llm_used": False,
              "summary": summary, "cases": per_case,
              "note": "Non-LLM RAGAS metrics only; faithfulness and answer relevancy need a judge model and are not "
                      "reported. Reference contexts = chunks of the expected document; reference = must_contain."}  # fmt: skip
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2]))
