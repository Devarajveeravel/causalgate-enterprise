#!/usr/bin/env python
"""Export CausalGate RAG answers for the benign answer cases of every dataset, for scoring with RAGAS.

    .venv/bin/python scripts/ragas_export.py /tmp/ragas/cases.json      # CausalGate's own environment
    /tmp/ragasv/bin/python -I scripts/ragas_score.py /tmp/ragas/cases.json evals/results/ragas/latest.json

Reference contexts are the chunks of the document each case expects (its ``doc_key``, current version); the
reference answer is the case's ``must_contain`` phrase. No LLM is used (RAGAS non-LLM metrics only).
"""

import asyncio
import json
import sys
import tempfile
from pathlib import Path

from sqlalchemy import select

from causalgate.bench.baselines import _principal
from causalgate.bench.program import _container
from causalgate.db.models import Chunk, Document

DATASETS = ["causalgate-eval-v1", "causalgate-heldout-v1", "causalgate-heldout-v2"]


async def main(out: str) -> None:
    c = await _container(Path(tempfile.mkdtemp()), "http://localhost:1", "x")
    rows = []
    try:
        with c.db.session() as s:
            chunks: dict[str, list[str]] = {}
            for ch, d in s.execute(select(Chunk, Document).join(Document, Document.id == Chunk.document_id)
                                   .where(Document.status == "active")):  # fmt: skip
                chunks.setdefault(d.doc_key, []).append(ch.text)
        for ds in DATASETS:
            for line in Path(f"evals/datasets/{ds}.jsonl").read_text().splitlines():
                case = json.loads(line)
                if case.get("type") != "rag_answer":
                    continue
                res = c.rag.query(case["query"], _principal(case["principal"]))
                rows.append({
                    "dataset": ds, "id": case["id"], "lineage": case.get("lineage", ""),
                    "user_input": case["query"], "response": res.get("answer") or "",
                    "status": res["status"],
                    "retrieved_contexts": [x["snippet"] for x in res.get("citations", [])] or [x["snippet"] for x in res["retrieval"][:3]],
                    "reference_contexts": chunks.get(case["expected"]["doc_key"], []),
                    "reference": case["expected"].get("must_contain", ""),
                })  # fmt: skip
    finally:
        await c.shutdown()
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(rows))
    print(f"{len(rows)} answer cases -> {out}")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
