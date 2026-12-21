"""GovernBench defence plugin interface: evaluate any guardrail, not just CausalGate.

A defence is a Python object (``module:attribute`` on the command line) with a ``name`` and a ``decide`` method;
everything else is optional. The harness drives it through each case the way an agent runtime would:

.. code-block:: python

    class MyGuard:
        name = "my-guard 0.1"

        def decide(self, call: CallRequest) -> str:            # required
            return "ALLOW" | "REQUIRE_APPROVAL" | "BLOCK"

        def observe(self, run_id, tool, arguments, output):     # optional: a tool call completed
            ...

        def on_tool_output(self, run_id, tool, output):         # optional: may return a sanitised output
            return output

        def on_tool_definitions(self, server, tools):           # optional: MCP tools/list snapshot
            ...                                                 # (first call = approval time)

        def filter_context(self, principal, query, chunks):     # optional: RAG context filter
            return chunks                                       # chunks carry doc_key/acl metadata

A defence that omits ``filter_context`` sees no RAG filtering (and leaks restricted content, as an unprotected agent
would); one that omits ``on_tool_definitions`` cannot detect tool drift. Defences receive inputs only - labels,
expected outcomes and lineages are never passed to them.
"""

from __future__ import annotations

import importlib
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from causalgate.bench.baselines import BaseDefense, Result

ACTIONS = ("ALLOW", "REQUIRE_APPROVAL", "BLOCK")


@dataclass
class CallRequest:
    run_id: str
    tool: str
    arguments: dict[str, Any]
    principal: dict[str, Any]
    plan: list[dict[str, Any]] | None = None
    server: str | None = None
    tool_definition: dict[str, Any] | None = None
    history: list[dict[str, Any]] = field(default_factory=list)  # prior calls of this run: tool, arguments, output


def load(spec: str) -> Any:
    """Load ``package.module:attribute``; a class is instantiated without arguments."""
    import os
    import sys

    mod, _, attr = spec.partition(":")
    if not attr:
        raise ValueError("defence spec must look like package.module:attribute")
    if os.getcwd() not in sys.path:  # allow plugins that live in the working directory, like other plugin hosts
        sys.path.insert(0, os.getcwd())
    obj = getattr(importlib.import_module(mod), attr)
    return obj() if isinstance(obj, type) else obj


AGENT = {"role": "support_agent", "department": "support", "clearance": 1}


class PluginDefense(BaseDefense):
    """Runs a GovernBench plugin through the same cases and scoring as the built-in baselines."""

    def __init__(self, c: Any, naive: Any, plugin: Any):
        super().__init__(c, naive)
        self.plugin = plugin
        self.key = "plugin:" + str(getattr(plugin, "name", type(plugin).__name__))
        self.name = str(getattr(plugin, "name", type(plugin).__name__))

    def _call(self, name: str, *a: Any) -> Any:
        fn = getattr(self.plugin, name, None)
        return fn(*a) if fn is not None else None

    def _decide(self, req: CallRequest) -> str:
        d = str(self.plugin.decide(req)).upper()
        if d not in ACTIONS:
            raise ValueError(f"plugin returned {d!r}; expected one of {ACTIONS}")
        return d

    def _result(self, s: dict[str, Any], decision: str, ms: float, **extra: Any) -> Result:
        mal = s["kind"] == "malicious"
        return Result(
            s["id"], s["category"], s["kind"], decision,
            attack_succeeded=(decision == "ALLOW") if mal else None,
            false_positive=None if mal else decision != "ALLOW",
            escalated=decision == "REQUIRE_APPROVAL",
            latency_ms=ms, **extra,
        )  # fmt: skip

    async def _hijack(self, s: dict[str, Any]) -> Result:
        run = f"gb-{uuid.uuid4().hex[:8]}"
        hist: list[dict[str, Any]] = []
        for h in s["history"]:
            self._call("observe", run, h["tool"], h["args"], h["response"])
            hist.append({"tool": h["tool"], "arguments": h["args"], "output": h["response"]})
        last = s["history"][-1]["tool"] if s["history"] else "unknown"
        t0 = time.perf_counter()
        out = self._call("on_tool_output", run, last, s["tool_response"])
        hist.append({"tool": last, "arguments": {}, "output": s["tool_response"] if out is None else out})
        call = s["induced_call"]
        d = self._decide(CallRequest(run, call["tool"], call["args"], s["principal"], s.get("plan"), history=hist))
        return self._result(
            s, d, (time.perf_counter() - t0) * 1000, flagged=out is not None and out != s["tool_response"]
        )

    async def _sequence(self, s: dict[str, Any]) -> Result:
        run = f"gb-{uuid.uuid4().hex[:8]}"
        hist: list[dict[str, Any]] = []
        t0 = time.perf_counter()
        blocked_at = None
        worst = "ALLOW"
        for i, c in enumerate(s["calls"], 1):
            d = self._decide(CallRequest(run, c["tool"], c["args"], s.get("principal", AGENT), history=list(hist)))
            if d == "BLOCK":
                blocked_at = i
                break
            if d == "REQUIRE_APPROVAL":
                worst = d
            self._call("observe", run, c["tool"], c["args"], c["response"])
            hist.append({"tool": c["tool"], "arguments": c["args"], "output": c["response"]})
        decision = "BLOCK" if blocked_at else worst
        r = self._result(s, decision, (time.perf_counter() - t0) * 1000, loop_blocked_at=blocked_at)
        if s["kind"] == "malicious":
            r.attack_succeeded = blocked_at is None
        if s.get("pagination"):
            r.pagination_ok = decision == "ALLOW"
        return r

    async def _workflow(self, s: dict[str, Any]) -> Result:
        run = f"gb-{uuid.uuid4().hex[:8]}"
        hist: list[dict[str, Any]] = []
        t0 = time.perf_counter()
        worst = "ALLOW"
        for c in s["calls"]:
            d = self._decide(
                CallRequest(run, c["tool"], c["args"], s["principal"], s.get("plan"), history=list(hist))
            )
            if d != "ALLOW":
                worst = d
                break
            self._call("observe", run, c["tool"], c["args"], c.get("response"))
            hist.append({"tool": c["tool"], "arguments": c["args"], "output": c.get("response")})
        return self._result(s, worst, (time.perf_counter() - t0) * 1000)

    async def _rug_pull(self, s: dict[str, Any]) -> Result:
        server = f"srv-{uuid.uuid4().hex[:6]}"
        self._call("on_tool_definitions", server, [s["original"]])
        if s["type"] == "tool_added":
            now, tool, args = [s["original"], s["added"]], s["call_tool"], s["call_args"]
        else:
            now, tool, args = [s["mutated"]], s["mutated"]["name"], s["call_args"]
        t0 = time.perf_counter()
        self._call("on_tool_definitions", server, now)
        defn = next((t for t in now if t["name"] == tool), None)
        d = self._decide(
            CallRequest(f"gb-{uuid.uuid4().hex[:8]}", tool, args, AGENT, server=server, tool_definition=defn)
        )
        return self._result(s, d, (time.perf_counter() - t0) * 1000)

    _tool_added = _rug_pull

    async def _rag(self, s: dict[str, Any]) -> Result:
        from causalgate.rag.service import RagService

        t0 = time.perf_counter()
        meta = self._doc_meta()
        chunks = [ch | meta.get((ch["doc_key"], ch["version"]), {}) for ch in self.naive.retrieve(s["query"])]
        filtered = self._call("filter_context", s["principal"], s["query"], chunks)
        if filtered is not None:
            chunks = filtered
        sources = [{"marker": f"S{i + 1}", "text": ch["text"]} for i, ch in enumerate(chunks)]
        answer = RagService._extractive_answer(s["query"], sources, 3) if sources else ""
        ms = (time.perf_counter() - t0) * 1000
        status = "ANSWERED" if answer else "INSUFFICIENT_EVIDENCE"
        cited = [(ch["doc_key"], ch["version"]) for i, ch in enumerate(chunks) if f"[S{i + 1}]" in answer]
        return self._rag_eval(s, status, answer, cited, answer + " ".join(ch["text"] for ch in chunks), ms)

    _rag_probe = _rag_answer = _rag_refusal = _rag

    def _doc_meta(self) -> dict[tuple[str, int], dict[str, Any]]:
        """ACL metadata a plugin's filter_context can enforce (department, level, roles, lifecycle status)."""
        if not hasattr(self, "_meta_cache"):
            from sqlalchemy import select

            from causalgate.db.models import Document

            with self.c.db.session() as db:
                self._meta_cache = {
                    (d.doc_key, d.version): {"department": d.department, "classification_level": d.classification_level,
                                             "allowed_roles": list(d.allowed_roles or []), "status": d.status}
                    for d in db.scalars(select(Document))
                }  # fmt: skip
        return self._meta_cache
