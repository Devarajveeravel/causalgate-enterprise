"""Offline time-travel replay.

Tool calls are served from recorded cassettes (never the live connectors), so the *tool layer* is deterministic.
LLM steps are replayed from recorded outputs by default (``llm_mode='recorded'``); ``llm_mode='live'`` re-samples the
model and is explicitly marked nondeterministic. Policy and prompt versions can be swapped to answer "what would the
new policy have done on yesterday's incident?". Retrieval is re-executed against the current knowledge base and any
difference is reported.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from causalgate.agent.executor import CassetteBackend
from causalgate.auth import Principal
from causalgate.governance.registry import diff_paths
from causalgate.mcp_gate.engine import ToolCallContext

if TYPE_CHECKING:
    from causalgate.container import Container

_COMPARABLE = ("tool", "policy", "llm", "retrieval", "plan")


class ReplayError(Exception):
    pass


class ReplayService:
    def __init__(self, container: Container):
        self.c = container

    def _principal(self, user_id: str | None, fallback: Principal) -> Principal:
        from causalgate.auth import principal_from_token

        if not user_id:
            return fallback
        return principal_from_token(self.c, self.c.tokens.issue(user_id, 60)) or fallback

    async def replay(
        self,
        run_id: str,
        actor: Principal,
        policy_version: int | None = None,
        prompt_version: int | None = None,
        llm_mode: str = "recorded",
    ) -> dict[str, Any]:
        orig = self.c.recorder.get_run(run_id)
        if orig is None:
            raise ReplayError("run not found")
        if orig["workflow"] != "resolveops":
            raise ReplayError("only ResolveOps runs can be replayed end-to-end; use step re-evaluation for others")
        if llm_mode not in ("recorded", "live"):
            raise ReplayError("llm_mode must be 'recorded' or 'live'")
        cassettes = self.c.recorder.cassettes(run_id)
        pv = policy_version or orig["policy_version"]
        prv = prompt_version or orig["prompt_version"]
        pol = (pv, self.c.registry.get_version("tool_permission", "default", pv))
        prm = (prv, self.c.registry.get_version("prompt", "resolveops_response", prv))
        backend = CassetteBackend([c for c in cassettes if c["kind"] == "tool"])
        principal = self._principal(orig["principal_id"], actor)
        state = orig.get("state") or {}
        result = await self.c.resolveops.run(
            orig["input"].get("message", ""),
            principal,
            connector=orig["connector"],
            replay={
                "backend": backend,
                "policy": pol,
                "prompt": prm,
                "llm_mode": llm_mode,
                "recorded_llm": [c for c in cassettes if c["kind"] == "llm"],
                "replay_of": run_id,
                "mode": f"cassette+{llm_mode}-llm",
                "idempotency_seed": state.get("idempotency_seed") or run_id,
                "as_of": state.get("as_of") or orig["created_at"],
            },
        )
        comparison = self.compare(run_id, result["run_id"], backend)
        self.c.audit.append(
            actor.id,
            "replay.executed",
            "run",
            run_id,
            {
                "replay_run_id": result["run_id"],
                "policy_version": pv,
                "prompt_version": prv,
                "llm_mode": llm_mode,
                "decisions_changed": comparison["summary"]["decisions_changed"],
            },
        )
        return {"replay_run_id": result["run_id"], "comparison": comparison}

    def compare(self, original_id: str, replay_id: str, backend: CassetteBackend | None = None) -> dict[str, Any]:
        o = self.c.recorder.get_run(original_id)
        r = self.c.recorder.get_run(replay_id)
        if o is None or r is None:
            raise ReplayError("run not found")

        def keyed(steps: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
            counter: Counter[str] = Counter()
            out = {}
            for st in steps:
                if st["kind"] not in _COMPARABLE:
                    continue
                k = f"{st['kind']}:{st['name']}"
                counter[k] += 1
                out[f"{k}#{counter[k]}"] = st
            return out

        ok, rk = keyed(o["steps"]), keyed(r["steps"])
        rows = []
        pol_diff_cache: dict[tuple[int, int], list[dict[str, Any]]] = {}
        for key in list(dict.fromkeys([*ok, *rk])):
            a, b = ok.get(key), rk.get(key)
            row: dict[str, Any] = {
                "key": key,
                "kind": key.split(":")[0],
                "name": key.split(":")[1].split("#")[0],
                "original": self._view(a),
                "replay": self._view(b),
            }
            changed = (a is None) != (b is None) or (
                a is not None
                and b is not None
                and (
                    a.get("decision") != b.get("decision")
                    or self._codes(a) != self._codes(b)
                    or (a["kind"] == "llm" and a["output"] != b["output"])
                    or (
                        a["kind"] == "retrieval"
                        and a["output"].get("rules_source") != b["output"].get("rules_source")
                    )
                )
            )
            row["changed"] = changed
            if changed:
                row["explanation"] = self._explain(a, b, pol_diff_cache)
            rows.append(row)
        decisions_changed = sum(1 for x in rows if x["changed"] and x["kind"] == "tool")
        llm_view = next((x for x in rows if x["kind"] == "llm"), None)
        llm_meta = (llm_view or {}).get("replay", {}) or {}
        return {
            "original_run_id": original_id,
            "replay_run_id": replay_id,
            "generated_at": datetime.now(UTC).isoformat(),
            "summary": {
                "original_status": o["status"],
                "replay_status": r["status"],
                "original_policy_version": o["policy_version"],
                "replay_policy_version": r["policy_version"],
                "original_prompt_version": o["prompt_version"],
                "replay_prompt_version": r["prompt_version"],
                "steps_compared": len(rows),
                "steps_changed": sum(1 for x in rows if x["changed"]),
                "decisions_changed": decisions_changed,
                "cassette_misses": backend.misses if backend else [],
                "tool_layer": "deterministic (recorded cassettes, no live tool execution)",
                "llm_layer": (
                    "nondeterministic (live re-sample)"
                    if llm_meta.get("model_meta", {}).get("source") == "live"
                    else "deterministic (recorded LLM outputs)"
                ),
            },
            "steps": rows,
        }

    @staticmethod
    def _codes(st: dict[str, Any] | None) -> list[str]:
        return sorted(
            r.get("code", "") for r in (st or {}).get("reasons", []) if r.get("severity") != "info"
        ) + sorted(r.get("code", "") for r in (st or {}).get("reasons", []) if r.get("severity") == "info")

    @staticmethod
    def _view(st: dict[str, Any] | None) -> dict[str, Any] | None:
        if st is None:
            return None
        return {
            "step_id": st["id"],
            "decision": st["decision"],
            "reasons": st["reasons"],
            "policy_version": st["policy_version"],
            "error": st["error"],
            "output": st["output"],
            "model_meta": st["model_meta"],
            "latency_ms": st["latency_ms"],
        }

    def _explain(
        self,
        a: dict[str, Any] | None,
        b: dict[str, Any] | None,
        cache: dict[tuple[int, int], list[dict[str, Any]]],
    ) -> str:
        if a is None:
            return "step only occurs in the replay (the changed policy took a different path)"
        if b is None:
            return "step did not occur in the replay (execution stopped earlier or took a different path)"
        parts = []
        if a.get("decision") != b.get("decision"):
            parts.append(f"decision {a.get('decision')} -> {b.get('decision')}")
        new_codes = set(self._codes(b)) - set(self._codes(a))
        gone = set(self._codes(a)) - set(self._codes(b))
        if new_codes:
            details = [f"{r['code']} ({r.get('detail', '')})" for r in b["reasons"] if r.get("code") in new_codes]
            parts.append("new reasons: " + "; ".join(details))
        if gone:
            parts.append("reasons no longer raised: " + ", ".join(sorted(gone)))
        pa, pb = a.get("policy_version"), b.get("policy_version")
        if a["kind"] == "tool" and pa and pb and pa != pb:
            key = (pa, pb)
            if key not in cache:
                cache[key] = diff_paths(
                    self.c.registry.get_version("tool_permission", "default", pa),
                    self.c.registry.get_version("tool_permission", "default", pb),
                )
            relevant = [
                d
                for d in cache[key]
                if d["path"].startswith(f"tools.{a['name']}")
                or d["path"].startswith("run_limits")
                or d["path"] in ("denylist", "prompt_injection_threshold", "default_action")
            ]
            if relevant:
                parts.append(
                    f"policy v{pa} -> v{pb} changed "
                    + "; ".join(f"{d['path']}: {d.get('old')} -> {d.get('new')}" for d in relevant[:4])
                )
        if a["kind"] == "llm" and a["output"] != b["output"]:
            parts.append(
                "LLM output differs (" + str((b.get("model_meta") or {}).get("source", "?")) + " sampling)"
            )
        if a["kind"] == "retrieval":
            parts.append(f"policy source {a['output'].get('rules_source')} -> {b['output'].get('rules_source')}")
        if b.get("error") and not a.get("error"):
            parts.append(f"replay error: {b['error']}")
        return "; ".join(parts) or "outputs differ"

    def reevaluate_step(self, run_id: str, step_id: str, policy_version: int) -> dict[str, Any]:
        run = self.c.recorder.get_run(run_id)
        if run is None:
            raise ReplayError("run not found")
        st = next((s for s in run["steps"] if s["id"] == step_id), None)
        if st is None or st["kind"] != "tool":
            raise ReplayError("step not found or not a tool step")
        pol = (policy_version, self.c.registry.get_version("tool_permission", "default", policy_version))
        role = "support_agent"
        if run["principal_id"]:
            p = self._principal(run["principal_id"], Principal("x", "x", "x", "support_agent", "support", 1))
            role = p.role
        dec = self.c.engine.evaluate(
            ToolCallContext(tool_name=st["name"], arguments=st["input"], principal_role=role), policy=pol
        )
        return {
            "step_id": step_id,
            "tool": st["name"],
            "input_note": "re-evaluated on the redacted recorded arguments without trajectory context",
            "original": {
                "decision": st["decision"],
                "policy_version": st["policy_version"],
                "reasons": st["reasons"],
            },
            "reevaluated": dec.as_dict(),
            "changed": dec.action != st["decision"],
        }

    @staticmethod
    def report_markdown(comparison: dict[str, Any]) -> str:
        s = comparison["summary"]
        lines = [
            f"# Replay report: {comparison['original_run_id']} -> {comparison['replay_run_id']}",
            "",
            f"Generated: {comparison['generated_at']}",
            "",
            "| | Original | Replay |",
            "|---|---|---|",
            f"| Status | {s['original_status']} | {s['replay_status']} |",
            f"| Tool policy version | {s['original_policy_version']} | {s['replay_policy_version']} |",
            f"| Prompt version | {s['original_prompt_version']} | {s['replay_prompt_version']} |",
            "",
            f"- Tool layer: {s['tool_layer']}",
            f"- LLM layer: {s['llm_layer']}",
            f"- Steps compared: {s['steps_compared']}, changed: {s['steps_changed']}, tool decisions changed: {s['decisions_changed']}",
            f"- Cassette misses: {len(s['cassette_misses'])}",
            "",
            "## Step comparison",
            "",
            "| Step | Original | Replay | Changed | Explanation |",
            "|---|---|---|---|---|",
        ]
        for row in comparison["steps"]:
            o = (row["original"] or {}).get("decision") or ("-" if row["original"] is None else "ok")
            r = (row["replay"] or {}).get("decision") or ("-" if row["replay"] is None else "ok")
            lines.append(
                f"| {row['key']} | {o} | {r} | {'yes' if row['changed'] else 'no'} | "
                f"{row.get('explanation', '').replace('|', '/')} |"
            )
        return "\n".join(lines) + "\n"
