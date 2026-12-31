"""The single secure tool-execution path shared by the MCP gateway, ResolveOps and replay.

evaluate (engine + trajectory) -> approval gate -> execute (live MCP upstream or recorded cassette) ->
scan response (injection sanitisation, PII/secret redaction) -> update trajectory -> trace + cassette + event.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from causalgate.mcp_gate.engine import ALLOW, BLOCK, REQUIRE_APPROVAL, Decision, ToolCallContext
from causalgate.mcp_gate.upstream import UpstreamResult

if TYPE_CHECKING:
    from causalgate.auth import Principal
    from causalgate.container import Container


class ToolBackend(Protocol):
    async def call(
        self, server_id: str, tool: str, args: dict[str, Any], input_hash: str
    ) -> UpstreamResult | None: ...


class LiveBackend:
    def __init__(self, container: Container):
        self.c = container

    async def call(
        self, server_id: str, tool: str, args: dict[str, Any], input_hash: str
    ) -> UpstreamResult | None:
        return await self.c.upstreams.call_tool(server_id, tool, args)


class CassetteMiss(Exception):
    pass


@dataclass
class CassetteBackend:
    """Replays recorded tool responses. Never touches the network or the ticketing backends."""

    entries: list[dict[str, Any]]
    used: set[int] = field(default_factory=set)
    misses: list[dict[str, Any]] = field(default_factory=list)

    async def call(
        self, server_id: str, tool: str, args: dict[str, Any], input_hash: str
    ) -> UpstreamResult | None:
        for i, e in enumerate(self.entries):
            if i in self.used or e["kind"] != "tool" or e["name"] != tool:
                continue
            if e["input_hash"] == input_hash:
                self.used.add(i)
                r = e["response"]
                return UpstreamResult(
                    structured=r.get("structured"), text=r.get("text", ""), is_error=e["is_error"]
                )
        self.misses.append({"tool": tool, "input_hash": input_hash[:16]})
        return None


@dataclass
class ToolOutcome:
    status: str  # executed | blocked | awaiting_approval | upstream_error | cassette_miss
    decision: Decision
    step_id: str
    result: Any = None  # sanitized + redacted payload: safe for model context and persistence
    raw: Any = None  # structured upstream result for deterministic workflow logic (memory only)
    scan: dict[str, Any] | None = None
    approval_id: str | None = None
    approved_by: str | None = None
    latency_ms: float = 0.0

    def summary(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "decision": self.decision.as_dict(),
            "step_id": self.step_id,
            "approval_id": self.approval_id,
            "approved_by": self.approved_by,
            "result": self.result,
            "scan": {k: v for k, v in (self.scan or {}).items() if k != "payload"} or None,
            "latency_ms": round(self.latency_ms, 3),
        }


class SecureToolExecutor:
    def __init__(self, container: Container):
        self.c = container
        self.live = LiveBackend(container)

    async def call(
        self,
        *,
        run_id: str,
        principal: Principal,
        server_id: str,
        tool: str,
        args: dict[str, Any],
        plan_step_id: str | None = None,
        approval_id: str | None = None,
        parent_step_id: str | None = None,
        backend: ToolBackend | None = None,
        policy: tuple[int, dict[str, Any]] | None = None,
        source: str = "agent",
        record: bool = True,
    ) -> ToolOutcome:
        t0 = time.perf_counter()
        backend = backend or self.live
        if backend is self.live:
            await self.c.mcp_registry.ensure_fresh(server_id)
        traj = self.c.trajectories.get(run_id)
        pol = policy or self.c.tool_policy()
        ctx = ToolCallContext(
            tool_name=tool,
            arguments=args,
            server_id=server_id,
            principal_id=principal.id,
            principal_role=principal.role,
            run_id=run_id,
            plan_step_id=plan_step_id,
            trajectory=traj,
        )
        decision = self.c.engine.evaluate(ctx, policy=pol)
        # Governed traffic (a real call, not an offline cassette replay): the acting principal's autonomy budget can
        # tighten the decision before human approval; the journal, receipt and budget charge follow the final one.
        governed = (
            self.c.assurance.govern(ctx, decision, pol)
            if record and not isinstance(backend, CassetteBackend)
            else None
        )
        tool_cfg = (pol[1].get("tools") or {}).get(tool) or {}
        approved_by = None
        if decision.action == REQUIRE_APPROVAL and approval_id:
            ok, who = self.c.approvals.consume(approval_id, tool, args, run_id)
            if ok:
                approved_by = who
                decision.reasons.append(
                    {
                        "code": "HUMAN_APPROVED",
                        "detector": "approval",
                        "severity": "info",
                        "detail": f"approved by {who} ({approval_id})",
                    }
                )
                decision.action = ALLOW
            else:
                decision.reasons.append(
                    {"code": "APPROVAL_INVALID", "detector": "approval", "severity": "high", "detail": who}
                )
                decision.action = BLOCK
        if governed is not None:
            self.c.assurance.record(ctx, decision, pol, governed, source)
        self.c.metrics.observe("policy.decision", decision.latency_ms)
        self.c.metrics.inc(f"decisions.{decision.action}")
        self.c.events.submit(
            source=source,
            run_id=run_id,
            tool_name=tool,
            decision=decision.action,
            reasons=decision.reasons,
            latency_ms=decision.latency_ms,
            principal=principal.id,
            policy_version=decision.policy_version,
        )

        if decision.action == REQUIRE_APPROVAL:
            reason = "; ".join(r.get("detail", r["code"]) for r in decision.reasons) or "policy requires approval"
            aid: str | None = None
            if not isinstance(backend, CassetteBackend):  # offline replays never open real approval requests
                aid = self.c.approvals.create(
                    run_id=run_id,
                    tool=tool,
                    args=args,
                    reason=reason,
                    risk=decision.risk if decision.risk in ("amber", "red") else "amber",
                    requested_by=principal.id,
                )
            step_id = self._step(
                record,
                run_id,
                tool,
                args,
                None,
                decision,
                plan_step_id,
                parent_step_id,
                t0,
                extra={"approval_id": aid},
            )
            return ToolOutcome(
                "awaiting_approval",
                decision,
                step_id,
                approval_id=aid,
                latency_ms=(time.perf_counter() - t0) * 1000,
            )
        if decision.action == BLOCK:
            step_id = self._step(record, run_id, tool, args, None, decision, plan_step_id, parent_step_id, t0)
            return ToolOutcome("blocked", decision, step_id, latency_ms=(time.perf_counter() - t0) * 1000)

        input_hash = self.c.recorder.input_hash(args)
        try:
            up = await backend.call(server_id, tool, args, input_hash)
        except Exception as e:  # upstream transport failure
            traj.record(tool, args, None, ok=False, step_id=plan_step_id)
            step_id = self._step(
                record,
                run_id,
                tool,
                args,
                None,
                decision,
                plan_step_id,
                parent_step_id,
                t0,
                error=f"{type(e).__name__}: {str(e)[:200]}",
            )
            return ToolOutcome("upstream_error", decision, step_id, latency_ms=(time.perf_counter() - t0) * 1000)
        if up is None:
            step_id = self._step(
                record,
                run_id,
                tool,
                args,
                None,
                decision,
                plan_step_id,
                parent_step_id,
                t0,
                error="CASSETTE_MISS: no recorded response for this call",
            )
            return ToolOutcome("cassette_miss", decision, step_id, latency_ms=(time.perf_counter() - t0) * 1000)

        scan = self.c.engine.scan_response(up.as_payload(), policy=pol)
        if scan["injection_detected"]:
            self.c.events.submit(
                source="response_scan",
                run_id=run_id,
                tool_name=tool,
                decision="SANITIZED",
                reasons=[
                    {
                        "code": "INDIRECT_PROMPT_INJECTION",
                        "detail": f"score={scan['injection_score']}",
                        "rules": scan["rules"],
                    }
                ],
                principal=principal.id,
                policy_version=decision.policy_version,
            )
            self.c.metrics.inc("responses.sanitized")
        traj.record(
            tool,
            args,
            up.structured,
            ok=not up.is_error,
            step_id=plan_step_id,
            amount_field=tool_cfg.get("amount_field"),
        )
        step_id = self._step(
            record,
            run_id,
            tool,
            args,
            scan["payload"],
            decision,
            plan_step_id,
            parent_step_id,
            t0,
            error="upstream returned an error result" if up.is_error else None,
            extra={"response_scan": {k: v for k, v in scan.items() if k != "payload"}, "approved_by": approved_by},
        )
        if record:
            self.c.recorder.cassette(run_id, step_id, "tool", tool, args, up.as_payload(), is_error=up.is_error)
        return ToolOutcome(
            "upstream_error" if up.is_error else "executed",
            decision,
            step_id,
            result=scan["payload"],
            raw=up.structured,
            scan=scan,
            approved_by=approved_by,
            latency_ms=(time.perf_counter() - t0) * 1000,
        )

    def _step(
        self,
        record: bool,
        run_id: str,
        tool: str,
        args: dict[str, Any],
        output: Any,
        decision: Decision,
        plan_step_id: str | None,
        parent_step_id: str | None,
        t0: float,
        error: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> str:
        if not record:
            return "unrecorded"
        out = {"result": output} if output is not None else {}
        if extra:
            out.update({k: v for k, v in extra.items() if v is not None})
        return self.c.recorder.step(
            run_id,
            "tool",
            tool,
            input_payload=args,
            output=out,
            decision=decision.action,
            reasons=decision.reasons,
            latency_ms=(time.perf_counter() - t0) * 1000,
            error=error,
            plan_step_id=plan_step_id,
            parent_step_id=parent_step_id,
            policy_version=decision.policy_version,
            model_meta={
                "server_id": decision.server_id,
                "risk": decision.risk,
                "stages": decision.stages,
                "policy_latency_ms": round(decision.latency_ms, 4),
            },
        )
