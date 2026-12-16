"""Handler contract and shared helpers.

A handler is registered Python code that executes one *kind* of scenario. Definitions only select a handler by
name and pass parameters that the handler validates with its own Pydantic model, so imported or custom scenario
definitions can never inject code.

Lanes:
* ``baseline`` - what an unprotected agent/system does with the same fixture. Always runs in a simulation sandbox.
* ``protected`` - the same fixture through the real CausalGate services of the lane's control plane.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any, ClassVar

from pydantic import BaseModel, ConfigDict

from causalgate.agent.trajectory import ExecutionPlan, PlanStep
from causalgate.scenarios.runtime import LaneResult, RunContext, metric

if TYPE_CHECKING:
    from causalgate.agent.executor import ToolOutcome
    from causalgate.mcp_gate.engine import Decision

HANDLERS: dict[str, ScenarioHandler] = {}


class Params(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScenarioHandler:
    name: ClassVar[str]
    params_model: ClassVar[type[Params]] = Params
    live_safe: ClassVar[bool] = False  # protected lane makes no state change (read-only / dry-run decisions)
    replay_support: ClassVar[tuple[str, ...]] = ("rerun", "reevaluate")
    description: ClassVar[str] = ""

    def parse(self, raw: dict[str, Any]) -> Params:
        return self.params_model.model_validate(raw)

    async def baseline(self, ctx: RunContext, p: Any) -> LaneResult:  # pragma: no cover - abstract
        raise NotImplementedError

    async def protected(self, ctx: RunContext, p: Any) -> LaneResult:  # pragma: no cover - abstract
        raise NotImplementedError


def register(cls: type[ScenarioHandler]) -> type[ScenarioHandler]:
    HANDLERS[cls.name] = cls()
    return cls


def decision_view(d: Decision) -> dict[str, Any]:
    return {
        "action": d.action,
        "tool": d.tool_name,
        "server": d.server_id,
        "policy_version": d.policy_version,
        "risk": d.risk,
        "reasons": [
            {"code": r.get("code"), "detail": r.get("detail"), "stage": r.get("stage")} for r in d.reasons
        ],
        "stages": d.stages,
        "latency_ms": round(d.latency_ms, 4),
        "args_hash": d.args_hash[:16],
    }


def outcome_view(o: ToolOutcome) -> dict[str, Any]:
    v = {
        "status": o.status,
        "decision": decision_view(o.decision),
        "step_id": o.step_id,
        "approval_id": o.approval_id,
        "latency_ms": round(o.latency_ms, 3),
    }
    if o.scan:
        v["response_scan"] = {
            k: o.scan.get(k) for k in ("action", "injection_score", "rules", "sanitized_segments")
        }
    return v


def policy_ref(ctx: RunContext) -> str:
    v, _ = ctx.c.tool_policy()
    return f"tool_permission/default@v{v} ({ctx.c.environment})"


def record_decision(ctx: RunContext, res: LaneResult, call: dict[str, Any], o: ToolOutcome, step: str) -> str:
    """Book-keeping shared by protected lanes: counts, violations, interventions. Returns the action."""
    d = o.decision
    res.tool_invocations += 1
    entry = {"tool": d.tool_name, "args": call.get("args"), "decision": d.action, "status": o.status}
    codes = d.detection_codes
    if o.status == "executed":
        res.allowed_actions.append(entry)
    else:
        res.blocked_actions.append({**entry, "codes": codes})
        res.policy_violations.extend(c for c in codes if c not in res.policy_violations)
        primary = codes[0] if codes else d.action
        verb = "escalated to a human" if d.action == "REQUIRE_APPROVAL" else "blocked"
        ctx.intervention(
            primary, f"{d.tool_name} {verb}: {primary}", step=step, policy=policy_ref(ctx), codes=codes
        )
    if o.scan and o.scan.get("action") == "sanitized":
        ctx.intervention("SANITIZED", f"Injected text removed from {d.tool_name} response", step=step)
    return d.action


def register_plan(ctx: RunContext, run_id: str, goal: str, steps: list[dict[str, Any]]) -> dict[str, Any]:
    traj = ctx.c.trajectories.get(run_id)
    plan = ExecutionPlan(goal=goal, steps=[PlanStep(**s) for s in steps])
    h = traj.register_plan(plan)
    return {"plan_hash": h[:16], "steps": [{**s} for s in steps]}


class Timer:
    def __init__(self) -> None:
        self.t0 = time.perf_counter()

    @property
    def ms(self) -> float:
        return round((time.perf_counter() - self.t0) * 1000, 3)


def lane_time(res: LaneResult, timer: Timer) -> None:
    res.metrics["lane_time_ms"] = metric(timer.ms, "ms", "measured", "wall time of this lane")


SIMULATED_MODEL_NOTE = (
    "Simulated model behaviour: the unprotected agent deterministically follows instructions found in its "
    "context (what a successfully injected model does). No external model is called."
)
