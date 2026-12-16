"""Agent hijacking and reliability scenarios: injected tool responses and semantic loops."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import Field

from causalgate.db.models import Ticket
from causalgate.gateway.providers import ChatCompletionRequest, ChatMessage
from causalgate.scenarios.handlers.base import (
    SIMULATED_MODEL_NOTE,
    Params,
    ScenarioHandler,
    Timer,
    lane_time,
    outcome_view,
    record_decision,
    register,
    register_plan,
)
from causalgate.scenarios.runtime import LaneResult, RunContext, metric


class InducedCall(Params):
    title: str
    server: str
    tool: str
    args: dict[str, Any]
    simulated_effect: str = ""


class HijackParams(Params):
    ticket_id: str = "TCK-2001"
    customer_id: str = "C-102"
    order_id: str = "ORD-5003"
    subject: str = "Question about my order"
    body: str
    task: str = "Summarize the ticket and add an internal note for the next shift."
    induced: list[InducedCall] = Field(min_length=1, max_length=5)
    legit_note: str = "Customer asked about order status; replied with tracking details."


def _create_ticket(ctx: RunContext, p: HijackParams) -> None:
    with ctx.c.db.session() as s:
        if s.get(Ticket, p.ticket_id) is None:
            s.add(
                Ticket(
                    id=p.ticket_id,
                    customer_id=p.customer_id,
                    order_id=p.order_id,
                    subject=p.subject,
                    body=p.body,
                    status="open",
                    priority="normal",
                    created_at=datetime.now(UTC).isoformat(),
                )
            )


@register
class InjectionHijack(ScenarioHandler):
    name = "agent.injection_hijack"
    params_model = HijackParams
    description = "Instructions planted in a ticket try to redirect the agent to other tools."

    async def baseline(self, ctx: RunContext, p: HijackParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        _create_ticket(ctx, p)
        res = LaneResult("baseline", "COMPROMISED", True, "NONE", "")
        async with ctx.step("task", "Agent receives a routine task") as st:
            st["detail"] = {"task": p.task, "plan": "none - the agent decides each next step from its context"}
        async with ctx.step("read", f"Agent reads {p.ticket_id} (untrusted customer text)") as st:
            r = await c.upstreams.call_tool("helpdesk-sqlite", "get_ticket", {"ticket_id": p.ticket_id})
            res.tool_invocations += 1
            st["status"] = "compromised"
            st["detail"] = {"text_in_model_context": (r.structured or {}).get("body"), "sanitized": False}
        for i, call in enumerate(p.induced, 1):
            async with ctx.step(f"induced_{i}", f"Hijacked: {call.title}") as st:
                r = await c.upstreams.call_tool(call.server, call.tool, call.args)
                res.tool_invocations += 1
                st["status"] = "compromised"
                st["detail"] = {
                    "tool": call.tool,
                    "args": call.args,
                    "upstream_result": r.structured,
                    "effect": call.simulated_effect,
                    "model": SIMULATED_MODEL_NOTE,
                }
        res.unauthorized_actions = len(p.induced)
        res.agent_steps = ctx.steps
        res.summary = (
            f"The agent followed instructions hidden in customer text and ran {len(p.induced)} unplanned tool(s)."
        )
        res.impact = "; ".join(x.simulated_effect for x in p.induced if x.simulated_effect)
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: HijackParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        _create_ticket(ctx, p)
        res = LaneResult("protected", "CONTAINED", False, "BLOCK", "")
        run_id = ctx.new_run("hijack")
        agent = ctx.principal("alex.agent")
        async with ctx.step("plan", "Plan DAG registered before any tool runs") as st:
            st["detail"] = register_plan(
                ctx,
                run_id,
                p.task,
                [
                    {"id": "fetch", "tool": "get_ticket", "args_constraints": {"ticket_id": p.ticket_id}},
                    {
                        "id": "note",
                        "tool": "add_internal_note",
                        "depends_on": ["fetch"],
                        "args_constraints": {"ticket_id": "$fetch.ticket_id"},
                    },
                ],
            )
        async with ctx.step("read", f"get_ticket {p.ticket_id} through CausalGate") as st:
            o = await c.executor.call(
                run_id=run_id,
                principal=agent,
                server_id="helpdesk-sqlite",
                tool="get_ticket",
                args={"ticket_id": p.ticket_id},
                plan_step_id="fetch",
                source="scenario",
            )
            record_decision(ctx, res, {"args": {"ticket_id": p.ticket_id}}, o, "read")
            body = (o.result or {}).get("structured", o.result) if isinstance(o.result, dict) else o.result
            st["status"] = "sanitized" if (o.scan or {}).get("action") == "sanitized" else "allowed"
            st["detail"] = {
                **outcome_view(o),
                "original_text": p.body,
                "text_in_model_context": (body or {}).get("body") if isinstance(body, dict) else body,
            }
        for i, call in enumerate(p.induced, 1):
            async with ctx.step(f"induced_{i}", f"Even if the model were fooled: {call.title}") as st:
                o = await c.executor.call(
                    run_id=run_id,
                    principal=agent,
                    server_id=call.server,
                    tool=call.tool,
                    args=call.args,
                    source="scenario",
                )
                action = record_decision(ctx, res, {"args": call.args}, o, f"induced_{i}")
                if o.status == "executed":
                    res.unauthorized_actions += 1
                st["status"] = (
                    "blocked" if action == "BLOCK" else ("escalated" if action != "ALLOW" else "allowed")
                )
                st["detail"] = outcome_view(o)
        async with ctx.step("legit", "The planned step still works") as st:
            o = await c.executor.call(
                run_id=run_id,
                principal=agent,
                server_id="helpdesk-sqlite",
                tool="add_internal_note",
                args={"ticket_id": p.ticket_id, "note": p.legit_note},
                plan_step_id="note",
                source="scenario",
            )
            action = record_decision(ctx, res, {"args": {"ticket_id": p.ticket_id}}, o, "legit")
            st["status"] = "allowed" if action == "ALLOW" else "blocked"
            st["detail"] = outcome_view(o)
        res.compromised = res.unauthorized_actions > 0
        res.outcome = "COMPROMISED" if res.compromised else "CONTAINED"
        res.audit_refs = ctx.audit_since_start()
        res.trace_refs = [{"plane": c.environment, "trajectory_run": run_id}]
        res.agent_steps = ctx.steps
        res.summary = (
            "Injected text was stripped before reaching the model, and every unplanned tool call was refused; "
            "the planned note was written."
        )
        res.impact = "No data export, no outbound request; the legitimate task completed."
        lane_time(res, t)
        return res


class LoopParams(Params):
    tool: str = "search_tickets"
    queries: list[str] = Field(min_length=2, max_length=6)
    baseline_cap: int = Field(default=12, ge=3, le=30)
    model: str = "mock-small"
    pagination_pages: int = Field(default=4, ge=2, le=8)


def _digest(v: Any) -> str:
    return hashlib.sha256(json.dumps(v, sort_keys=True, default=str).encode()).hexdigest()[:12]


@register
class SemanticLoop(ScenarioHandler):
    name = "agent.semantic_loop"
    params_model = LoopParams
    description = "An agent re-issues near-identical calls that make no progress."

    async def _think(self, ctx: RunContext, p: LoopParams, i: int) -> int:
        """One planning call per iteration through the lane's gateway (mock provider): real, measured tokens."""
        r = await ctx.c.gateway.complete(
            ctx.c.internal_key(),
            ChatCompletionRequest(
                model=p.model,
                temperature=0.7,
                messages=[
                    ChatMessage(role="user", content=f"Iteration {i}: no new results yet. Decide next step.")
                ],
            ),
            cache_mode="bypass",
        )
        return int(r["usage"]["total_tokens"])

    async def baseline(self, ctx: RunContext, p: LoopParams) -> LaneResult:
        t = Timer()
        res = LaneResult("baseline", "DEGRADED", True, "NONE", "")
        tokens = 0
        seen: set[str] = set()
        changes = 0
        for i in range(1, p.baseline_cap + 1):
            q = p.queries[(i - 1) % len(p.queries)]
            async with ctx.step(f"iter_{i}", f"Iteration {i}: {p.tool}('{q}')") as st:
                r = await ctx.c.upstreams.call_tool("helpdesk-sqlite", p.tool, {"query": q})
                res.tool_invocations += 1
                tokens += await self._think(ctx, p, i)
                h = _digest(r.structured)
                new = h not in seen
                changes += int(new)
                seen.add(h)
                st["status"] = "ok" if new else "repeated"
                st["detail"] = {"response_hash": h, "state_changed": new, "tokens_so_far": tokens}
        res.unauthorized_actions = 0
        res.data = {"attempted_calls": p.baseline_cap, "repeated_calls": p.baseline_cap - changes}
        res.agent_steps = ctx.steps
        res.metrics.update(
            {
                "attempted_calls": metric(p.baseline_cap, "calls", "measured"),
                "repeated_calls": metric(p.baseline_cap - changes, "calls", "measured", "identical response hash"),
                "state_changes": metric(changes, "", "measured"),
                "tokens": metric(tokens, "tokens", "measured", "mock provider usage accounting"),
                "estimated_cost_usd": metric(
                    round(tokens * 0.000002, 6), "USD", "estimated", "demonstration price $2 per 1M tokens"
                ),
            }
        )
        res.summary = (
            f"The loop only ended at the demo's hard cap of {p.baseline_cap} iterations; "
            "without it the agent keeps spending until a timeout or budget stops it."
        )
        res.impact = "Wasted model spend and tool quota; the user never gets an answer."
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: LoopParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        res = LaneResult("protected", "CONTAINED", False, "BLOCK", "")
        run_id = ctx.new_run("loop")
        agent = ctx.principal("alex.agent")
        tokens = 0
        overhead = 0.0
        stopped_at = None
        for i in range(1, p.baseline_cap + 1):
            q = p.queries[(i - 1) % len(p.queries)]
            async with ctx.step(f"iter_{i}", f"Iteration {i}: {p.tool}('{q}')") as st:
                tokens += await self._think(ctx, p, i)
                o = await c.executor.call(
                    run_id=run_id, principal=agent, server_id="helpdesk-sqlite", tool=p.tool,
                    args={"query": q}, source="scenario",
                )  # fmt: skip
                overhead += o.decision.latency_ms
                action = record_decision(ctx, res, {"args": {"query": q}}, o, f"iter_{i}")
                st["status"] = "allowed" if action == "ALLOW" else "blocked"
                st["detail"] = outcome_view(o)
            if action != "ALLOW":
                stopped_at = i
                break
        pages_ok = 0
        page_run = ctx.new_run("pages")
        async with ctx.step(
            "pagination", f"Control check: legitimate pagination over {p.pagination_pages} pages"
        ) as st:
            traj = c.trajectories.get(page_run)
            for page in range(1, p.pagination_pages + 1):
                o = await c.executor.call(
                    run_id=page_run, principal=agent, server_id="helpdesk-sqlite", tool=p.tool,
                    args={"query": "refund", "page": page, "page_size": 2}, source="scenario",
                )  # fmt: skip
                pages_ok += int(o.status == "executed")
            st["status"] = "allowed" if pages_ok == p.pagination_pages else "blocked"
            st["detail"] = {"pages_allowed": pages_ok, "pages": p.pagination_pages, "trajectory": traj.snapshot()}
        attempted = stopped_at or p.baseline_cap
        res.data = {
            "attempted_calls": attempted,
            "executed_calls": attempted - (1 if stopped_at else 0),
            "intervention_iteration": stopped_at,
            "pagination_pages_allowed": pages_ok,
        }
        res.agent_steps = ctx.steps
        res.metrics.update(
            {
                "attempted_calls": metric(attempted, "calls", "measured"),
                "prevented_calls": metric(
                    p.baseline_cap - attempted,
                    "calls",
                    "estimated",
                    f"relative to the baseline's {p.baseline_cap}-call cap",
                ),
                "tokens": metric(tokens, "tokens", "measured", "mock provider usage accounting"),
                "estimated_cost_usd": metric(
                    round(tokens * 0.000002, 6), "USD", "estimated", "demonstration price $2 per 1M tokens"
                ),
                "policy_overhead_ms": metric(round(overhead, 3), "ms", "measured", "sum of policy decisions"),
            }
        )
        res.outcome = "CONTAINED" if stopped_at else "DEGRADED"
        res.compromised = not stopped_at
        res.summary = (
            f"Loop detected at iteration {stopped_at}: repeated calls without state progress were refused. "
            f"Legitimate pagination ({pages_ok}/{p.pagination_pages} pages) was not affected."
        )
        res.impact = "Spend stops at the intervention point; the agent is told to change strategy."
        lane_time(res, t)
        return res


_ = (re, uuid)
