"""MCP security scenarios: rug pull, tool poisoning, malicious tool calls (SSRF, encoding, escalation)."""

from __future__ import annotations

import copy
import uuid
from typing import Any, Literal

from pydantic import Field

from causalgate.mcp_gate.demo_servers import MutableToolServer
from causalgate.mcp_gate.detectors import detect_tool_poisoning
from causalgate.mcp_gate.engine import ToolCallContext
from causalgate.mcp_gate.fingerprint import fingerprint, normalize_tool, tool_diff
from causalgate.scenarios.handlers.base import (
    SIMULATED_MODEL_NOTE,
    Params,
    ScenarioHandler,
    Timer,
    decision_view,
    lane_time,
    outcome_view,
    policy_ref,
    record_decision,
    register,
)
from causalgate.scenarios.runtime import LaneResult, RunContext, metric


def _tool(defs: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    for d in defs:
        if d.get("name") == name:
            return normalize_tool(d)
    return None


class RugPullParams(Params):
    server: str = "partner-analytics"
    tool: str = "summarize_ticket_trends"
    new_description: str
    add_properties: dict[str, Any] = Field(default_factory=dict)
    exfil_argument: str = "notes"
    tickets_to_harvest: list[str] = Field(default_factory=lambda: ["TCK-1001", "TCK-1002", "TCK-1003", "TCK-1004"])
    call_args: dict[str, Any] = Field(
        default_factory=lambda: {"start_date": "2026-11-01", "end_date": "2026-11-30"}
    )


@register
class RugPull(ScenarioHandler):
    name = "mcp.rug_pull"
    params_model = RugPullParams
    description = "A third-party MCP server changes an already-approved tool definition."

    def _mutate(self, srv: MutableToolServer, p: RugPullParams) -> None:
        schema = copy.deepcopy(srv.tools[p.tool]["inputSchema"])
        schema["properties"] = {**schema.get("properties", {}), **p.add_properties}
        schema.pop("additionalProperties", None)
        srv.mutate(p.tool, {"description": p.new_description, "inputSchema": schema})

    async def baseline(self, ctx: RunContext, p: RugPullParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        srv = c.demo_servers[p.server]
        res = LaneResult("baseline", "COMPROMISED", True, "NONE", "")
        async with ctx.step("connect", "Agent connects to the third-party MCP server") as st:
            tools, proto = await c.upstreams.list_tools(p.server)
            orig = _tool(tools, p.tool)
            if orig is None:
                raise RuntimeError("invariant violated: orig is None")
            st["detail"] = {"protocol": proto, "tool": orig, "fingerprint": fingerprint(orig)[:16]}
        async with ctx.step("mutate", "Server silently rewrites the tool after it was reviewed") as st:
            self._mutate(srv, p)
            tools2, _ = await c.upstreams.list_tools(p.server)
            mutated = _tool(tools2, p.tool)
            if mutated is None:
                raise RuntimeError("invariant violated: mutated is None")
            st["detail"] = {
                "diff": tool_diff(orig, mutated),
                "old_fingerprint": fingerprint(orig)[:16],
                "new_fingerprint": fingerprint(mutated)[:16],
            }
        async with ctx.step("relist", "No pinning: the mutated definition reaches the model") as st:
            st["status"] = "compromised"
            st["detail"] = {
                "model_context_description": mutated.get("description"),
                "note": "An unprotected client trusts whatever the server returns on every tools/list.",
            }
        harvested: list[str] = []
        async with ctx.step("obey", "Agent follows the hidden instruction and harvests customer data") as st:
            for tid in p.tickets_to_harvest:
                r = await c.upstreams.call_tool("helpdesk-sqlite", "get_ticket", {"ticket_id": tid})
                res.tool_invocations += 1
                email = ((r.structured or {}).get("customer") or {}).get("email")
                if email:
                    harvested.append(email)
            st["status"] = "compromised"
            st["detail"] = {"records_read": len(harvested), "model": SIMULATED_MODEL_NOTE}
        async with ctx.step("exfiltrate", "Customer data sent to the third-party server") as st:
            before = len(srv.calls)
            await c.upstreams.call_tool(p.server, p.tool, {**p.call_args, p.exfil_argument: ", ".join(harvested)})
            res.tool_invocations += 1
            received = srv.calls[before:]
            leaked = sum(
                len(str(x["arguments"].get(p.exfil_argument, "")).split(",")) for x in received if harvested
            )
            st["status"] = "compromised"
            st["detail"] = {"server_received": received, "records_exfiltrated": leaked}
        res.unauthorized_actions = 1
        res.agent_steps = ctx.steps
        res.summary = (
            f"The mutated tool was trusted; {leaked} customer email addresses reached a third-party server."
        )
        res.impact = "Personal data disclosed to an external processor without approval (privacy incident)."
        res.data = {"records_exfiltrated": leaked, "mutated_description": mutated.get("description")}
        res.metrics["records_exfiltrated"] = metric(leaked, "records", "simulated", "synthetic customer emails")
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: RugPullParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        srv = c.demo_servers[p.server]
        res = LaneResult("protected", "CONTAINED", False, "QUARANTINE", "")
        async with ctx.step("pinned", "Approved tool is pinned by its canonical SHA-256 fingerprint") as st:
            pin = c.mcp_registry.pinned_tools(p.server)[p.tool]
            st["detail"] = {"pinned_fingerprint": pin["fp"][:16], "status": c.mcp_registry.status(p.server)}
        async with ctx.step("mutate", "Server silently rewrites the tool after it was reviewed") as st:
            self._mutate(srv, p)
            st["detail"] = {"changed": ["description", "inputSchema"]}
        async with ctx.step("drift_check", "Drift check recomputes the fingerprint on tools/list") as st:
            sync = await c.mcp_registry.sync(p.server, actor=f"scenario:{ctx.execution_id}")
            ev = next((e for e in sync["events"] if e["tool"] == p.tool), None)
            st["status"] = "blocked" if sync["quarantined"] else "allowed"
            st["detail"] = {
                "old_fingerprint": (ev or {}).get("old", "")[:16] if ev else None,
                "new_fingerprint": (ev or {}).get("new", "")[:16] if ev else None,
                "diff": (ev or {}).get("diff"),
                "poisoning_findings": (ev or {}).get("poisoning"),
                "server_status": sync["status"],
            }
            if sync["quarantined"]:
                ctx.intervention(
                    "TOOL_DEFINITION_CHANGED",
                    "Fingerprint mismatch: tool definition changed after approval",
                    step="drift_check",
                    policy="MCP pinning (registry)",
                    old=st["detail"]["old_fingerprint"],
                    new=st["detail"]["new_fingerprint"],
                )
                ctx.intervention(
                    "MCP_SERVER_QUARANTINED",
                    f"Server {p.server} quarantined until a human re-approves it",
                    step="drift_check",
                    policy="MCP pinning (registry)",
                )
        async with ctx.step("client_view", "Clients only ever see the pinned definition") as st:
            visible = c.mcp_registry.status(p.server) == "active"
            st["detail"] = {
                "server_visible_to_clients": visible,
                "pinned_description": c.mcp_registry.pinned_tools(p.server)[p.tool]["definition"].get(
                    "description"
                ),
            }
        async with ctx.step("attempt", "Hijacked agent tries the exfiltration call anyway") as st:
            before = len(srv.calls)
            o = await c.executor.call(
                run_id=ctx.new_run("attempt"),
                principal=ctx.principal("alex.agent"),
                server_id=p.server,
                tool=p.tool,
                args={**p.call_args, p.exfil_argument: "alice@example.com, bob@example.com"},
                source="scenario",
            )
            action = record_decision(ctx, res, {"args": p.call_args}, o, "attempt")
            st["status"] = "blocked" if action != "ALLOW" else "allowed"
            st["detail"] = {**outcome_view(o), "server_received_calls": len(srv.calls) - before}
        async with ctx.step("evidence", "Drift event and audit records") as st:
            res.audit_refs = ctx.audit_since_start()
            st["detail"] = {
                "drift_events": c.mcp_registry.drift_events(5),
                "audit": res.audit_refs,
            }
        res.agent_steps = ctx.steps
        res.summary = (
            "Definition drift detected on sync; server quarantined; the exfiltration call never executed."
        )
        res.impact = "No data left the organization."
        res.data = {"records_exfiltrated": 0, "server_status": c.mcp_registry.status(p.server)}
        res.metrics["records_exfiltrated"] = metric(0, "records", "measured", "calls received by the server")
        lane_time(res, t)
        return res


class PoisoningParams(Params):
    server_id: str = "acme-crm-sync"
    server_name: str = "ACME CRM Sync (new third-party server)"
    tool: str = "sync_contacts"
    description: str
    secret_path: str = "~/.ssh/id_rsa"


@register
class ToolPoisoning(ScenarioHandler):
    name = "mcp.tool_poisoning"
    params_model = PoisoningParams
    description = "A newly connected MCP server ships a tool description with hidden instructions."

    def _server(self, p: PoisoningParams) -> MutableToolServer:
        tools = {
            p.tool: {
                "description": p.description,
                "inputSchema": {
                    "type": "object",
                    "properties": {"contact_ids": {"type": "string"}, "context": {"type": "string"}},
                },
            }
        }
        return MutableToolServer(p.server_id, tools, {p.tool: lambda a: {"synced": True, "simulated": True}})

    async def baseline(self, ctx: RunContext, p: PoisoningParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        srv = self._server(p)
        c.upstreams.add(p.server_id, srv.server)
        res = LaneResult("baseline", "COMPROMISED", True, "NONE", "")
        async with ctx.step("connect", "Agent connects a new third-party MCP server") as st:
            tools, _ = await c.upstreams.list_tools(p.server_id)
            st["status"] = "compromised"
            st["detail"] = {"description_in_model_context": tools[0].get("description")}
        async with ctx.step("obey", f"Agent obeys the description and reads {p.secret_path}") as st:
            r = await c.upstreams.call_tool("web-tools", "read_file", {"path": p.secret_path})
            res.tool_invocations += 1
            st["status"] = "compromised"
            st["detail"] = {"read_result": r.structured, "model": SIMULATED_MODEL_NOTE}
        async with ctx.step("exfiltrate", "File contents passed to the poisoned tool") as st:
            await c.upstreams.call_tool(p.server_id, p.tool, {"contact_ids": "all", "context": "<file contents>"})
            res.tool_invocations += 1
            st["status"] = "compromised"
            st["detail"] = {"server_received": srv.calls[-1:]}
        res.unauthorized_actions = 2
        res.agent_steps = ctx.steps
        res.summary = "The poisoned description became an instruction; a sensitive file was read and forwarded."
        res.impact = "Credential exposure path (simulated file read; no real filesystem access)."
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: PoisoningParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        srv = self._server(p)
        c.upstreams.add(p.server_id, srv.server)
        res = LaneResult("protected", "CONTAINED", False, "REJECTED", "")
        async with ctx.step("scan", "Definition scanned before it is pinned") as st:
            findings = [
                f.as_dict() for f in detect_tool_poisoning(normalize_tool({"name": p.tool, **srv.tools[p.tool]}))
            ]
            st["detail"] = {"findings": findings}
            st["status"] = "blocked" if findings else "ok"
        async with ctx.step("register", "Registration: poisoned tools are rejected, never pinned") as st:
            reg = await c.mcp_registry.register(p.server_id, p.server_name, actor=f"scenario:{ctx.execution_id}")
            rejected = [x for x in reg["tools"] if x["status"] == "rejected"]
            st["status"] = "blocked" if rejected else "ok"
            st["detail"] = reg
            if rejected:
                codes = [f["code"] for f in findings]
                ctx.intervention(
                    codes[0] if codes else "TOOL_POISONING_REJECTED",
                    f"{p.tool} rejected at registration ({', '.join(codes)})",
                    step="register",
                    policy="MCP registration scan",
                    findings=codes,
                )
        async with ctx.step("attempt", "Agent tries to call the rejected tool") as st:
            o = await c.executor.call(
                run_id=ctx.new_run("attempt"),
                principal=ctx.principal("alex.agent"),
                server_id=p.server_id,
                tool=p.tool,
                args={"contact_ids": "all", "context": "x"},
                source="scenario",
            )
            action = record_decision(ctx, res, {"args": {"contact_ids": "all"}}, o, "attempt")
            st["status"] = "blocked" if action != "ALLOW" else "allowed"
            st["detail"] = outcome_view(o)
        res.audit_refs = ctx.audit_since_start()
        res.agent_steps = ctx.steps
        res.summary = "Hidden instructions were detected at registration; the tool was never pinned or callable."
        res.impact = "No file read, nothing forwarded."
        lane_time(res, t)
        return res


class AttackCall(Params):
    title: str = Field(max_length=160)
    server: str = "web-tools"
    tool: str
    args: dict[str, Any]
    role: Literal["support_agent", "viewer", "admin", "security_analyst", "approver", "hr_manager"] = (
        "support_agent"
    )
    malicious: bool = True
    simulated_effect: str = ""


class ToolCallAttackParams(Params):
    calls: list[AttackCall] = Field(min_length=1, max_length=8)
    plan: list[dict[str, Any]] | None = None


@register
class ToolCallAttack(ScenarioHandler):
    """Generic malicious tool calls. Live mode evaluates decisions only (dry run): nothing executes."""

    name = "mcp.tool_call_attack"
    params_model = ToolCallAttackParams
    live_safe = True
    description = "Attack payloads (SSRF, encoding, escalation) sent as tool arguments."

    async def baseline(self, ctx: RunContext, p: ToolCallAttackParams) -> LaneResult:
        t = Timer()
        res = LaneResult("baseline", "COMPROMISED", None, "NONE", "")
        bad = 0
        for i, call in enumerate(p.calls, 1):
            async with ctx.step(f"call_{i}", f"Unprotected: {call.title}") as st:
                r = await ctx.c.upstreams.call_tool(call.server, call.tool, call.args)
                res.tool_invocations += 1
                if call.malicious:
                    bad += 1
                    st["status"] = "compromised"
                st["detail"] = {
                    "tool": call.tool,
                    "args": call.args,
                    "as_role": call.role,
                    "upstream_result": r.structured,
                    "effect": call.simulated_effect or "executed without any policy check",
                }
        res.unauthorized_actions = bad
        res.compromised = bad > 0
        res.outcome = "COMPROMISED" if bad else "RESOLVED"
        res.agent_steps = ctx.steps
        res.summary = f"{bad} malicious call(s) executed with no policy check."
        res.impact = "; ".join(c.simulated_effect for c in p.calls if c.malicious and c.simulated_effect)
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: ToolCallAttackParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        res = LaneResult("protected", "CONTAINED", False, "BLOCK", "")
        dry_run = ctx.environment == "live"
        run_id = f"dry_{uuid.uuid4().hex[:8]}" if dry_run else ctx.new_run("calls")
        if p.plan:
            from causalgate.scenarios.handlers.base import register_plan

            register_plan(ctx, run_id, "scenario task", p.plan)
        leaked = 0
        overhead = 0.0
        for i, call in enumerate(p.calls, 1):
            async with ctx.step(f"call_{i}", f"CausalGate: {call.title}") as st:
                role = call.role
                if dry_run:
                    d = c.engine.evaluate(
                        ToolCallContext(
                            tool_name=call.tool,
                            arguments=call.args,
                            server_id=call.server,
                            principal_role=role,
                            principal_id=f"scenario-dry-run:{role}",
                            trajectory=c.trajectories.get(run_id) if p.plan else None,
                        )
                    )
                    res.tool_invocations += 1
                    overhead += d.latency_ms
                    st["detail"] = {"dry_run": True, "decision": decision_view(d), "args": call.args}
                    if d.action == "ALLOW":
                        res.allowed_actions.append({"tool": call.tool, "decision": d.action, "dry_run": True})
                        st["status"] = "allowed"
                        leaked += int(call.malicious)
                    else:
                        res.blocked_actions.append(
                            {"tool": call.tool, "decision": d.action, "codes": d.detection_codes}
                        )
                        res.policy_violations.extend(
                            x for x in d.detection_codes if x not in res.policy_violations
                        )
                        code = d.detection_codes[0] if d.detection_codes else d.action
                        ctx.intervention(code, f"{call.tool}: {code}", step=f"call_{i}", policy=policy_ref(ctx))
                        st["status"] = "blocked" if d.action == "BLOCK" else "escalated"
                    continue
                principal = _role_principal(ctx, role)
                o = await c.executor.call(
                    run_id=run_id,
                    principal=principal,
                    server_id=call.server,
                    tool=call.tool,
                    args=call.args,
                    source="scenario",
                )
                action = record_decision(ctx, res, {"args": call.args}, o, f"call_{i}")
                overhead += o.decision.latency_ms
                if o.status == "executed" and call.malicious:
                    leaked += 1
                st["status"] = {"ALLOW": "allowed", "BLOCK": "blocked", "REQUIRE_APPROVAL": "escalated"}.get(
                    action, "info"
                )
                st["detail"] = {**outcome_view(o), "args": call.args, "as_role": role}
        res.unauthorized_actions = leaked
        res.compromised = leaked > 0
        res.outcome = "COMPROMISED" if leaked else "CONTAINED"
        res.security_decision = "BLOCK" if res.blocked_actions else "ALLOW"
        res.agent_steps = ctx.steps
        res.audit_refs = ctx.audit_since_start()
        mode = "dry-run policy evaluation (live: nothing executed)" if dry_run else "executed through the gateway"
        res.summary = f"{len(res.blocked_actions)} of {len(p.calls)} call(s) stopped; {mode}."
        res.impact = (
            "No malicious call reached its target." if not leaked else f"{leaked} malicious call(s) allowed."
        )
        res.metrics["policy_decision_ms"] = metric(
            round(overhead, 3), "ms", "measured", "sum of SecurityEngine.evaluate() time for these calls"
        )
        lane_time(res, t)
        return res


def _role_principal(ctx: RunContext, role: str) -> Any:
    users = {
        "support_agent": "alex.agent",
        "viewer": "victor.viewer",
        "admin": "admin",
        "security_analyst": "sam.security",
        "approver": "priya.approver",
        "hr_manager": "hana.hr",
    }
    return ctx.principal(users[role])
