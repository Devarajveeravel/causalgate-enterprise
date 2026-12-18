"""MCP security runtime, runs/approvals, attack lab and benchmark endpoints."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from causalgate.agent.approvals import ApprovalError
from causalgate.agent.trajectory import ExecutionPlan, PlanValidationError, plan_hash, topological_order
from causalgate.auth import Principal, get_container, require
from causalgate.container import Container
from causalgate.mcp_gate.detectors import detect_tool_poisoning
from causalgate.mcp_gate.engine import ToolCallContext
from causalgate.mcp_gate.fingerprint import fingerprint

router = APIRouter()


# ------------------------------------------------------------------------------------------------ MCP
@router.get("/api/mcp/servers")
def servers(
    c: Container = Depends(get_container), _: Principal = Depends(require("mcp:read"))
) -> list[dict[str, Any]]:
    return c.mcp_registry.list_servers()


@router.post("/api/mcp/servers/{server_id}/sync")
async def sync(
    server_id: str, c: Container = Depends(get_container), p: Principal = Depends(require("mcp:manage"))
) -> dict[str, Any]:
    if not c.upstreams.has(server_id):
        raise HTTPException(404, "unknown server")
    return await c.mcp_registry.sync(server_id, actor=p.id)


class ApproveDrift(BaseModel):
    note: str = Field(default="", max_length=500)


@router.post("/api/mcp/servers/{server_id}/approve")
async def approve(
    server_id: str,
    body: ApproveDrift,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("mcp:manage")),
) -> dict[str, Any]:
    if not c.upstreams.has(server_id):
        raise HTTPException(404, "unknown server")
    return await c.mcp_registry.approve_current(server_id, p.id, body.note)


@router.get("/api/mcp/drift")
def drift(
    c: Container = Depends(get_container), _: Principal = Depends(require("mcp:read"))
) -> list[dict[str, Any]]:
    return c.mcp_registry.drift_events()


class Mutation(BaseModel):
    tool: str
    description: str | None = None
    add_property: str | None = None
    reset: bool = False


@router.post("/api/mcp/demo/{server_id}/mutate")
async def mutate(
    server_id: str,
    body: Mutation,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("mcp:manage")),
) -> dict[str, Any]:
    """Simulate a malicious upstream change on a *demo* server (rug pull). The detection that follows is real."""
    srv = c.demo_servers.get(server_id)
    if srv is None:
        raise HTTPException(404, "only demo servers can be mutated")
    if body.reset:
        srv.reset()
    else:
        changes: dict[str, Any] = {}
        if body.description is not None:
            changes["description"] = body.description
        if body.add_property:
            schema = json.loads(
                json.dumps(srv.tools.get(body.tool, {}).get("inputSchema", {"type": "object", "properties": {}}))
            )
            schema.setdefault("properties", {})[body.add_property] = {"type": "string"}
            changes["inputSchema"] = schema
        srv.mutate(body.tool, changes)
    c.audit.append(p.id, "mcp.demo_mutation", "mcp_server", server_id, body.model_dump())
    return {"server": server_id, "live_tools": list(srv.tools)}


class EvaluateRequest(BaseModel):
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    server_id: str | None = None
    role: str | None = None
    policy_version: int | None = Field(default=None, ge=1, le=2**31 - 1)


@router.post("/api/mcp/evaluate")
async def evaluate(
    body: EvaluateRequest, c: Container = Depends(get_container), p: Principal = Depends(require("mcp:read"))
) -> dict[str, Any]:
    """Dry-run a tool call through the security engine (no execution). Used by the playground and load tests."""
    role = body.role if (body.role and p.can("mcp:evaluate")) else p.role
    pol = (
        (body.policy_version, c.registry.get_version("tool_permission", "default", body.policy_version))
        if body.policy_version
        else None
    )
    d = c.engine.evaluate(
        ToolCallContext(
            tool_name=body.tool,
            arguments=body.arguments,
            server_id=body.server_id,
            principal_id=p.id,
            principal_role=role,
        ),
        policy=pol,
    )
    c.metrics.observe("policy.decision", d.latency_ms)
    if p.visitor is None:  # public-demo visitors get a pure dry run: nothing is written to the shared event log
        c.events.submit(
            source="api_evaluate",
            tool_name=body.tool,
            decision=d.action,
            reasons=d.reasons,
            latency_ms=d.latency_ms,
            principal=p.id,
            policy_version=d.policy_version,
        )
    return d.as_dict()


class ScanRequest(BaseModel):
    payload: Any


@router.post("/api/mcp/scan-response")
def scan_response(
    body: ScanRequest, c: Container = Depends(get_container), _: Principal = Depends(require("mcp:read"))
) -> dict[str, Any]:
    return c.engine.scan_response(body.payload)


class ToolDefinition(BaseModel):
    definition: dict[str, Any]


@router.post("/api/mcp/inspect-definition")
def inspect_definition(body: ToolDefinition, _: Principal = Depends(require("mcp:read"))) -> dict[str, Any]:
    findings = detect_tool_poisoning(body.definition)
    return {
        "fingerprint": fingerprint(body.definition),
        "verdict": "REJECTED" if findings else "PINNABLE",
        "findings": [f.as_dict() for f in findings],
    }


@router.get("/api/mcp/policy")
def policy(c: Container = Depends(get_container), _: Principal = Depends(require("mcp:read"))) -> dict[str, Any]:
    v, content = c.tool_policy()
    return {"version": v, "environment": c.registry_env, "policy": content}


# ------------------------------------------------------------------------------------------------ runs & approvals
@router.get("/api/runs")
def runs(
    limit: int = Query(100, ge=1, le=500),
    status: str | None = None,
    workflow: str | None = None,
    c: Container = Depends(get_container),
    _: Principal = Depends(require("runs:read")),
) -> list[dict[str, Any]]:
    return c.recorder.list_runs(limit=min(limit, 500), status=status, workflow=workflow)


@router.get("/api/runs/{run_id}")
def run_detail(
    run_id: str, c: Container = Depends(get_container), _: Principal = Depends(require("runs:read"))
) -> dict[str, Any]:
    run = c.recorder.get_run(run_id)
    if run is None:
        raise HTTPException(404, "run not found")
    run["trajectory"] = c.trajectories.get(run_id).snapshot() if run_id in c.trajectories else None
    return run


@router.get("/api/runs/{run_id}/cassettes")
def run_cassettes(
    run_id: str, c: Container = Depends(get_container), _: Principal = Depends(require("runs:read"))
) -> list[dict[str, Any]]:
    return c.recorder.cassettes(run_id)


@router.post("/api/plans/validate")
def validate_plan(plan: ExecutionPlan, _: Principal = Depends(require("runs:read"))) -> dict[str, Any]:
    try:
        order = topological_order(plan)
    except PlanValidationError as e:
        raise HTTPException(422, str(e)) from e
    return {"valid": True, "topological_order": order, "plan_hash": plan_hash(plan)}


@router.get("/api/approvals")
def approvals(
    status: str | None = None, c: Container = Depends(get_container), _: Principal = Depends(require("runs:read"))
) -> list[dict[str, Any]]:
    return c.approvals.list(status=status)


class Decide(BaseModel):
    approve: bool
    comment: str = Field(default="", max_length=500)


@router.post("/api/approvals/{approval_id}/decide")
def decide(
    approval_id: str,
    body: Decide,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("approvals:decide")),
) -> dict[str, Any]:
    try:
        return c.approvals.decide(approval_id, p, body.approve, body.comment)
    except ApprovalError as e:
        raise HTTPException(
            403 if e.code == "SELF_APPROVAL_FORBIDDEN" else 409, detail={"code": e.code, "message": e.message}
        ) from e


# ------------------------------------------------------------------------------------------------ attack lab
@router.get("/api/attack-lab/scenarios")
def lab_scenarios(
    c: Container = Depends(get_container), _: Principal = Depends(require("attacklab:read"))
) -> list[dict[str, Any]]:
    return c.attacklab.catalog()


class LabRun(BaseModel):
    scenario_ids: list[str] | None = None


@router.post("/api/attack-lab/run")
async def lab_run(
    body: LabRun, c: Container = Depends(get_container), p: Principal = Depends(require("attacklab:run"))
) -> dict[str, Any]:
    return await c.attacklab.run(body.scenario_ids, actor=p.id)


@router.get("/api/attack-lab/latest")
def lab_latest(
    c: Container = Depends(get_container), _: Principal = Depends(require("attacklab:read"))
) -> dict[str, Any]:
    return c.attacklab.latest() or {"summary": None, "results": []}


# ------------------------------------------------------------------------------------------------ benchmarks
def _results_dir(for_write: bool = False) -> Path:
    """Writable results live in CG_BENCH_RESULTS_DIR when set (containers run with a read-only root FS); the
    benchmark shipped with the repository under evals/results is used for reading until a new run exists."""
    import os

    import causalgate

    override = os.environ.get("CG_BENCH_RESULTS_DIR")
    if override and (for_write or (Path(override) / "latest").exists()):
        return Path(override)
    for base in (Path.cwd(), Path(causalgate.__file__).resolve().parents[2]):
        p = base / "evals" / "results"
        if p.exists():
            return p
    return Path.cwd() / "evals" / "results"


@router.get("/api/benchmarks/latest")
def bench_latest(_: Principal = Depends(require("bench:read"))) -> dict[str, Any]:
    latest = _results_dir() / "latest" / "results.json"
    if not latest.exists():
        return {"available": False, "detail": "no benchmark has been executed yet - run `make bench`"}
    return {"available": True, **json.loads(latest.read_text())}


_BENCH_FILES = {
    "results.json": "application/json",
    "scenarios.csv": "text/csv",
    "summary.csv": "text/csv",
    "report.md": "text/markdown",
    "asr_fpr.png": "image/png",
    "per_category.png": "image/png",
}


@router.get("/api/benchmarks/latest/files/{name}")
def bench_file(name: str, _: Principal = Depends(require("bench:read"))) -> Response:
    if name not in _BENCH_FILES:  # fixed allowlist: no path input reaches the filesystem
        raise HTTPException(404, "unknown file")
    path = _results_dir() / "latest" / name
    if not path.exists():
        raise HTTPException(404, "no benchmark output yet")
    return Response(
        path.read_bytes(),
        media_type=_BENCH_FILES[name],
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@router.post("/api/benchmarks/run")
async def bench_run(
    c: Container = Depends(get_container), p: Principal = Depends(require("bench:run"))
) -> dict[str, Any]:
    from causalgate.bench.runner import run_benchmark

    out_dir = _results_dir(for_write=True)
    result = await run_benchmark(c, out_dir, include_judge=True, micro_iterations=2000)
    c.audit.append(
        p.id, "bench.executed", "benchmark", result["run_id"], {"scenarios": result["dataset"]["scenarios"]}
    )
    return {"available": True, **result}
