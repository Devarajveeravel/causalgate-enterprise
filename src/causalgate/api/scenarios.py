"""Scenario Demonstration Engine API: library, execution lifecycle, live event stream, evidence, replay,
interview mode and benchmark runs. Every endpoint resolves the environment from the verified session."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from causalgate.auth import Principal, get_container, require
from causalgate.container import Container
from causalgate.scenarios.benchmark import BenchmarkError, benchmark_for
from causalgate.scenarios.compare import evidence_markdown
from causalgate.scenarios.handlers import HANDLERS
from causalgate.scenarios.registry import ScenarioValidationError
from causalgate.scenarios.runtime import CONTROLS, TERMINAL
from causalgate.scenarios.schema import CATEGORIES, COMPONENTS, DIFFICULTIES, SEVERITIES, ScenarioDefinition
from causalgate.scenarios.service import RemoteControl, ScenarioError, service_for

router = APIRouter()


def _err(e: ScenarioError | BenchmarkError | ScenarioValidationError) -> HTTPException:
    if isinstance(e, ScenarioValidationError):
        return HTTPException(422, {"code": "INVALID_DEFINITION", "errors": e.errors})
    return HTTPException(e.status, {"code": e.code, "message": str(e)})


def _readiness(d: ScenarioDefinition) -> str:
    if d.kind == "benchmark":
        return "benchmark"
    if d.kind == "custom":
        return "custom"
    return "interactive"


def _card(
    d: ScenarioDefinition, last: dict[str, Any] | None, favs: set[str], c: Container, p: Principal
) -> dict[str, Any]:
    h = HANDLERS.get(d.handler)
    return {
        "scenario_id": d.scenario_id,
        "version": d.scenario_version,
        "title": d.title,
        "category": d.category,
        "category_label": CATEGORIES.get(d.category, d.category),
        "severity": d.severity,
        "difficulty": d.difficulty,
        "kind": d.kind,
        "readiness": _readiness(d),
        "curated": d.curated,
        "interview_order": d.interview_order,
        "summary": d.summary,
        "business_impact": d.business_impact,
        "components": d.components,
        "tags": d.tags,
        "environments": d.environment_requirements.supported,
        "live_available": "live" in d.environment_requirements.supported
        and bool(h and h.live_safe)
        and c.environment == "live"
        and p.can("scenarios:run_live"),
        "estimated_duration_s": d.estimated_duration_s,
        "measured_median_ms": (last or {}).get("median_duration_ms"),
        "last_result": last,
        "favorite": d.scenario_id in favs,
    }


@router.get("/api/scenarios/meta")
def meta(_: Principal = Depends(require("scenarios:read"))) -> dict[str, Any]:
    return {
        "categories": CATEGORIES,
        "severities": SEVERITIES,
        "difficulties": DIFFICULTIES,
        "components": COMPONENTS,
        "controls": {k: {"control": v[0], "component": v[1], "description": v[2]} for k, v in CONTROLS.items()},
        "handlers": {
            k: {"live_safe": h.live_safe, "description": h.description, "replay": list(h.replay_support)}
            for k, h in HANDLERS.items()
        },
        "lifecycle": [
            "CREATED",
            "VALIDATING",
            "INITIALIZING",
            "BASELINE_EXECUTION",
            "PROTECTED_EXECUTION",
            "COMPARISON",
            "COMPLETED",
        ],
    }


@router.get("/api/scenarios")
def list_scenarios(
    q: str = "",
    category: str = "",
    severity: str = "",
    difficulty: str = "",
    kind: str = "",
    include_benchmark: bool = True,
    favorites_only: bool = False,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("scenarios:read")),
) -> dict[str, Any]:
    svc = service_for(c)
    defs = svc.registry.all(include_benchmark=include_benchmark)
    last = svc.last_results(p.owner if p.visitor else None)
    favs = set(svc.favorites(p.owner))
    ql = q.lower().strip()
    out = []
    for d in defs.values():
        if category and d.category != category:
            continue
        if severity and d.severity != severity:
            continue
        if difficulty and d.difficulty != difficulty:
            continue
        if kind and d.kind != kind:
            continue
        if favorites_only and d.scenario_id not in favs:
            continue
        if ql and ql not in f"{d.title} {d.summary} {' '.join(d.tags)} {d.scenario_id}".lower():
            continue
        out.append(_card(d, last.get(d.scenario_id), favs, c, p))
    out.sort(key=lambda x: (x["kind"] != "interactive", x["interview_order"] or 99, x["category"], x["title"]))
    counts = {"interactive": 0, "benchmark": 0, "custom": 0}
    for d in defs.values():
        counts[d.kind] = counts.get(d.kind, 0) + 1
    recent = svc.list_executions(requested_by=p.owner, limit=8)
    return {
        "scenarios": out,
        "counts": counts,
        "recent": [
            {k: r[k] for k in ("id", "scenario_id", "state", "verdict", "created_at", "environment")}
            for r in recent
        ],
        "environment": c.environment,
    }


@router.get("/api/scenarios/{scenario_id}")
def get_scenario(
    scenario_id: str, c: Container = Depends(get_container), p: Principal = Depends(require("scenarios:read"))
) -> dict[str, Any]:
    svc = service_for(c)
    try:
        d = svc.registry.get(scenario_id)
    except LookupError as e:
        raise HTTPException(404, str(e)) from e
    last = svc.last_results(p.owner if p.visitor else None).get(scenario_id)
    card = _card(d, last, set(svc.favorites(p.owner)), c, p)
    return {
        **card,
        "definition": json.loads(d.model_dump_json()),
        "definition_id": d.record_id(),
        "definition_sha256": d.content_hash(),
        "handler": {
            "name": d.handler,
            "live_safe": HANDLERS[d.handler].live_safe,
            "replay": list(HANDLERS[d.handler].replay_support),
        },
        "recent_executions": svc.list_executions(
            scenario_id=scenario_id, requested_by=p.owner if p.visitor else None, limit=10
        ),
    }


@router.get("/api/scenarios/{scenario_id}/versions")
def versions(
    scenario_id: str, c: Container = Depends(get_container), _: Principal = Depends(require("scenarios:read"))
) -> list[dict[str, Any]]:
    return service_for(c).registry.versions(scenario_id)


class ExecuteRequest(BaseModel):
    environment: Literal["demo", "live"] | None = None
    approval_decision: Literal["interactive", "auto_approve", "auto_reject"] = "interactive"
    step_mode: bool = False
    variant: str | None = Field(default=None, max_length=40)
    guided: bool = False


@router.post("/api/scenarios/{scenario_id}/execute", status_code=202)
async def execute(
    scenario_id: str,
    body: ExecuteRequest,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("scenarios:run")),
) -> dict[str, Any]:
    # The verified credential selected ``c``; the body may only confirm that plane (mismatches are refused).
    env = body.environment or c.environment
    try:
        return await service_for(c).execute(
            scenario_id, p, environment=env, options=body.model_dump(exclude={"environment"}, exclude_none=True)
        )
    except ScenarioError as e:
        raise _err(e) from e


class FavoriteRequest(BaseModel):
    on: bool = True


@router.post("/api/scenarios/{scenario_id}/favorite")
def favorite(
    scenario_id: str,
    body: FavoriteRequest,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("scenarios:read")),
) -> dict[str, Any]:
    try:
        return {"favorites": service_for(c).set_favorite(p.owner, scenario_id, body.on)}
    except LookupError as e:
        raise HTTPException(404, str(e)) from e


@router.post("/api/scenarios/import", status_code=201)
def import_scenario(
    definition: dict[str, Any],
    c: Container = Depends(get_container),
    p: Principal = Depends(require("scenarios:import")),
) -> dict[str, Any]:
    """Custom scenarios: data only, registered handlers only, validated, versioned, audited. No code."""
    try:
        d = service_for(c).registry.import_custom(definition, p.id)
    except ScenarioValidationError as e:
        raise _err(e) from e
    return {"scenario_id": d.scenario_id, "version": d.scenario_version, "definition_id": d.record_id()}


@router.post("/api/scenarios/validate")
def validate(definition: dict[str, Any], _: Principal = Depends(require("scenarios:read"))) -> dict[str, Any]:
    from causalgate.scenarios.registry import validate_definition

    try:
        d = validate_definition(definition, source="custom")
    except ScenarioValidationError as e:
        return {"valid": False, "errors": e.errors}
    return {"valid": True, "definition_id": d.record_id()}


# ---------------------------------------------------------------- executions
def _visible(ex: dict[str, Any], p: Principal) -> dict[str, Any]:
    if ex["environment"] != p.environment:  # never expose a record of another plane (legacy rows included)
        raise HTTPException(404, "execution not found")
    if p.visitor and ex["requested_by"] != p.owner:  # public demo: visitors only ever see their own executions
        raise HTTPException(404, "execution not found")
    if ex["environment"] == "live" and ex["requested_by"] != p.owner and not p.can("*"):
        raise HTTPException(403, "live executions are visible to their requester and administrators")
    return ex


@router.get("/api/scenario-executions")
def list_executions(
    scenario_id: str | None = None,
    mine: bool = False,
    limit: int = Query(30, ge=1, le=200),
    c: Container = Depends(get_container),
    p: Principal = Depends(require("scenarios:read")),
) -> list[dict[str, Any]]:
    rows = service_for(c).list_executions(
        scenario_id=scenario_id, requested_by=p.owner if (mine or p.visitor) else None, limit=limit
    )
    return [
        r
        for r in rows
        if r["environment"] == p.environment
        and (r["environment"] == "demo" or r["requested_by"] == p.owner or p.can("*"))
        and (not p.visitor or r["requested_by"] == p.owner)
    ]


@router.get("/api/scenario-executions/{execution_id}")
def get_execution(
    execution_id: str, c: Container = Depends(get_container), p: Principal = Depends(require("scenarios:read"))
) -> dict[str, Any]:
    try:
        return _visible(service_for(c).get(execution_id), p)
    except ScenarioError as e:
        raise _err(e) from e


@router.get("/api/scenario-executions/{execution_id}/events")
def events(
    execution_id: str,
    after: int = Query(0, ge=0, le=2**62),
    limit: int = Query(1000, ge=1, le=5000),
    c: Container = Depends(get_container),
    p: Principal = Depends(require("scenarios:read")),
) -> dict[str, Any]:
    svc = service_for(c)
    try:
        ex = _visible(svc.get(execution_id), p)
    except ScenarioError as e:
        raise _err(e) from e
    return {"events": svc.bus.events(execution_id, after, limit), "state": ex["state"], "last_seq": ex["last_seq"]}


@router.get("/api/scenario-executions/{execution_id}/stream")
async def stream(
    execution_id: str,
    request: Request,
    after: int = Query(0, ge=0, le=2**62),
    c: Container = Depends(get_container),
    p: Principal = Depends(require("scenarios:read")),
) -> StreamingResponse:
    """Server-Sent Events of real backend events. Resumable via ``after`` or ``Last-Event-ID``; ids are the
    per-execution sequence numbers, so clients can de-duplicate after reconnecting."""
    svc = service_for(c)
    try:
        _visible(svc.get(execution_id), p)
    except ScenarioError as e:
        raise _err(e) from e
    last = request.headers.get("last-event-id")
    cursor = max(after, int(last) if last and last.isdigit() else 0)

    async def gen():
        nonlocal cursor
        yield "retry: 2000\n\n"
        idle = 0.0
        while True:
            batch = svc.bus.events(execution_id, cursor, 500)
            for ev in batch:
                cursor = ev["seq"]
                yield f"id: {ev['seq']}\nevent: scenario\ndata: {json.dumps(ev, default=str)}\n\n"
            if batch:
                idle = 0.0
                continue
            state = svc.get(execution_id)["state"]
            if state in TERMINAL and execution_id not in svc.running:
                yield f"event: end\ndata: {json.dumps({'state': state, 'last_seq': cursor})}\n\n"
                return
            if await request.is_disconnected():
                return
            # Another API process may own this execution (distributed mode): without a Redis wake-up, poll.
            wait_s = svc.dist.poll_interval if svc.dist is not None else 15.0
            woke = await svc.bus.wait(execution_id, wait_s)
            if not woke:
                idle += wait_s
                if idle % 15 < wait_s:
                    yield ": keep-alive\n\n"
                if idle > 900:
                    return

    return StreamingResponse(
        gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"}
    )


async def _forward(svc: Any, rc: RemoteControl, p: Principal) -> dict[str, Any]:
    """Distributed mode: the execution runs in another API process; queue the command for it and report."""
    outcome = await svc.dist.forward(rc.execution_id, rc.command, rc.payload, p.id)
    if outcome.get("owner_lost"):
        raise HTTPException(409, {"code": "OWNER_LOST", "message": "the API process running this execution is gone; "
                                  "the execution was marked FAILED"})  # fmt: skip
    return svc.get(rc.execution_id) | {"control": outcome}


def _control(fn: str):
    # async: these touch asyncio primitives of the running execution and must run on the event loop thread
    async def endpoint(
        execution_id: str, c: Container = Depends(get_container), p: Principal = Depends(require("scenarios:run"))
    ) -> dict[str, Any]:
        svc = service_for(c)
        try:
            _visible(svc.get(execution_id), p)
            return getattr(svc, fn)(execution_id, p)
        except RemoteControl as rc:
            return await _forward(svc, rc, p)
        except ScenarioError as e:
            raise _err(e) from e

    return endpoint


router.add_api_route("/api/scenario-executions/{execution_id}/pause", _control("pause"), methods=["POST"])
router.add_api_route("/api/scenario-executions/{execution_id}/cancel", _control("cancel"), methods=["POST"])
router.add_api_route("/api/scenario-executions/{execution_id}/reset", _control("reset"), methods=["POST"])


class ResumeRequest(BaseModel):
    step_mode: bool | None = None


@router.post("/api/scenario-executions/{execution_id}/resume")
async def resume(
    execution_id: str,
    body: ResumeRequest,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("scenarios:run")),
) -> dict[str, Any]:
    svc = service_for(c)
    try:
        _visible(svc.get(execution_id), p)
        return svc.resume(execution_id, p, body.step_mode)
    except RemoteControl as rc:
        return await _forward(svc, rc, p)
    except ScenarioError as e:
        raise _err(e) from e


class ApprovalDecision(BaseModel):
    approve: bool


@router.post("/api/scenario-executions/{execution_id}/approval")
async def approval(
    execution_id: str,
    body: ApprovalDecision,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("scenarios:read")),
) -> dict[str, Any]:
    svc = service_for(c)
    try:
        _visible(svc.get(execution_id), p)
        return svc.decide_approval(execution_id, p, body.approve)
    except RemoteControl as rc:
        return await _forward(svc, rc, p)
    except ScenarioError as e:
        raise _err(e) from e


class ReplayRequest(BaseModel):
    mode: Literal["rerun", "variant", "reevaluate", "timetravel"] = "rerun"
    variant: str | None = Field(default=None, max_length=40)
    from_step: int = Field(default=0, ge=0, le=100)


@router.post("/api/scenario-executions/{execution_id}/replay", status_code=202)
async def replay(
    execution_id: str,
    body: ReplayRequest,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("scenarios:run")),
) -> dict[str, Any]:
    svc = service_for(c)
    try:
        _visible(svc.get(execution_id), p)
        return await svc.replay(execution_id, p, body.mode, variant=body.variant, from_step=body.from_step)
    except ScenarioError as e:
        raise _err(e) from e


@router.get("/api/scenario-executions/{execution_id}/comparison")
def comparison(
    execution_id: str, c: Container = Depends(get_container), p: Principal = Depends(require("scenarios:read"))
) -> dict[str, Any]:
    try:
        ex = _visible(service_for(c).get(execution_id), p)
    except ScenarioError as e:
        raise _err(e) from e
    r = ex["result"] or {}
    return {
        "execution_id": execution_id,
        "state": ex["state"],
        "verdict": ex["verdict"],
        "comparison": r.get("comparison"),
        "fix": r.get("fix"),
        "assertions": r.get("assertions"),
    }


@router.get("/api/scenario-executions/{execution_id}/evidence")
def evidence(
    execution_id: str,
    format: str = "json",
    c: Container = Depends(get_container),
    p: Principal = Depends(require("scenarios:read")),
) -> Any:
    svc = service_for(c)
    try:
        ex = _visible(svc.get(execution_id), p)
        if ex["state"] not in TERMINAL:
            raise ScenarioError("NOT_FINISHED", "evidence is available once the execution has finished", 409)
        bundle = svc.evidence(execution_id)
    except ScenarioError as e:
        raise _err(e) from e
    name = f"causalgate-scenario-{execution_id}"
    if format == "md":
        return PlainTextResponse(
            evidence_markdown(bundle),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{name}.md"'},
        )
    return JSONResponse(bundle, headers={"Content-Disposition": f'attachment; filename="{name}.json"'})


# ---------------------------------------------------------------- interview mode
@router.get("/api/interview")
def interview(
    c: Container = Depends(get_container), p: Principal = Depends(require("scenarios:read"))
) -> dict[str, Any]:
    svc = service_for(c)
    defs = [d for d in svc.registry.all(include_benchmark=False).values() if d.curated]
    defs.sort(key=lambda d: d.interview_order or 99)
    last = svc.last_results(p.owner if p.visitor else None)
    return {
        "environment": c.environment,
        "scenarios": [
            {
                **_card(d, last.get(d.scenario_id), set[str](), c, p),
                "description": d.description.model_dump(),
                "threat": d.threat.model_dump(),
                "expected_vulnerable_behavior": d.expected_vulnerable_behavior,
                "expected_protected_behavior": d.expected_protected_behavior,
                "narration": d.narration,
            }
            for d in defs
        ],
        "architecture": {
            "planes": [
                {"id": "gateway", "label": "A · LLM gateway"},
                {"id": "mcp", "label": "B · MCP security runtime"},
                {"id": "trajectory", "label": "C · Trajectory control + RAG"},
                {"id": "governance", "label": "D · Governance, audit, replay"},
                {"id": "resolveops", "label": "E · ResolveOps agent"},
            ]
        },
    }


# ---------------------------------------------------------------- benchmark runs
class BenchmarkRequest(BaseModel):
    scope: Literal["case", "category", "full"]
    category: str | None = None
    case_id: str | None = None
    include_judge: bool = True
    policy_version: int | None = Field(default=None, ge=1)


@router.post("/api/benchmark-runs", status_code=202)
async def start_benchmark(
    body: BenchmarkRequest, c: Container = Depends(get_container), p: Principal = Depends(require("bench:run"))
) -> dict[str, Any]:
    try:
        return benchmark_for(c).start(
            p, body.scope, body.category, body.case_id, body.include_judge, body.policy_version
        )
    except BenchmarkError as e:
        raise _err(e) from e


@router.get("/api/benchmark-runs")
def list_benchmark_runs(
    c: Container = Depends(get_container), p: Principal = Depends(require("bench:read"))
) -> list[dict[str, Any]]:
    return benchmark_for(c).list(owner=p.owner if p.visitor else None)


@router.get("/api/benchmark-runs/{run_id}")
def get_benchmark_run(
    run_id: str,
    format: str = "json",
    c: Container = Depends(get_container),
    p: Principal = Depends(require("bench:read")),
) -> Any:
    svc = benchmark_for(c)
    try:
        if p.visitor and svc.get(run_id, full=False)["requested_by"] != p.owner:
            raise HTTPException(404, "benchmark run not found")
        if format == "csv":
            return PlainTextResponse(
                svc.csv(run_id),
                media_type="text/csv",
                headers={"Content-Disposition": f'attachment; filename="{run_id}.csv"'},
            )
        return svc.get(run_id)
    except BenchmarkError as e:
        raise _err(e) from e


_ = asyncio
