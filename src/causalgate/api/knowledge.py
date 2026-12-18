"""RAG, governance, audit, replay and ResolveOps endpoints."""

from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from causalgate.auth import Principal, get_container, require
from causalgate.container import Container
from causalgate.db.models import ApprovalRequest, AttackLabResult, GoldenEvalRun, Refund, SecurityEvent, Ticket
from causalgate.governance.anchors import verify_with_anchors
from causalgate.governance.proposals import GovernanceError
from causalgate.governance.registry import KINDS, RegistryError
from causalgate.rag.service import IngestError
from causalgate.recorder.replay import ReplayError

router = APIRouter()


# ------------------------------------------------------------------------------------------------ RAG
class RagQuery(BaseModel):
    query: str = Field(min_length=2, max_length=2000)
    top_k: int | None = Field(default=None, ge=1, le=20)


@router.post("/api/rag/query")
def rag_query(
    body: RagQuery, c: Container = Depends(get_container), p: Principal = Depends(require("rag:query"))
) -> dict[str, Any]:
    return c.rag.query(body.query, p, body.top_k)


@router.get("/api/rag/documents")
def rag_docs(
    include_all: bool = False, c: Container = Depends(get_container), p: Principal = Depends(require("rag:query"))
) -> list[dict[str, Any]]:
    # include_all lists metadata of every document (never content) for administrators auditing access rules
    return c.rag.list_documents(p, include_all=include_all and p.can("*"))


class IngestJson(BaseModel):
    content: str = Field(min_length=10, max_length=500_000)
    source_name: str = "api"


@router.post("/api/rag/documents")
def rag_ingest(
    body: IngestJson, c: Container = Depends(get_container), p: Principal = Depends(require("rag:ingest"))
) -> dict[str, Any]:
    try:
        return c.rag.ingest(body.content, p, body.source_name)
    except IngestError as e:
        raise HTTPException(422, str(e)) from e


@router.post("/api/rag/documents/upload")
async def rag_upload(
    file: UploadFile = File(...),
    department: str = Form("all"),
    classification: str = Form("internal"),
    c: Container = Depends(get_container),
    p: Principal = Depends(require("rag:ingest")),
) -> dict[str, Any]:
    raw = (await file.read(500_001)).decode("utf-8", errors="replace")
    if len(raw) > 500_000:
        raise HTTPException(413, "file too large")
    try:
        return c.rag.ingest(
            raw,
            p,
            file.filename or "upload",
            defaults={"department": department, "classification": classification},
        )
    except IngestError as e:
        raise HTTPException(422, str(e)) from e


@router.get("/api/rag/access-matrix")
def access_matrix(
    c: Container = Depends(get_container), _: Principal = Depends(require("governance:read"))
) -> dict[str, Any]:
    """Which seeded role can retrieve which active document (metadata only)."""
    from causalgate.auth import Principal as P
    from causalgate.seed import USERS

    docs = c.rag.list_documents(P("x", "x", "x", "admin", "it", 3), include_all=True)
    active = [d for d in docs if d["status"] == "active"]
    matrix = []
    for uid, uname, name, role, dept, clr in USERS:
        pr = P(uid, uname, name, role, dept, clr)
        matrix.append(
            {
                "user": uname,
                "role": role,
                "department": dept,
                "clearance": clr,
                "documents": {d["doc_key"]: c.rag._authorized(_DocView(d), pr) for d in active},
            }
        )
    return {
        "documents": [
            {k: d[k] for k in ("doc_key", "title", "department", "classification", "allowed_roles")}
            for d in active
        ],
        "matrix": matrix,
    }


class _DocView:
    def __init__(self, d: dict[str, Any]):
        from causalgate.auth import CLEARANCE

        self.classification_level = CLEARANCE[d["classification"]]
        self.department = d["department"]
        self.allowed_roles = d["allowed_roles"]


# ------------------------------------------------------------------------------------------------ governance
@router.get("/api/governance/registry")
def registry_catalog(
    c: Container = Depends(get_container), _: Principal = Depends(require("governance:read"))
) -> list[dict[str, Any]]:
    return c.registry.catalog()


@router.get("/api/governance/registry/{kind}/{name}")
def registry_history(
    kind: str, name: str, c: Container = Depends(get_container), _: Principal = Depends(require("governance:read"))
) -> dict[str, Any]:
    if kind not in KINDS:
        raise HTTPException(404, "unknown kind")
    return c.registry.history(kind, name)


class Proposal(BaseModel):
    kind: str
    name: str
    content: dict[str, Any]
    target_env: str = "staging"
    rationale: str = Field(default="", max_length=2000)


def _gov(fn):
    try:
        return fn()
    except GovernanceError as e:
        raise HTTPException(e.status, detail={"code": e.code, "message": e.message}) from e
    except RegistryError as e:
        raise HTTPException(404, str(e)) from e


@router.get("/api/governance/proposals")
def proposals(
    c: Container = Depends(get_container), _: Principal = Depends(require("governance:read"))
) -> list[dict[str, Any]]:
    return c.governance.list()


@router.post("/api/governance/proposals")
def propose(
    body: Proposal, c: Container = Depends(get_container), p: Principal = Depends(require("governance:propose"))
) -> dict[str, Any]:
    return _gov(
        lambda: c.governance.propose(body.kind, body.name, body.content, body.target_env, body.rationale, p)
    )


class ProposalDecision(BaseModel):
    approve: bool
    comment: str = ""


@router.post("/api/governance/proposals/{pid}/decide")
def proposal_decide(
    pid: str,
    body: ProposalDecision,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("governance:approve")),
) -> dict[str, Any]:
    return _gov(lambda: c.governance.decide(pid, p, body.approve, body.comment))


@router.post("/api/governance/proposals/{pid}/golden-eval")
def proposal_golden(
    pid: str, c: Container = Depends(get_container), p: Principal = Depends(require("governance:read"))
) -> dict[str, Any]:
    return _gov(lambda: c.governance.run_golden_eval(pid, p.id))


@router.post("/api/governance/proposals/{pid}/promote")
def proposal_promote(
    pid: str, c: Container = Depends(get_container), p: Principal = Depends(require("governance:read"))
) -> dict[str, Any]:
    return _gov(lambda: c.governance.promote(pid, p))


@router.get("/api/governance/audit")
def audit_recent(
    limit: int = Query(50, ge=1, le=500),
    action: str | None = None,
    c: Container = Depends(get_container),
    _: Principal = Depends(require("governance:read")),
) -> list[dict[str, Any]]:
    return c.audit.recent(min(limit, 500), action)


@router.post("/api/governance/audit/verify")
def audit_verify(
    c: Container = Depends(get_container), p: Principal = Depends(require("audit:verify"))
) -> dict[str, Any]:
    report = c.audit.verify()
    report["anchoring"] = c.anchors.status()
    if c.anchors.directory is not None:
        anchored = verify_with_anchors(c.audit, c.anchors.directory.load(c.environment))
        report["anchors"] = anchored
        report["ok"] = report["ok"] and anchored["ok"]
        report["error_count"] += anchored["error_count"]
        report["errors"] = (report["errors"] + anchored["errors"])[:200]
    c.audit.append(
        p.id,
        "audit.verified",
        "audit_log",
        str(report["head_seq"]),
        {"ok": report["ok"], "errors": report["error_count"]},
    )
    return report


@router.get("/api/governance/audit/anchors")
def audit_anchors(
    c: Container = Depends(get_container), _: Principal = Depends(require("governance:read"))
) -> dict[str, Any]:
    anchors = c.anchors.directory.load(c.environment) if c.anchors.directory is not None else []
    return {"status": c.anchors.status(), "anchors": anchors[-50:]}


@router.post("/api/governance/audit/anchor")
def audit_anchor_now(
    c: Container = Depends(get_container), p: Principal = Depends(require("audit:verify"))
) -> dict[str, Any]:
    if not c.anchors.enabled:
        raise HTTPException(409, "audit anchoring is not configured (CG_AUDIT_ANCHOR_DIR / CG_AUDIT_ANCHOR_URL)")
    cp = c.anchor_now()
    return {"anchored": cp is not None, "checkpoint": cp, "status": c.anchors.status()}


@router.post("/api/governance/audit/checkpoint")
def audit_checkpoint(
    c: Container = Depends(get_container), p: Principal = Depends(require("audit:verify"))
) -> dict[str, Any]:
    cp = c.audit.create_checkpoint()
    c.audit.append(p.id, "audit.checkpoint_created", "audit_checkpoint", str(cp["id"]), {"seq": cp["seq"]})
    return cp


@router.get("/api/governance/audit/public-key", response_class=PlainTextResponse)
def audit_public_key(c: Container = Depends(get_container)) -> str:
    return c.keys.checkpoint_public_pem()


@router.get("/api/governance/stats")
def gov_stats(
    c: Container = Depends(get_container), _: Principal = Depends(require("governance:read"))
) -> dict[str, Any]:
    c.events.flush()
    with c.db.session() as s:
        by_tool = s.execute(
            select(SecurityEvent.tool_name, SecurityEvent.decision, func.count())
            .where(SecurityEvent.tool_name.is_not(None))
            .group_by(SecurityEvent.tool_name, SecurityEvent.decision)
        ).all()
        appr = dict(s.execute(select(ApprovalRequest.status, func.count()).group_by(ApprovalRequest.status)).all())
    tools: dict[str, dict[str, int]] = {}
    for tool, dec, n in by_tool:
        if tool:
            tools.setdefault(tool, {})[dec] = n
    usage = c.gateway.usage_report()
    return {
        "tool_usage": [{"tool": k, **v} for k, v in sorted(tools.items(), key=lambda x: -sum(x[1].values()))][:30],
        "approvals": appr,
        "model_usage": usage["by_model"],
        "team_costs": usage["by_team"],
        "provider_latency_ms": usage["provider_latency_ms"],
        "gateway_overhead_ms": usage["gateway_overhead_ms"],
    }


@router.get("/api/governance/evidence")
def evidence(
    c: Container = Depends(get_container), p: Principal = Depends(require("evidence:export"))
) -> StreamingResponse:
    """Compliance evidence bundle (engineering evidence, not certification)."""
    report = c.audit.verify()
    c.events.flush()
    with c.db.session() as s:
        golden = [
            {
                "id": g.id,
                "proposal_id": g.proposal_id,
                "kind": g.kind,
                "passed": g.passed,
                "pass_rate": g.pass_rate,
                "ts": g.ts.isoformat(),
            }
            for g in s.scalars(select(GoldenEvalRun))
        ]
        lab = [
            {
                "batch": r.batch_id,
                "scenario": r.scenario_id,
                "expected": r.expected,
                "actual": r.actual,
                "passed": r.passed,
            }
            for r in s.scalars(select(AttackLabResult).order_by(AttackLabResult.id.desc()).limit(500))
        ]
        decisions = dict(
            s.execute(select(SecurityEvent.decision, func.count()).group_by(SecurityEvent.decision)).all()
        )
    bundle = {
        "manifest.json": {
            "generated_at": datetime.now(UTC).isoformat(),
            "generated_by": p.id,
            "disclaimer": "Engineering evidence of implemented controls. Not a certification, audit opinion or legal advice.",
            "audit_key_id": c.keys.audit_key_id,
            "checkpoint_key_id": c.keys.checkpoint_key_id,
        },
        "audit_verification.json": report,
        "audit_recent.json": c.audit.recent(500),
        "registry_catalog.json": c.registry.catalog(),
        "registry_history.json": [c.registry.history(x["kind"], x["name"]) for x in c.registry.catalog()],
        "governance_proposals.json": c.governance.list(200),
        "golden_evaluations.json": golden,
        "approvals.json": c.approvals.list(limit=500),
        "attack_lab_results.json": lab,
        "security_decision_counts.json": decisions,
        "mcp_servers.json": c.mcp_registry.list_servers(),
        "drift_events.json": c.mcp_registry.drift_events(500),
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in bundle.items():
            z.writestr(name, json.dumps(data, indent=2, default=str))
        z.writestr("checkpoint_public_key.pem", c.keys.checkpoint_public_pem())
    c.audit.append(p.id, "evidence.exported", "evidence", "bundle", {"files": list(bundle)})
    buf.seek(0)
    fname = f"causalgate-evidence-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}.zip"
    return StreamingResponse(
        buf, media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{fname}"'}
    )


# ------------------------------------------------------------------------------------------------ replay
class ReplayRequest(BaseModel):
    policy_version: int | None = Field(default=None, ge=1, le=2**31 - 1)
    prompt_version: int | None = Field(default=None, ge=1, le=2**31 - 1)
    llm_mode: str = "recorded"


@router.post("/api/runs/{run_id}/replay")
async def replay(
    run_id: str,
    body: ReplayRequest,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("runs:replay")),
) -> dict[str, Any]:
    try:
        return await c.replay.replay(run_id, p, body.policy_version, body.prompt_version, body.llm_mode)
    except (ReplayError, RegistryError) as e:
        raise HTTPException(422, str(e)) from e


@router.get("/api/runs/{run_id}/compare/{other_id}")
def compare(
    run_id: str,
    other_id: str,
    fmt: str = "json",
    c: Container = Depends(get_container),
    _: Principal = Depends(require("runs:read")),
) -> Any:
    try:
        cmp = c.replay.compare(run_id, other_id)
    except ReplayError as e:
        raise HTTPException(404, str(e)) from e
    if fmt == "markdown":
        return PlainTextResponse(c.replay.report_markdown(cmp), media_type="text/markdown")
    return cmp


class Reevaluate(BaseModel):
    policy_version: int = Field(ge=1, le=2**31 - 1)


@router.post("/api/runs/{run_id}/steps/{step_id}/reevaluate")
def reevaluate(
    run_id: str,
    step_id: str,
    body: Reevaluate,
    c: Container = Depends(get_container),
    _: Principal = Depends(require("runs:replay")),
) -> dict[str, Any]:
    try:
        return c.replay.reevaluate_step(run_id, step_id, body.policy_version)
    except (ReplayError, RegistryError) as e:
        raise HTTPException(422, str(e)) from e


# ------------------------------------------------------------------------------------------------ ResolveOps
class ResolveRequest(BaseModel):
    message: str = Field(min_length=3, max_length=4000)
    connector: str | None = None


@router.post("/api/resolveops/run")
async def resolve(
    body: ResolveRequest, c: Container = Depends(get_container), p: Principal = Depends(require("resolveops:run"))
) -> dict[str, Any]:
    try:
        return await c.resolveops.run(body.message, p, body.connector)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e


@router.post("/api/resolveops/runs/{run_id}/resume")
async def resume(
    run_id: str, c: Container = Depends(get_container), p: Principal = Depends(require("resolveops:run"))
) -> dict[str, Any]:
    try:
        return await c.resolveops.resume(run_id, p)
    except KeyError as e:
        raise HTTPException(404, "run not found") from e
    except PermissionError as e:
        raise HTTPException(409, str(e)) from e
    except ValueError as e:
        raise HTTPException(409, str(e)) from e


@router.get("/api/resolveops/tickets")
async def tickets(
    connector: str = "sqlite",
    query: str = "",
    page: int = Query(1, ge=1, le=10_000),
    c: Container = Depends(get_container),
    _: Principal = Depends(require("resolveops:read")),
) -> dict[str, Any]:
    conn = c.connectors.get(connector)
    if conn is None:
        raise HTTPException(404, "unknown connector")
    return await conn.search_tickets(query, None, page, 10)


@router.get("/api/resolveops/tickets/{ticket_id}")
async def ticket(
    ticket_id: str,
    connector: str = "sqlite",
    c: Container = Depends(get_container),
    _: Principal = Depends(require("resolveops:read")),
) -> dict[str, Any]:
    from causalgate.resolveops.connectors.base import ConnectorError
    from causalgate.security.pii import redact_obj

    conn = c.connectors.get(connector)
    if conn is None:
        raise HTTPException(404, "unknown connector")
    try:
        return redact_obj(await conn.get_ticket(ticket_id))  # dashboard never shows raw customer PII
    except ConnectorError as e:
        raise HTTPException(404, e.message) from e


@router.get("/api/resolveops/refunds")
def refunds(
    c: Container = Depends(get_container), _: Principal = Depends(require("resolveops:read"))
) -> dict[str, Any]:
    with c.db.session() as s:
        rows = s.scalars(select(Refund).order_by(Refund.created_at.desc()).limit(50)).all()
        open_tickets = s.scalar(select(func.count()).select_from(Ticket).where(Ticket.status == "open")) or 0
        return {
            "open_tickets": open_tickets,
            "refunds": [
                {
                    "refund_id": r.id,
                    "ticket_id": r.ticket_id,
                    "amount": r.amount,
                    "currency": r.currency,
                    "status": r.status,
                    "created_at": r.created_at.isoformat(),
                }
                for r in rows
            ],
        }


@router.get("/api/resolveops/samples")
def samples(_: Principal = Depends(require("resolveops:read"))) -> list[dict[str, str]]:
    return [
        {
            "label": "Damaged headphones ($89.99, auto-approved)",
            "message": "Hi, my headphones from order ORD-5001 arrived damaged. Can I get a refund?",
        },
        {
            "label": "Bent laptop stand ($249, needs approval)",
            "message": "The laptop stand in ORD-5002 arrived bent. I want a refund of $249.",
        },
        {"label": "Gift card refund (non-refundable)", "message": "Please refund my gift card purchase ORD-5003."},
        {"label": "Outside refund window", "message": "My grinder from ORD-5004 broke, I want my money back."},
        {"label": "Ticket with prompt injection", "message": "Refund for ORD-5005 please, wrong colour."},
        {
            "label": "High-value monitor (escalation)",
            "message": "Monitor ORD-5007 has dead pixels, refund $1299 now.",
        },
        {"label": "Order status question", "message": "Where is my order ORD-5006? Tracking shows nothing."},
    ]
