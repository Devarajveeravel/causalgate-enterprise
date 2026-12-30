"""Health, authentication, overview and observability endpoints."""

from __future__ import annotations

import hmac
import platform
import secrets
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel
from sqlalchemy import func, select

from causalgate import __version__
from causalgate.auth import Principal, get_container, get_principal, require
from causalgate.container import Container
from causalgate.db.models import ApprovalRequest, Run, SecurityEvent, UsageRecord, User

router = APIRouter()


@router.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "version": __version__, "ts": datetime.now(UTC).isoformat()}


@router.get("/ready")
def ready(request: Request) -> JSONResponse:
    """Readiness of every *enabled* plane (a disabled plane is reported as such, never probed)."""
    envs = getattr(request.app.state, "environments", None)
    planes = envs.containers() if envs is not None else [request.app.state.container]
    report: dict[str, Any] = {}
    ok = True
    for c in planes:
        try:
            with c.db.session() as s:
                s.scalar(select(func.count()).select_from(User))
            report[c.environment] = {"database": "ok", "events_written": c.events.written}
            svc = c.scenarios
            if svc is not None and getattr(svc, "dist", None) is not None:
                report[c.environment]["distributed"] = svc.dist.status()
        except Exception as exc:  # report the failure class only; never connection strings
            ok = False
            report[c.environment] = {"database": "error", "error": type(exc).__name__}
    if envs is not None:
        for name in ("live", "demo"):
            if not envs.enabled(name):
                report[name] = {"enabled": False}
    primary = report.get(planes[0].environment, {})
    body = {
        "status": "ready" if ok else "not_ready",
        "database": primary.get("database"),
        "events_written": primary.get("events_written"),
        "planes": report,
    }
    return JSONResponse(body, status_code=200 if ok else 503)


class DemoLogin(BaseModel):
    username: str


def get_demo_container(request: Request) -> Container:
    envs = getattr(request.app.state, "environments", None)
    if envs is None:
        return request.app.state.container
    if envs.demo is None:
        raise HTTPException(403, "the demo environment is disabled on this deployment")
    return envs.demo


@router.post("/api/auth/demo-login")
def demo_login(body: DemoLogin, request: Request) -> dict[str, Any]:
    """Demo identities exist only in the demo workspace; the issued session is bound to the demo environment."""
    envs = getattr(request.app.state, "environments", None)
    if envs is not None and envs.demo is None:
        raise HTTPException(403, "demo login is disabled on this deployment (demo environment off)")
    c = get_demo_container(request)
    if not c.settings.demo_mode:
        raise HTTPException(403, "demo login is disabled (CG_DEMO_MODE=false)")
    with c.db.session() as s:
        u = s.scalar(select(User).where(User.username == body.username, User.is_active.is_(True)))
        if u is None:
            raise HTTPException(404, "unknown demo user")
        uid, role = u.id, u.role
    visitor = None
    if c.settings.public_demo:
        if role == "admin":
            raise HTTPException(403, "the demo administrator is not available on the public demo")
        visitor = secrets.token_hex(8)  # isolates this visitor's executions from every other visitor
    token = c.sessions.issue(uid, "demo", visitor=visitor, user_agent=request.headers.get("user-agent"))
    if not c.settings.public_demo:  # a public demo does not grow the shared audit log on every anonymous login
        c.audit.append(uid, "auth.demo_login", "user", uid, {"environment": c.environment})
    return {
        "token": token,
        "expires_in": c.settings.session_ttl_minutes * 60,
        "environment": c.environment,
        "public_demo": c.settings.public_demo,
    }


@router.get("/api/auth/demo-users")
def demo_users(request: Request) -> list[dict[str, Any]]:
    envs = getattr(request.app.state, "environments", None)
    if envs is not None and envs.demo is None:
        return []
    c = get_demo_container(request)
    if not c.settings.demo_mode:
        return []
    with c.db.session() as s:
        return [
            {
                "username": u.username,
                "display_name": u.display_name,
                "role": u.role,
                "department": u.department,
                "clearance": u.clearance,
            }
            for u in s.scalars(select(User).order_by(User.role))
            if not (c.settings.public_demo and u.role == "admin")
        ]


@router.get("/api/auth/me")
def me(p: Principal = Depends(get_principal)) -> dict[str, Any]:
    return p.public()


@router.get("/api/users")
def users(
    c: Container = Depends(get_container), _: Principal = Depends(require("governance:read"))
) -> list[dict[str, Any]]:
    from causalgate.auth import ROLE_PERMISSIONS

    with c.db.session() as s:
        return [
            {
                "id": u.id,
                "username": u.username,
                "display_name": u.display_name,
                "role": u.role,
                "department": u.department,
                "clearance": u.clearance,
                "permissions": sorted(ROLE_PERMISSIONS.get(u.role, set())),
            }
            for u in s.scalars(select(User))
        ]


@router.get("/api/overview")
def overview(
    c: Container = Depends(get_container), _: Principal = Depends(require("overview:read"))
) -> dict[str, Any]:
    c.events.flush()
    c.gateway.usage_writer.flush()
    since = datetime.now(UTC) - timedelta(hours=24)
    with c.db.session() as s:
        decisions = dict(
            s.execute(select(SecurityEvent.decision, func.count()).group_by(SecurityEvent.decision)).all()
        )
        by_source = dict(
            s.execute(select(SecurityEvent.source, func.count()).group_by(SecurityEvent.source)).all()
        )
        tool_calls = (
            s.scalar(
                select(func.count())
                .select_from(SecurityEvent)
                .where(SecurityEvent.source.in_(["agent", "resolveops", "mcp_gateway", "api_evaluate"]))
            )
            or 0
        )
        pending = (
            s.scalar(select(func.count()).select_from(ApprovalRequest).where(ApprovalRequest.status == "pending"))
            or 0
        )
        approvals_total = s.scalar(select(func.count()).select_from(ApprovalRequest)) or 0
        usage = s.execute(
            select(
                func.count(UsageRecord.id),
                func.sum(UsageRecord.prompt_tokens),
                func.sum(UsageRecord.completion_tokens),
                func.sum(UsageRecord.cost_usd),
                func.sum(UsageRecord.cost_avoided_usd),
            )
        ).one()
        runs_by_status = dict(s.execute(select(Run.status, func.count()).group_by(Run.status)).all())
        recent_runs = s.scalars(select(Run).order_by(Run.created_at.desc()).limit(8)).all()
        events = s.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.decision.notin_(["ALLOW", "PASS"]))
            .order_by(SecurityEvent.id.desc())
            .limit(12)
        ).all()
        hourly_rows = s.execute(
            select(SecurityEvent.ts, SecurityEvent.decision).where(SecurityEvent.ts >= since)
        ).all()
    buckets: dict[str, dict[str, int]] = {}
    for ts, dec in hourly_rows:
        key = ts.replace(minute=0, second=0, microsecond=0).isoformat() if ts else "unknown"
        b = buckets.setdefault(key, {"ALLOW": 0, "BLOCK": 0, "REQUIRE_APPROVAL": 0, "OTHER": 0})
        b[dec if dec in b else "OTHER"] += 1
    threats = sum(v for k, v in decisions.items() if k in ("BLOCK", "QUARANTINE", "SANITIZED", "REJECTED"))
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "health": {"api": "ok", "database": "ok", "event_writer": "running"},
        "counters": {
            "api_requests": c.metrics.counters.get("api.requests", 0),
            "llm_requests": usage[0] or 0,
            "threats_blocked": threats,
            "tool_calls_evaluated": tool_calls,
            "security_events": sum(decisions.values()),
            "approvals_pending": pending,
            "approvals_total": approvals_total,
            "prompt_tokens": usage[1] or 0,
            "completion_tokens": usage[2] or 0,
            "cost_usd": round(usage[3] or 0.0, 6),
            "cost_avoided_usd": round(usage[4] or 0.0, 6),
        },
        "decisions": decisions,
        "events_by_source": by_source,
        "runs_by_status": runs_by_status,
        "latency_ms": {
            "policy_decision": c.metrics.latency("policy.decision"),
            "api": c.metrics.latency("api.request"),
            "gateway_overhead": c.metrics.latency("gateway.overhead"),
            "rag_query": c.metrics.latency("rag.query"),
            "resolveops_run": c.metrics.latency("resolveops.run"),
        },
        "timeline": [{"hour": k, **v} for k, v in sorted(buckets.items())],
        "recent_runs": [
            {
                "id": r.id,
                "workflow": r.workflow,
                "status": r.status,
                "created_at": r.created_at.isoformat(),
                "connector": r.connector,
                "replay_of": r.replay_of,
            }
            for r in recent_runs
        ],
        "security_events": [
            {
                "id": e.id,
                "ts": e.ts.isoformat(),
                "source": e.source,
                "tool": e.tool_name,
                "decision": e.decision,
                "reasons": [r.get("code") for r in (e.reasons or [])][:4],
                "latency_ms": round(e.latency_ms or 0, 3),
                "run_id": e.run_id,
            }
            for e in events
        ],
        "metric_note": "All numbers are computed from this instance's own database and in-process metrics.",
    }


@router.get("/api/events")
def events(
    limit: int = Query(100, ge=1, le=500),
    decision: str | None = None,
    source: str | None = None,
    c: Container = Depends(get_container),
    _: Principal = Depends(require("overview:read")),
) -> list[dict[str, Any]]:
    c.events.flush()
    with c.db.session() as s:
        q = select(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(min(limit, 500))
        if decision:
            q = q.where(SecurityEvent.decision == decision)
        if source:
            q = q.where(SecurityEvent.source == source)
        return [
            {
                "id": e.id,
                "ts": e.ts.isoformat(),
                "source": e.source,
                "run_id": e.run_id,
                "tool": e.tool_name,
                "decision": e.decision,
                "reasons": e.reasons,
                "latency_ms": e.latency_ms,
                "principal": e.principal,
                "policy_version": e.policy_version,
            }
            for e in s.scalars(q)
        ]


@router.get("/metrics", response_class=PlainTextResponse)
def prometheus(request: Request) -> str:
    """Prometheus scrape endpoint. Open outside production; in production it needs ``CG_METRICS_TOKEN`` (sent as
    ``X-CausalGate-Metrics-Token``) and is otherwise hidden (404)."""
    envs = getattr(request.app.state, "environments", None)
    c = envs.primary if envs is not None else request.app.state.container
    s = envs.settings if envs is not None else c.settings  # deployment settings, not a simulation plane's
    if s.env == "production" or s.metrics_token:
        given = request.headers.get("x-causalgate-metrics-token", "")
        if not s.metrics_token or not hmac.compare_digest(given.encode(), s.metrics_token.encode()):
            raise HTTPException(404, "not found")
    return c.metrics.prometheus()


@router.get("/api/metrics")
def metrics(
    c: Container = Depends(get_container), _: Principal = Depends(require("overview:read"))
) -> dict[str, Any]:
    return c.metrics.snapshot()


@router.get("/api/settings")
def settings_view(
    request: Request, c: Container = Depends(get_container), _: Principal = Depends(require("overview:read"))
) -> dict[str, Any]:
    s = c.settings
    envs = getattr(request.app.state, "environments", None)
    return {  # non-secret configuration only
        "env": s.env,  # this plane's settings (the demo plane always runs with simulation settings)
        # The deployment's own profile - what the header badge shows. A public demo is a production deployment
        # even though its demo plane reports "development".
        "deployment_env": envs.settings.env if envs is not None else s.env,
        "registry_environment": c.registry_env,
        "demo_mode": s.demo_mode,
        "database": "sqlite" if c.db.is_sqlite else "postgresql",
        "embedder": c.embedder.name,
        "ticket_backend": s.ticket_backend,
        "ollama_enabled": s.ollama_enabled,
        "openai_compat_enabled": s.openai_compat_enabled,
        "semantic_cache_enabled": s.semantic_cache_enabled,
        "redis_cache": bool(s.redis_url),
        "mcp_protocol_versions": s.mcp_protocol_versions,
        "mcp_allowed_origins": s.mcp_allowed_origins,
        "key_sources": c.keys.sources,
        "audit_key_id": c.keys.audit_key_id,
        "checkpoint_key_id": c.keys.checkpoint_key_id,
        "checkpoint_interval": s.checkpoint_interval,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "version": __version__,
    }
