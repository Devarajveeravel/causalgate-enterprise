"""Session management: logout, list sessions, revoke one session or every session of a user."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from causalgate.auth import Principal, get_container, get_principal, require
from causalgate.container import Container

router = APIRouter()


class RevokeUser(BaseModel):
    user_id: str = Field(min_length=1, max_length=64)
    reason: str = Field(default="revoked by administrator", max_length=200)


@router.post("/api/auth/logout")
def logout(p: Principal = Depends(get_principal), c: Container = Depends(get_container)) -> dict[str, Any]:
    """Revoke the calling session. Tokens without a session id (internal, pre-1.3) cannot be logged out singly."""
    if not p.session_id:
        raise HTTPException(400, "this token has no session id; use sign-out-everywhere instead")
    revoked = c.sessions.revoke(p.session_id, by=p.id, reason="logout")
    if not p.visitor:
        c.audit.append(p.id, "auth.logout", "session", p.session_id, {"environment": c.environment})
    return {"revoked": revoked, "session_id": p.session_id}


@router.get("/api/auth/sessions")
def my_sessions(
    p: Principal = Depends(get_principal), c: Container = Depends(get_container)
) -> list[dict[str, Any]]:
    """The caller's own active sessions (public-demo visitors see only the current one)."""
    if p.visitor:
        row = c.sessions.get(p.session_id) if p.session_id else None
        return [row | {"current": True}] if row else []
    return [r | {"current": r["jti"] == p.session_id} for r in c.sessions.list(user_id=p.id)]


@router.post("/api/auth/sessions/revoke-mine")
def revoke_mine(p: Principal = Depends(get_principal), c: Container = Depends(get_container)) -> dict[str, Any]:
    """Sign out everywhere: every session of the caller, including the current one."""
    if p.visitor:
        raise HTTPException(403, "public-demo visitors can only log out of their own session")
    n = c.sessions.revoke_user(p.id, by=p.id, reason="sign out everywhere")
    c.audit.append(p.id, "auth.revoke_all", "user", p.id, {"sessions": n, "environment": c.environment})
    return {"revoked_sessions": n}


@router.get("/api/admin/sessions")
def all_sessions(
    user_id: str | None = None,
    include_inactive: bool = False,
    p: Principal = Depends(require("sessions:manage")),
    c: Container = Depends(get_container),
) -> list[dict[str, Any]]:
    return c.sessions.list(user_id=user_id, active_only=not include_inactive)


@router.post("/api/admin/sessions/{jti}/revoke")
def revoke_session(
    jti: str, p: Principal = Depends(require("sessions:manage")), c: Container = Depends(get_container)
) -> dict[str, Any]:
    if not c.sessions.revoke(jti, by=p.id, reason="revoked by administrator"):
        raise HTTPException(404, "no active session with that id")
    c.audit.append(p.id, "auth.session_revoked", "session", jti, {"environment": c.environment})
    return {"revoked": True, "session_id": jti}


@router.post("/api/admin/sessions/revoke-user")
def revoke_user(
    body: RevokeUser, p: Principal = Depends(require("sessions:manage")), c: Container = Depends(get_container)
) -> dict[str, Any]:
    n = c.sessions.revoke_user(body.user_id, by=p.id, reason=body.reason)
    c.audit.append(
        p.id, "auth.user_sessions_revoked", "user", body.user_id, {"sessions": n, "reason": body.reason}
    )
    return {"revoked_sessions": n, "user_id": body.user_id}
