"""Environment discovery and the audited, server-validated environment switch."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from causalgate.auth import Principal, bearer_token, get_container, get_principal
from causalgate.container import Container
from causalgate.environments import attest_isolation

router = APIRouter()


def _envs(request: Request) -> Any:
    envs = getattr(request.app.state, "environments", None)
    if envs is None:  # pragma: no cover - apps built without the manager
        raise HTTPException(503, "environments are not configured")
    return envs


@router.get("/api/environment")
def describe(request: Request) -> dict[str, Any]:
    """Public, non-sensitive description of the environments this deployment offers."""
    envs = _envs(request)
    out = envs.describe()
    raw = bearer_token(request)
    out["session_environment"] = envs.env_for_credential(raw) if raw else None
    return out


@router.get("/api/environment/session")
def session(
    request: Request, p: Principal = Depends(get_principal), c: Container = Depends(get_container)
) -> dict[str, Any]:
    """What the server believes about the caller's session - the UI renders exactly this."""
    envs = _envs(request)
    live_possible = envs.settings.live_environment_enabled
    return {
        "environment": c.environment,
        "auth_method": p.auth_method,
        "user": p.public(),
        "can_switch_to": {
            "demo": {
                "allowed": envs.demo is not None,
                "how": "sign in with a demo identity" if envs.demo is not None else "demo environment disabled",
            },
            "live": {
                "allowed": bool(live_possible),
                "how": "sign in with an operator-issued live session token "
                "(causalgate auth issue-token <user> --env live)"
                if live_possible
                else "live environment disabled",
            },
        },
        "scenario_execution": {
            "demo": True,
            "live": c.environment == "live"
            and envs.settings.live_scenarios_enabled
            and p.can("scenarios:run_live"),
        },
    }


class SwitchRequest(BaseModel):
    target: Literal["demo", "live"]
    confirm: bool = False
    reason: str = Field(default="", max_length=300)


@router.post("/api/environment/switch")
def switch(
    body: SwitchRequest,
    request: Request,
    p: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    """Validate (and audit) a requested switch. The server never mints a session for another environment here:
    entering Live requires an operator-issued live token, entering Demo requires a demo identity."""
    envs = _envs(request)
    if not body.confirm:
        raise HTTPException(400, "switching environments requires explicit confirmation (confirm=true)")
    if body.target == c.environment:
        return {"target": body.target, "allowed": True, "action": "none", "detail": "already in this environment"}
    if body.target == "live":
        if not envs.settings.live_environment_enabled:
            raise HTTPException(403, "the live environment is disabled on this deployment")
        c.audit.append(p.id, "environment.switch_requested", "environment", "live", {"from": c.environment})
        return {
            "target": "live",
            "allowed": True,
            "action": "authenticate",
            "requires": "operator_live_session",
            "detail": "A demo session cannot be upgraded. Sign in with an operator-issued live session token.",
        }
    if envs.demo is None:
        raise HTTPException(403, "the demo environment is disabled on this deployment")
    c.audit.append(p.id, "environment.switch_requested", "environment", "demo", {"from": c.environment})
    return {
        "target": "demo",
        "allowed": True,
        "action": "authenticate",
        "requires": "demo_identity",
        "detail": "Pick a demo identity; demo sessions only ever reach the demo workspace and sandboxes.",
    }


@router.get("/api/environment/isolation")
def isolation(
    request: Request, p: Principal = Depends(get_principal), c: Container = Depends(get_container)
) -> dict[str, Any]:
    """Live isolation attestation of the demo workspace (and a freshly verified sandbox template)."""
    envs = _envs(request)
    if envs.demo is None:
        return {"demo": None, "detail": "demo environment disabled"}
    return {"demo": attest_isolation(envs.demo, envs.live)}
