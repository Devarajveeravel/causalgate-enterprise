"""OIDC single sign-on endpoints for the Live control plane. See ``causalgate.oidc`` for the security model."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from causalgate.container import Container
from causalgate.oidc import OidcClient, OidcError

router = APIRouter()
log = logging.getLogger(__name__)


class Completion(BaseModel):
    code: str = Field(min_length=20, max_length=100)


def _live(request: Request) -> Container:
    envs = getattr(request.app.state, "environments", None)
    c = envs.live if envs is not None else request.app.state.container
    if c is None or c.environment != "live":
        raise HTTPException(404, "single sign-on is available only on the live control plane")
    return c


def _client(c: Container) -> OidcClient:
    client = getattr(c, "oidc", None)
    if client is None or not client.enabled:
        raise HTTPException(404, "single sign-on is not configured (CG_OIDC_ISSUER / CLIENT_ID / REDIRECT_URI)")
    return client


def _front(c: Container, path: str) -> str:
    return f"{c.settings.oidc_frontend_url.rstrip('/')}{path}"


@router.get("/api/auth/oidc/config")
def oidc_config(request: Request) -> dict[str, Any]:
    envs = getattr(request.app.state, "environments", None)
    c = envs.live if envs is not None else request.app.state.container
    client = getattr(c, "oidc", None) if c is not None else None
    enabled = bool(client and client.enabled and not client.config_problems())
    return {"enabled": enabled, "login_path": "/api/auth/oidc/login" if enabled else None}


@router.get("/api/auth/oidc/login")
async def oidc_login(request: Request, next: str | None = None) -> RedirectResponse:
    c = _live(request)
    client = _client(c)
    problems = client.config_problems()
    if problems:
        raise HTTPException(503, "; ".join(problems))
    try:
        url = await client.begin(c, next)
    except OidcError as exc:
        raise HTTPException(exc.status, exc.public) from exc
    return RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store"})


@router.get("/api/auth/oidc/callback")
async def oidc_callback(
    request: Request, code: str | None = None, state: str | None = None, error: str | None = None
) -> RedirectResponse:
    c = _live(request)
    client = _client(c)
    headers = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
    if error or not code or not state:
        reason = "the identity provider did not complete the sign-in" if not error else f"provider error: {error}"
        return RedirectResponse(_front(c, f"/sso#error={quote(reason[:200])}"), 302, headers=headers)
    try:
        completion, next_path = await client.callback(c, code, state)
    except OidcError as exc:
        log.info("OIDC sign-in refused: %s", exc.public)
        return RedirectResponse(_front(c, f"/sso#error={quote(exc.public)}"), 302, headers=headers)
    except Exception:  # provider unreachable, malformed JSON, ... never leak details to the browser
        log.exception("OIDC callback failed")
        return RedirectResponse(_front(c, "/sso#error=sign-in%20failed"), 302, headers=headers)
    return RedirectResponse(_front(c, f"/sso#code={completion}&next={quote(next_path)}"), 302, headers=headers)


@router.post("/api/auth/oidc/complete")
def oidc_complete(body: Completion, request: Request) -> dict[str, Any]:
    c = _live(request)
    client = _client(c)
    try:
        result = client.complete(c, body.code, request.headers.get("user-agent"))
    except OidcError as exc:
        raise HTTPException(exc.status, exc.public) from exc
    return result | {"environment": "live"}
