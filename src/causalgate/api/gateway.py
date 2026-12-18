"""OpenAI-compatible gateway endpoints and gateway administration."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from causalgate.auth import Principal, get_container, require
from causalgate.container import Container
from causalgate.gateway.providers import ChatCompletionRequest
from causalgate.gateway.service import GatewayError

router = APIRouter()


def _error(e: GatewayError) -> JSONResponse:
    return JSONResponse(
        status_code=e.status_code, content={"error": {"type": e.code, "message": e.message, "details": e.details}}
    )


@router.post("/v1/chat/completions", response_model=None)
async def chat_completions(
    req: ChatCompletionRequest, request: Request, c: Container = Depends(get_container)
) -> JSONResponse | dict[str, Any]:
    auth = request.headers.get("authorization", "")
    raw = auth[7:].strip() if auth.lower().startswith("bearer ") else None
    key = c.gateway.authenticate(raw)
    if key is None:
        return JSONResponse(
            status_code=401,
            content={
                "error": {"type": "invalid_api_key", "message": "a valid CausalGate virtual key is required"}
            },
        )
    mode = request.headers.get("x-causalgate-cache", "auto").lower()
    try:
        resp = await c.gateway.complete(
            key, req, cache_mode=mode if mode in ("auto", "force", "bypass") else "auto"
        )
    except GatewayError as e:
        return _error(e)
    meta = resp["causalgate"]
    return JSONResponse(
        content=resp,
        headers={
            "x-causalgate-cache": str(meta["cache"]),
            "x-causalgate-model": str(meta.get("model_used")),
            "x-causalgate-latency-ms": str(meta["latency_ms"]),
        },
    )


@router.get("/v1/models")
def models(c: Container = Depends(get_container)) -> dict[str, Any]:
    _, cfg = c.gateway.routing()
    return {
        "object": "list",
        "data": [{"id": "auto", "object": "model", "owned_by": "causalgate-router"}]
        + [{"id": k, "object": "model", "owned_by": v["provider"]} for k, v in cfg["models"].items()],
    }


@router.get("/api/gateway/status")
async def status(
    c: Container = Depends(get_container), _: Principal = Depends(require("gateway:read"))
) -> dict[str, Any]:
    return await c.gateway.status()


@router.get("/api/gateway/usage")
def usage(
    c: Container = Depends(get_container), _: Principal = Depends(require("gateway:read"))
) -> dict[str, Any]:
    return c.gateway.usage_report()


@router.get("/api/gateway/keys")
def list_keys(
    c: Container = Depends(get_container), _: Principal = Depends(require("gateway:read"))
) -> list[dict[str, Any]]:
    return c.gateway.list_keys()


class KeyCreate(BaseModel):
    team: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=64)
    token_budget: int | None = Field(default=None, ge=1, le=10**12)
    request_budget: int | None = Field(default=None, ge=1, le=10**12)
    allowed_models: list[str] = Field(default_factory=list)


@router.post("/api/gateway/keys")
def create_key(
    body: KeyCreate, c: Container = Depends(get_container), p: Principal = Depends(require("gateway:manage"))
) -> dict[str, Any]:
    return c.gateway.create_key(
        body.team, body.name, p.id, body.token_budget, body.request_budget, body.allowed_models
    )


@router.post("/api/gateway/keys/{key_id}/revoke")
def revoke_key(
    key_id: str, c: Container = Depends(get_container), p: Principal = Depends(require("gateway:manage"))
) -> dict[str, Any]:
    if not c.gateway.revoke_key(key_id, p.id):
        raise HTTPException(404, "key not found or already revoked")
    return {"revoked": key_id}


class Playground(BaseModel):
    key_id: str
    request: ChatCompletionRequest
    cache_mode: str = "auto"


@router.post("/api/gateway/playground", response_model=None)
async def playground(
    body: Playground, c: Container = Depends(get_container), p: Principal = Depends(require("gateway:use"))
) -> JSONResponse | dict[str, Any]:
    key = c.gateway.key_info(body.key_id)
    if key is None:
        raise HTTPException(404, "key not found or revoked")
    try:
        resp = await c.gateway.complete(key, body.request, cache_mode=body.cache_mode)
    except GatewayError as e:
        return _error(e)
    c.audit.append(
        p.id,
        "gateway.playground_request",
        "virtual_key",
        key.id,
        {"model": body.request.model, "cache": resp["causalgate"]["cache"]},
    )
    return resp


class Faults(BaseModel):
    model: str
    statuses: list[int] = Field(min_length=1, max_length=20)


@router.post("/api/gateway/faults")
def inject_faults(
    body: Faults, c: Container = Depends(get_container), p: Principal = Depends(require("gateway:manage"))
) -> dict[str, Any]:
    if c.settings.env == "production":
        raise HTTPException(403, "fault injection is disabled in production")
    c.gateway.mock.inject_faults(body.model, body.statuses)
    c.audit.append(p.id, "gateway.faults_injected", "model", body.model, {"statuses": body.statuses})
    return {"pending_faults": c.gateway.mock.pending_faults()}


@router.post("/api/gateway/circuits/reset")
def reset_circuits(
    c: Container = Depends(get_container), p: Principal = Depends(require("gateway:manage"))
) -> dict[str, Any]:
    c.gateway.circuits.reset()
    c.gateway.mock.clear_faults()
    c.audit.append(p.id, "gateway.circuits_reset", "gateway", "circuits", {})
    return {"ok": True}


@router.post("/api/gateway/cache/clear")
def clear_cache(
    c: Container = Depends(get_container), p: Principal = Depends(require("gateway:manage"))
) -> dict[str, Any]:
    c.gateway.cache.clear()
    c.audit.append(p.id, "gateway.cache_cleared", "gateway", "cache", {})
    return {"ok": True}
