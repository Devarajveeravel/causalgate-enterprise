"""FastAPI application factory."""

from __future__ import annotations

import contextlib
import logging
import os
import time
from collections.abc import AsyncIterator
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from causalgate import __version__, telemetry
from causalgate.api import assurance as assurance_api
from causalgate.api import core, environment, gateway, knowledge, scenarios, security
from causalgate.api import interactive as interactive_api
from causalgate.api import oidc as oidc_api
from causalgate.api import sessions as sessions_api
from causalgate.config import Settings, get_settings
from causalgate.container import Container
from causalgate.environments import EnvironmentManager, EnvironmentMcpDispatcher
from causalgate.governance.registry import RegistryError
from causalgate.lease import ProcessLease
from causalgate.telemetry import TracingMiddleware

log = logging.getLogger("causalgate")


_SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
]
# Production only: hosted platforms without your own edge (Render) would otherwise send no HSTS. Browsers ignore the
# header on plain HTTP, so a private HTTP deployment is unaffected; the nginx edge hides this copy and sets its own.
_HSTS = (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
# Strict CSP for the dashboard and API. FastAPI's interactive docs load Swagger UI from a CDN, so they are exempt.
_CSP = (
    b"content-security-policy",
    b"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
    b"font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; "
    b"object-src 'none'",
)
_CSP_EXEMPT = ("/docs", "/redoc")


class BodyLimitMiddleware:
    """Rejects request bodies above ``limit`` bytes with 413, by Content-Length and while streaming (chunked)."""

    def __init__(self, app: ASGIApp, limit: int):
        self.app = app
        self.limit = limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or self.limit <= 0:
            await self.app(scope, receive, send)
            return
        for k, v in scope.get("headers", []):
            if k == b"content-length":
                try:
                    if int(v) > self.limit:
                        await _reject_413(send, self.limit)
                        return
                except ValueError:
                    await _reject_413(send, self.limit)
                    return
        seen = 0
        started = False
        rejected = False

        async def limited_receive() -> Message:
            nonlocal seen, started, rejected
            if rejected:
                return {"type": "http.disconnect"}
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > self.limit:
                    # Answer 413 ourselves and tell the app the client went away; frameworks often turn body-read
                    # exceptions into 400s, so raising here would not reliably produce a 413.
                    rejected = True
                    if not started:
                        started = True
                        await _reject_413(send, self.limit)
                    return {"type": "http.disconnect"}
            return msg

        async def guarded_send(message: Message) -> None:
            nonlocal started
            if rejected:
                return  # the 413 has been sent; drop whatever the app produces after the disconnect
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except Exception:
            if not rejected:  # only failures caused by our own disconnect after a 413 are swallowed
                raise


async def _reject_413(send: Send, limit: int) -> None:
    body = f'{{"error":"request_too_large","limit_bytes":{limit}}}'.encode()
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})


class ObserveMiddleware:
    """Pure ASGI middleware (cheaper than BaseHTTPMiddleware): request metrics + security headers."""

    def __init__(self, app: ASGIApp, container: Container, hsts: bool = False):
        self.app = app
        self.c = container
        # ``hsts`` comes from the deployment settings: a demo plane always runs with simulation settings
        # (env=development), so the plane's own settings cannot say whether the deployment is in production.
        self.headers = [*_SECURITY_HEADERS, *([_HSTS] if hsts else [])]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        t0 = time.perf_counter()
        path: str = scope.get("path", "")

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                ms = (time.perf_counter() - t0) * 1000
                headers = list(message.get("headers", []))
                headers.extend(self.headers)
                if not path.startswith(_CSP_EXEMPT):
                    headers.append(_CSP)
                headers.append((b"server-timing", f"app;dur={ms:.2f}".encode()))
                message["headers"] = headers
                if path.startswith(("/api", "/v1")):
                    self.c.metrics.inc("api.requests")
                    self.c.metrics.observe("api.request", ms)
            await send(message)

        await self.app(scope, receive, send_wrapper)


def create_app(settings: Settings | None = None, *, background: bool = True) -> FastAPI:
    settings = settings or get_settings()
    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    envs = EnvironmentManager(settings)
    envs.build_mcp()
    container = envs.primary  # deployment-wide concerns only; requests are routed per credential

    lease = ProcessLease(settings)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if settings.single_process_lease and not settings.distributed_control:
            lease.acquire()  # a second API process for the same deployment refuses to start (docs: DEPLOYMENT.md)
        try:
            await envs.startup(background)
            if settings.distributed_control:  # commands, events and heartbeats across API processes
                from causalgate.scenarios.service import service_for

                for c in envs.containers():
                    dist = service_for(c).dist
                    if dist is not None:
                        await dist.start()
        except BaseException:
            lease.release()
            raise
        async with contextlib.AsyncExitStack() as stack:
            for server in envs.mcp_servers.values():
                await stack.enter_async_context(server.session_manager.run())
            log.info(
                "CausalGate %s ready (env=%s, db=%s, environments=%s)",
                __version__,
                settings.env,
                ["sqlite" if c.db.is_sqlite else "postgresql" for c in envs.containers()],
                [c.environment for c in envs.containers()],
            )
            yield
        for c in envs.containers():
            if c.scenarios is not None:
                await c.scenarios.shutdown()
        await envs.shutdown()
        lease.release()

    docs = settings.api_docs_enabled
    app = FastAPI(
        title="CausalGate Enterprise",
        version=__version__,
        lifespan=lifespan,
        description="Security & governance control plane for autonomous AI agents.",
        docs_url="/docs" if docs else None,
        redoc_url="/redoc" if docs else None,
        openapi_url="/openapi.json" if docs else None,
    )
    app.state.container = container  # primary plane (back-compat for code without an EnvironmentManager)
    app.state.environments = envs

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-CausalGate-Cache",
            "X-CausalGate-Run-Id",
            "X-CausalGate-Environment",
            "Last-Event-ID",
            "MCP-Protocol-Version",
            "Mcp-Method",
            "Mcp-Name",
        ],
        expose_headers=["x-causalgate-cache", "x-causalgate-model", "x-causalgate-latency-ms"],
    )

    app.add_middleware(ObserveMiddleware, container=container, hsts=settings.env == "production")
    if telemetry.setup(settings):
        app.add_middleware(TracingMiddleware)
    app.add_middleware(BodyLimitMiddleware, limit=settings.max_request_bytes)  # before any parsing
    if settings.rate_limit == "on" or (settings.rate_limit == "auto" and settings.public_demo):
        from causalgate.ratelimit import RateLimitMiddleware

        app.add_middleware(  # outermost: cheapest refusal
            RateLimitMiddleware,
            proxy_hops=settings.rate_limit_proxy_hops,
            client_ip_header=settings.rate_limit_client_ip_header,
        )

    @app.exception_handler(RegistryError)
    async def registry_error(request: Request, exc: RegistryError) -> JSONResponse:
        # an unknown kind/version/deployment named by the client is a 404, not a server error
        return JSONResponse(status_code=404, content={"error": "not_found", "detail": str(exc)[:200]})

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:  # never leak stack traces
        log.exception("unhandled error on %s", request.url.path)
        return JSONResponse(status_code=500, content={"error": "internal_error", "type": type(exc).__name__})

    for r in (
        core.router,
        gateway.router,
        security.router,
        knowledge.router,
        environment.router,
        scenarios.router,
        sessions_api.router,
        oidc_api.router,
        interactive_api.router,
        assurance_api.router,
    ):
        app.include_router(r)
    app.mount("/mcp", EnvironmentMcpDispatcher(envs))
    if settings.demo_mode and settings.env != "production":
        # Developer convenience only: the in-process connector never needs this mount, and an unauthenticated mock
        # REST API has no place on a production or public deployment.
        app.mount("/mock-jira", container.jira_app)

    dist = Path(os.environ.get("CG_WEB_DIST", "web/dist"))
    if dist.exists() and (dist / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def spa(full_path: str) -> FileResponse:
            # API and operational paths never fall back to the dashboard: an unknown /api/... route, or /docs while
            # the API docs are disabled, must be a real 404 rather than index.html with status 200.
            if full_path.split("/", 1)[0] in _NOT_SPA:
                raise HTTPException(404, "Not Found")
            target = (dist / full_path).resolve()
            if full_path and target.is_file() and dist.resolve() in target.parents:
                return FileResponse(target)
            return FileResponse(dist / "index.html")

    return app


# "mcp" is absent on purpose: /mcp is the dashboard's MCP Security page; the MCP gateway is the /mcp/ mount.
_NOT_SPA = frozenset({"api", "v1", "docs", "redoc", "openapi.json", "metrics", "mock-jira", "health", "ready"})


def app_factory() -> FastAPI:  # uvicorn --factory causalgate.app:app_factory
    return create_app()
