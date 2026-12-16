"""FastAPI application factory."""

from __future__ import annotations

import contextlib
import logging
import os
import time
from collections.abc import AsyncIterator
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from causalgate import __version__
from causalgate.api import core, environment, gateway, knowledge, scenarios, security
from causalgate.config import Settings, get_settings
from causalgate.container import Container
from causalgate.environments import EnvironmentManager, EnvironmentMcpDispatcher

log = logging.getLogger("causalgate")


_SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
]
# Strict CSP for the dashboard and API. FastAPI's interactive docs load Swagger UI from a CDN, so they are exempt.
_CSP = (
    b"content-security-policy",
    b"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
    b"font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; "
    b"object-src 'none'",
)
_CSP_EXEMPT = ("/docs", "/redoc")


class ObserveMiddleware:
    """Pure ASGI middleware (cheaper than BaseHTTPMiddleware): request metrics + security headers."""

    def __init__(self, app: ASGIApp, container: Container):
        self.app = app
        self.c = container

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
                headers.extend(_SECURITY_HEADERS)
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
    container = envs.live

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await envs.startup(background)
        async with contextlib.AsyncExitStack() as stack:
            for server in envs.mcp_servers.values():
                await stack.enter_async_context(server.session_manager.run())
            log.info(
                "CausalGate %s ready (env=%s, db=%s, environments=%s)",
                __version__,
                settings.env,
                "sqlite" if container.db.is_sqlite else "postgresql",
                [c.environment for c in envs.containers()],
            )
            yield
        for c in envs.containers():
            if c.scenarios is not None:
                await c.scenarios.shutdown()
        await envs.shutdown()

    app = FastAPI(
        title="CausalGate Enterprise",
        version=__version__,
        lifespan=lifespan,
        description="Security & governance control plane for autonomous AI agents.",
    )
    app.state.container = container  # the live control plane (back-compat)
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

    app.add_middleware(ObserveMiddleware, container=container)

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
    ):
        app.include_router(r)
    app.mount("/mcp", EnvironmentMcpDispatcher(envs))
    if settings.demo_mode:
        app.mount("/mock-jira", container.jira_app)

    dist = Path(os.environ.get("CG_WEB_DIST", "web/dist"))
    if dist.exists() and (dist / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def spa(full_path: str) -> FileResponse:
            target = (dist / full_path).resolve()
            if full_path and target.is_file() and dist.resolve() in target.parents:
                return FileResponse(target)
            return FileResponse(dist / "index.html")

    return app


def app_factory() -> FastAPI:  # uvicorn --factory causalgate.app:app_factory
    return create_app()
