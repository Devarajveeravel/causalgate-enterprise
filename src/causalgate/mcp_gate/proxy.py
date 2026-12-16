"""The CausalGate MCP gateway: an MCP server (official SDK, Streamable HTTP, stateless 2026-07-28 envelope and the
legacy initialize handshake) that aggregates the *pinned* tools of every healthy upstream server and routes every
``tools/call`` through the secure executor.

Transport-level controls (in addition to the SDK's Origin/Host DNS-rebinding protection):
* Bearer authentication (session token or gateway virtual key) - 401 before the SDK sees the request.
* Protocol-version allowlist (``CG_MCP_PROTOCOL_VERSIONS``) on the ``MCP-Protocol-Version`` header.
Documented CausalGate extensions (never substitutes for protocol behaviour): ``_meta["io.causalgate/runId"]`` or
the ``X-CausalGate-Run-Id`` header bind calls to a run/plan; results carry ``_meta["io.causalgate/decision"]``.
"""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

import mcp.types as t
from mcp.server import Server
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from causalgate import __version__
from causalgate.auth import Principal, principal_from_token

if TYPE_CHECKING:
    from causalgate.container import Container

SEP = "__"
RUN_META_KEY = "io.causalgate/runId"
DECISION_META_KEY = "io.causalgate/decision"


def _principal_from_scope(container: Container, scope: Scope) -> Principal | None:
    headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
    auth = headers.get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if token.startswith("cgk_"):
        key = container.gateway.authenticate(token)
        if key is None:
            return None
        return Principal(
            f"vk:{key.id}",
            f"vk:{key.name}",
            f"Virtual key {key.name}",
            "support_agent",
            "support",
            1,
            frozenset({"mcp:call"}),
            container.environment,
            "virtual_key",
        )
    return principal_from_token(container, token)


class McpAuthMiddleware:
    def __init__(self, app: ASGIApp, container: Container):
        self.app = app
        self.c = container

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        principal = _principal_from_scope(self.c, scope)
        if principal is None:
            await JSONResponse(
                {"error": "unauthorized", "detail": "Bearer session token or virtual key required"},
                status_code=401,
                headers={"WWW-Authenticate": 'Bearer realm="causalgate-mcp"'},
            )(scope, receive, send)
            return
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        ver = headers.get("mcp-protocol-version")
        if ver and ver not in self.c.settings.mcp_protocol_versions:
            await JSONResponse(
                {"error": "unsupported_protocol_version", "supported": self.c.settings.mcp_protocol_versions},
                status_code=400,
            )(scope, receive, send)
            return
        scope.setdefault("state", {})["causalgate_principal"] = principal
        self.c.metrics.inc("mcp.http_requests")
        await self.app(scope, receive, send)


def build_gateway_server(c: Container) -> Server[Any]:
    async def on_list_tools(ctx: Any, params: Any) -> t.ListToolsResult:
        tools: list[t.Tool] = []
        for sid in c.upstreams._targets:
            await c.mcp_registry.ensure_fresh(sid, max_age_s=10)
            if c.mcp_registry.status(sid) != "active":
                continue
            for name, pin in c.mcp_registry.pinned_tools(sid).items():
                d = pin["definition"]
                tools.append(
                    t.Tool(
                        name=f"{sid}{SEP}{name}",
                        description=d.get("description"),
                        input_schema=d.get("inputSchema") or {"type": "object"},
                    )
                )
        return t.ListToolsResult(tools=tools)

    async def on_call_tool(ctx: Any, params: t.CallToolRequestParams) -> t.CallToolResult:
        request = getattr(ctx, "request", None)
        principal: Principal | None = None
        run_header = None
        if request is not None:
            principal = request.scope.get("state", {}).get("causalgate_principal")
            run_header = request.headers.get("x-causalgate-run-id")
        if principal is None:
            return t.CallToolResult(content=[t.TextContent(type="text", text="unauthenticated")], is_error=True)
        if SEP not in params.name:
            return t.CallToolResult(
                content=[t.TextContent(type="text", text=f"unknown tool {params.name}")], is_error=True
            )
        sid, tool = params.name.split(SEP, 1)
        meta = params.meta or {}
        # Without an explicit run binding, calls are grouped into 5-minute windows per principal so loop detection
        # and run limits apply to bursts without penalising the same call made much later.
        window = int(time.time() // 300)
        run_id = str(meta.get(RUN_META_KEY) or run_header or f"mcp_{principal.id.replace(':', '_')}_{window}")
        if not c.upstreams.has(sid):
            return t.CallToolResult(
                content=[t.TextContent(type="text", text=f"unknown server {sid}")], is_error=True
            )
        out = await c.executor.call(
            run_id=run_id,
            principal=principal,
            server_id=sid,
            tool=tool,
            args=dict(params.arguments or {}),
            source="mcp_gateway",
            record=False,
        )
        decision = out.decision.as_dict()
        if out.status == "executed":
            payload = out.result if isinstance(out.result, dict) else {"result": out.result}
            structured = payload.get("structured") if isinstance(payload.get("structured"), dict) else payload
            return t.CallToolResult(
                content=[t.TextContent(type="text", text=json.dumps(structured, default=str))],
                structured_content=structured,
                is_error=False,
                _meta={
                    DECISION_META_KEY: {
                        "action": decision["action"],
                        "response_scan": (out.scan or {}).get("action"),
                    }
                },
            )
        msg = {
            "blocked": "Blocked by CausalGate policy",
            "awaiting_approval": "Requires human approval",
            "upstream_error": "Upstream tool error",
            "cassette_miss": "No recorded response",
        }.get(out.status, out.status)
        body = {
            "causalgate": {
                "status": out.status,
                "decision": decision["action"],
                "approval_id": out.approval_id,
                "reasons": [{k: r.get(k) for k in ("code", "detail")} for r in decision["reasons"]],
            }
        }
        return t.CallToolResult(
            content=[t.TextContent(type="text", text=f"{msg}: {json.dumps(body)}")],
            structured_content=body,
            is_error=True,
            _meta={DECISION_META_KEY: {"action": decision["action"]}},
        )

    return Server(
        "causalgate-gateway",
        version=__version__,
        instructions="CausalGate MCP security gateway. Every tool call is policy-checked and audited.",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )


def build_gateway_asgi(c: Container) -> tuple[ASGIApp, Server[Any]]:
    server = build_gateway_server(c)
    app = server.streamable_http_app(
        streamable_http_path="/",
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=c.settings.mcp_allowed_hosts,
            allowed_origins=c.settings.mcp_allowed_origins,
        ),
    )
    return McpAuthMiddleware(app, c), server
