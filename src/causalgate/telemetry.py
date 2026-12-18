"""OpenTelemetry tracing (optional, off by default).

Set ``CG_OTEL_ENDPOINT`` (OTLP/HTTP, e.g. ``http://otel-collector:4318/v1/traces``) and install the ``[otel]`` extra.
Spans:

* ``HTTP <method> <route>`` for every API request - method, route template, status code, environment;
* ``policy.evaluate`` for every security decision - tool, decision, detection codes, policy version, latency.

Never recorded: request or response bodies, headers, tool arguments, query strings, tokens or user content. Route
templates (``/api/scenario-executions/{execution_id}``) are used instead of raw paths so identifiers stay out of
span names. When tracing is not configured, the hot path pays only a boolean check.
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from causalgate.config import Settings

log = logging.getLogger(__name__)
ENABLED = False
_tracer: Any = None


def setup(settings: Settings, exporter: Any = None) -> bool:
    """Install a tracer provider. ``exporter`` lets tests inject an in-memory exporter."""
    global ENABLED, _tracer
    if not settings.otel_endpoint and exporter is None:
        return False
    try:
        from opentelemetry import trace
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
    except ImportError as exc:  # fail closed: the operator asked for tracing
        raise RuntimeError("CG_OTEL_ENDPOINT is set but the [otel] extra is not installed") from exc
    from causalgate import __version__

    provider = TracerProvider(
        resource=Resource.create({"service.name": settings.otel_service_name, "service.version": __version__})
    )
    if exporter is not None:
        provider.add_span_processor(SimpleSpanProcessor(exporter))
    else:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=settings.otel_endpoint)))
    _tracer = provider.get_tracer("causalgate", __version__)
    if exporter is None:  # production: make it the global provider; tests keep theirs local
        trace.set_tracer_provider(provider)
    ENABLED = True
    log.info("OpenTelemetry tracing enabled (service %s)", settings.otel_service_name)
    return True


def disable() -> None:
    global ENABLED, _tracer
    ENABLED, _tracer = False, None


def record_decision(decision: Any) -> None:
    """Called by SecurityEngine.evaluate after a decision (no arguments are recorded)."""
    if not ENABLED or _tracer is None:
        return
    end = time.time_ns()
    start = end - int(decision.latency_ms * 1_000_000)
    span = _tracer.start_span("policy.evaluate", start_time=start)
    span.set_attribute("causalgate.tool", decision.tool_name)
    span.set_attribute("causalgate.decision", decision.action)
    span.set_attribute("causalgate.detection_codes", list(decision.detection_codes))
    span.set_attribute("causalgate.policy_version", int(decision.policy_version or 0))
    span.set_attribute("causalgate.server_id", decision.server_id or "")
    span.end(end_time=end)


class TracingMiddleware:
    """ASGI middleware producing one server span per HTTP request (route template, method, status only)."""

    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or not ENABLED or _tracer is None:
            await self.app(scope, receive, send)
            return
        from opentelemetry.trace import SpanKind, Status, StatusCode

        status = {"code": 500}

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status["code"] = int(message["status"])
            await send(message)

        span = _tracer.start_span(f"HTTP {scope['method']}", kind=SpanKind.SERVER)
        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            route = scope.get("route")
            template = getattr(route, "path", None) or (
                "/mcp/*" if scope["path"].startswith("/mcp/") else "unmatched"
            )
            span.update_name(f"HTTP {scope['method']} {template}")
            span.set_attribute("http.request.method", scope["method"])
            span.set_attribute("http.route", template)
            span.set_attribute("http.response.status_code", status["code"])
            env = (scope.get("state") or {}).get("environment")
            if env:
                span.set_attribute("causalgate.environment", str(env))
            if status["code"] >= 500:
                span.set_status(Status(StatusCode.ERROR))
            span.end()
