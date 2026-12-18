"""OpenTelemetry: request and decision spans, with no arguments, bodies or identifiers recorded."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from causalgate import telemetry
from causalgate.app import create_app
from tests.conftest import login, make_settings


@pytest.fixture
def traced(tmp_path, monkeypatch):
    exporter = InMemorySpanExporter()
    real = telemetry.setup
    monkeypatch.setattr(telemetry, "setup", lambda settings, exporter_=None: real(settings, exporter))
    app = create_app(make_settings(tmp_path), background=False)
    with TestClient(app) as tc:
        yield tc, exporter
    telemetry.disable()


def test_request_and_decision_spans_without_sensitive_content(traced) -> None:
    tc, exporter = traced
    h = login(tc, "alex.agent")
    secret_note = "my password is hunter2-very-secret"
    r = tc.post("/api/mcp/evaluate", headers=h, json={"tool": "add_internal_note",
                                                      "arguments": {"ticket_id": "TCK-1001", "note": secret_note}})  # fmt: skip
    assert r.status_code == 200
    spans = exporter.get_finished_spans()
    names = {s.name for s in spans}
    assert "policy.evaluate" in names and "HTTP POST /api/mcp/evaluate" in names
    decision = next(s for s in spans if s.name == "policy.evaluate")
    assert decision.attributes["causalgate.tool"] == "add_internal_note"
    assert decision.attributes["causalgate.decision"] in ("ALLOW", "BLOCK", "REQUIRE_APPROVAL")
    http = next(s for s in spans if s.name == "HTTP POST /api/mcp/evaluate")
    assert http.attributes["http.response.status_code"] == 200
    dump = " ".join(str(dict(s.attributes)) + s.name for s in spans)
    assert "hunter2" not in dump and "Bearer" not in dump and "TCK-1001" not in dump


def test_tracing_is_off_without_an_endpoint(tmp_path) -> None:
    telemetry.disable()
    create_app(make_settings(tmp_path), background=False)
    assert telemetry.ENABLED is False
