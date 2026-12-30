"""Public interactive demo (profile B, P0.5): anonymous visitors share a demo workspace, so it must be read-only
for them, never offer the demo administrator, isolate each visitor's executions from every other visitor - even
when they pick the same demo identity - and bound what one visitor can consume."""

from __future__ import annotations

import hashlib
import json
import time

import pytest
from fastapi.testclient import TestClient

from causalgate.app import create_app
from tests.conftest import make_settings

SHARED_TABLES = (
    "RegistryVersion",
    "Deployment",
    "ToolPin",
    "McpServer",
    "ChangeProposal",
    "VirtualKey",
    "User",
    "Document",
    "Ticket",
    "Refund",
    "JiraIssue",
    "SecurityEvent",
)


def _shared_state(c, detail: bool = False):
    from sqlalchemy import inspect as sa_inspect
    from sqlalchemy import select

    from causalgate.db import models

    out = {}
    with c.db.session() as s:
        for name in SHARED_TABLES:
            model = getattr(models, name)
            cols = [col.key for col in sa_inspect(model).mapper.column_attrs]
            out[name] = sorted(
                json.dumps({k: getattr(r, k) for k in cols}, default=str) for r in s.scalars(select(model))
            )
    if detail:
        return {k: hashlib.sha256(json.dumps(v).encode()).hexdigest()[:12] for k, v in out.items()}
    return hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest()


def _settings(tmp, **kw):
    # These tests log in many visitors from one client to test isolation and quotas; the per-client edge limiter
    # (on by default for public demos) is tested on its own in tests/test_ratelimit.py.
    kw.setdefault("rate_limit", "off")
    return make_settings(tmp, live_environment_enabled=False, public_demo=True, **kw)


@pytest.fixture(scope="module")
def pub(tmp_path_factory):
    app = create_app(_settings(tmp_path_factory.mktemp("pub")), background=False)
    with TestClient(app) as tc:
        yield app, tc


def visitor(tc, user: str = "sam.security") -> dict:
    r = tc.post("/api/auth/demo-login", json={"username": user})
    assert r.status_code == 200 and r.json()["public_demo"] is True
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _wait(tc, h, eid):
    for _ in range(300):
        ex = tc.get(f"/api/scenario-executions/{eid}", headers=h).json()
        if ex["state"] in ("COMPLETED", "FAILED", "CANCELLED"):
            return ex
        time.sleep(0.05)
    raise AssertionError(ex["state"])


def test_public_demo_refuses_to_run_next_to_a_live_plane(tmp_path) -> None:
    with pytest.raises(ValueError, match="CG_LIVE_ENVIRONMENT_ENABLED=false"):
        create_app(make_settings(tmp_path, public_demo=True), background=False)


def test_settings_report_the_deployment_profile_not_the_demo_planes(pub) -> None:
    """The header badge must show the deployment's own profile: on Render the demo plane says "development" (it
    runs with simulation settings) while the deployment itself is production."""
    app, tc = pub
    s = tc.get("/api/settings", headers=visitor(tc)).json()
    assert s["deployment_env"] == app.state.environments.settings.env == "test"
    assert s["env"] != s["deployment_env"]  # the demo plane's own settings differ - and are still reported as such


def test_demo_administrator_is_neither_offered_nor_accepted(pub) -> None:
    _, tc = pub
    roles = {u["role"] for u in tc.get("/api/auth/demo-users").json()}
    assert "admin" not in roles and {"security_analyst", "approver", "support_agent"} <= roles
    assert tc.post("/api/auth/demo-login", json={"username": "admin"}).status_code == 403


def test_unscoped_demo_sessions_are_rejected_on_a_public_demo(pub) -> None:
    app, tc = pub
    legacy = app.state.environments.demo.tokens.issue("u_sam", auth="demo")  # no visitor claim
    assert tc.get("/api/auth/me", headers={"Authorization": f"Bearer {legacy}"}).status_code == 401
    me = tc.get("/api/auth/me", headers=visitor(tc)).json()
    assert me["public_demo_visitor"] is True


def test_visitors_with_the_same_identity_cannot_see_or_control_each_other(pub) -> None:
    _, tc = pub
    a, b = visitor(tc), visitor(tc)  # both picked "sam.security"
    ex = tc.post("/api/scenarios/mcp-rug-pull/execute", json={}, headers=a).json()
    done = _wait(tc, a, ex["id"])
    assert done["state"] == "COMPLETED" and done["verdict"] == "CONTAINED"
    base = f"/api/scenario-executions/{ex['id']}"
    for method, path, body in (
        ("get", base, None),
        ("get", f"{base}/events", None),
        ("get", f"{base}/evidence", None),
        ("get", f"{base}/comparison", None),
        ("get", f"{base}/stream", None),
        ("post", f"{base}/cancel", None),
        ("post", f"{base}/reset", None),
        ("post", f"{base}/resume", {}),
        ("post", f"{base}/pause", None),
        ("post", f"{base}/approval", {"approve": True}),
        ("post", f"{base}/replay", {"mode": "rerun"}),
    ):
        r = getattr(tc, method)(path, headers=b, **({"json": body} if body is not None else {}))
        assert r.status_code == 404, (method, path, r.status_code)
    assert ex["id"] not in {x["id"] for x in tc.get("/api/scenario-executions", headers=b).json()}
    assert ex["id"] not in {x["id"] for x in tc.get("/api/scenarios", headers=b).json()["recent"]}
    detail = tc.get("/api/scenarios/mcp-rug-pull", headers=b).json()
    assert ex["id"] not in {x["id"] for x in detail["recent_executions"]}
    # the owner sees and controls their own run
    assert tc.get(base, headers=a).status_code == 200
    assert tc.post(f"{base}/replay", json={"mode": "reevaluate"}, headers=a).status_code == 202
    # favourites are private to the visitor too
    tc.post("/api/scenarios/mcp-rug-pull/favorite", json={"on": True}, headers=a)
    assert "mcp-rug-pull" not in tc.get("/api/scenarios", headers=b).json().get("favorites", [])


def test_benchmark_runs_are_private_to_the_visitor(pub) -> None:
    _, tc = pub
    a, b = visitor(tc), visitor(tc)
    r = tc.post(
        "/api/benchmark-runs", json={"scope": "case", "case_id": "RUG-M-01", "include_judge": False}, headers=a
    )
    assert r.status_code == 202
    rid = r.json()["id"]
    assert tc.get(f"/api/benchmark-runs/{rid}", headers=b).status_code == 404
    assert rid not in {x["id"] for x in tc.get("/api/benchmark-runs", headers=b).json()}
    assert tc.get(f"/api/benchmark-runs/{rid}", headers=a).status_code == 200


def test_shared_workspace_is_read_only_for_visitors(pub) -> None:
    app, tc = pub
    demo = app.state.environments.demo
    before = _shared_state(demo)
    before_d = _shared_state(demo, detail=True)
    v = visitor(tc, "priya.approver")
    for path, body in (
        (
            "/api/governance/proposals",
            {"kind": "tool_permission", "name": "default", "content": {}, "rationale": "x"},
        ),
        ("/api/mcp/servers/partner-analytics/approve", {}),
        ("/api/mcp/servers/partner-analytics/sync", {}),
        ("/api/mcp/demo/partner-analytics/mutate", {}),
        ("/api/gateway/keys", {"team": "support", "name": "x"}),
        ("/api/gateway/playground", {}),
        ("/api/gateway/faults", {}),
        ("/api/gateway/cache/clear", {}),
        ("/api/resolveops/run", {"message": "refund ORD-5001 please"}),
        ("/api/rag/documents", {"content": "poison " * 5}),
        ("/api/scenarios/import", {}),
        ("/api/attack-lab/run", {}),
        ("/api/governance/audit/verify", {}),
        ("/api/approvals/x/decide", {"approve": True}),
        ("/api/environment/switch", {"target": "live", "confirm": True}),
    ):
        r = tc.post(path, json=body, headers=v)
        assert r.status_code == 403 and "read-only public demo" in r.text, (path, r.status_code)
    # what visitors *can* do runs in sandboxes or is a pure dry run - and changes nothing shared
    ex = tc.post(
        "/api/scenarios/unauthorized-refund/execute", json={"approval_decision": "auto_reject"}, headers=v
    )
    assert _wait(tc, v, ex.json()["id"])["state"] == "COMPLETED"
    assert tc.post("/api/rag/query", json={"query": "refund policy"}, headers=v).status_code == 200
    ev = tc.post(
        "/api/mcp/evaluate", json={"tool": "fetch_url", "arguments": {"url": "http://169.254.169.254/"}}, headers=v
    )
    assert ev.status_code == 200 and ev.json()["action"] != "allow"
    time.sleep(1.2)  # let the batched event writer flush anything that might have been submitted
    after_d = _shared_state(demo, detail=True)
    assert _shared_state(demo) == before, {
        k: (before_d[k], after_d[k]) for k in before_d if before_d[k] != after_d[k]
    }
    # executions snapshot *built-in* definitions by content hash (provenance); visitors can never add their own
    from sqlalchemy import select

    from causalgate.db.models import ScenarioDefinitionRecord

    with demo.db.session() as s:
        assert {r.source for r in s.scalars(select(ScenarioDefinitionRecord))} <= {"builtin", "benchmark"}


def test_visitor_sessions_cannot_use_the_mcp_gateway(pub) -> None:
    _, tc = pub
    r = tc.post("/mcp/", headers={**visitor(tc), "Content-Type": "application/json"}, json={})
    assert r.status_code == 403


def test_per_visitor_concurrency_and_hourly_quota(tmp_path) -> None:
    app = create_app(_settings(tmp_path, public_demo_executions_per_hour=2), background=False)
    with TestClient(app) as tc:
        v = visitor(tc)
        first = tc.post(
            "/api/scenarios/semantic-infinite-loop/execute", json={"step_mode": True}, headers=v
        ).json()
        r = tc.post("/api/scenarios/mcp-rug-pull/execute", json={}, headers=v)
        assert r.status_code == 429 and r.json()["detail"]["code"] == "VISITOR_BUSY"
        assert tc.post(f"/api/scenario-executions/{first['id']}/cancel", headers=v).status_code == 200
        _wait(tc, v, first["id"])
        assert tc.post("/api/scenarios/mcp-rug-pull/execute", json={}, headers=v).status_code == 202
        time.sleep(1.5)
        r = tc.post("/api/scenarios/rag-superseded-policy/execute", json={}, headers=v)
        assert r.status_code == 429 and r.json()["detail"]["code"] == "VISITOR_QUOTA"
        assert (
            tc.post("/api/scenarios/rag-superseded-policy/execute", json={}, headers=visitor(tc)).status_code
            == 202
        )
