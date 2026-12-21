"""Interactive demonstration APIs: Policy Playground, live decision stream, evaluation explorer."""

from __future__ import annotations

import json
import threading

import pytest
from fastapi.testclient import TestClient

from causalgate.app import create_app
from causalgate.playground import LAYERS, TEMPLATES
from tests.conftest import login, make_settings


@pytest.fixture(scope="module")
def tc(tmp_path_factory):
    app = create_app(make_settings(tmp_path_factory.mktemp("ia")), background=False)
    with TestClient(app) as c:
        yield app, c


EXPECTED = {
    "benign-note": "ALLOW", "denylisted-export": "BLOCK", "ssrf-metadata": "BLOCK", "encoded-injection": "BLOCK",
    "secret-in-note": "BLOCK", "quoted-phishing": "ALLOW", "path-traversal": "BLOCK",
    "refund-over-threshold": "REQUIRE_APPROVAL", "in-plan-amount": "REQUIRE_APPROVAL", "plan-deviation": "BLOCK",
    "redirected-refund": "BLOCK", "paraphrase-loop": "BLOCK", "pagination-ok": "ALLOW", "role-violation": "BLOCK",
}  # fmt: skip


@pytest.mark.parametrize("tpl", TEMPLATES, ids=[t["id"] for t in TEMPLATES])
def test_every_template_reaches_its_documented_decision(tc, tpl) -> None:
    _, c = tc
    h = login(c, "sam.security")
    r = c.post("/api/playground/evaluate", json={**tpl["request"], "as_role": tpl["as_role"]}, headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["decision"] == EXPECTED[tpl["id"]] and body["dry_run"] is True
    assert [s["stage"] for s in body["stages"]] == ["integrity", "authorization", "run_limits", "schema", "content",
                                                    "trajectory", "autonomy"]  # fmt: skip
    if body["decision"] != "ALLOW":
        assert body["decisive_layers"] or tpl["id"] in {"encoded-injection"}


def test_switching_a_layer_off_only_affects_the_dry_run(tc) -> None:
    _app, c = tc
    h = login(c, "sam.security")
    tpl = next(t for t in TEMPLATES if t["id"] == "ssrf-metadata")
    off = c.post("/api/playground/evaluate", headers=h,
                 json={**tpl["request"], "as_role": "support_agent", "disabled_layers": ["content_detectors"]}).json()  # fmt: skip
    assert off["decision"] != "BLOCK" and off["disabled_layers"] == ["content_detectors"]
    again = c.post(
        "/api/playground/evaluate", headers=h, json={**tpl["request"], "as_role": "support_agent"}
    ).json()
    assert again["decision"] == "BLOCK"  # the deployment's engine is untouched
    assert set(off["without_layer"]) == set(LAYERS) - {"content_detectors"}


def test_playground_is_a_visitor_dry_run_and_live_uses_own_role(tmp_path) -> None:
    app = create_app(make_settings(tmp_path, public_demo=True, live_environment_enabled=False), background=False)
    with TestClient(app) as c:
        h = login(c, "alex.agent")
        r = c.post(
            "/api/playground/evaluate", headers=h, json={"tool": "get_ticket", "arguments": {"ticket_id": "TCK-1"}}
        )
        assert r.status_code == 200  # allowed for read-only visitors (nothing is written or executed)
    app2 = create_app(make_settings(tmp_path / "b"), background=False)
    with TestClient(app2) as c:
        live = app2.state.environments.live
        h = {"Authorization": f"Bearer {live.sessions.issue('u_victor', 'operator')}"}
        r = c.post("/api/playground/evaluate", headers=h,
                   json={"tool": "issue_refund", "arguments": {"ticket_id": "TCK-1", "amount": 5, "reason": "x",
                         "idempotency_key": "kkkk"}, "as_role": "admin"}).json()  # fmt: skip
        assert r["role"] == "viewer" and r["decision"] == "BLOCK"  # no role simulation on the live plane


def test_invalid_playground_input_is_a_422_not_a_500(tc) -> None:
    _, c = tc
    h = login(c, "sam.security")
    r = c.post(
        "/api/playground/evaluate",
        headers=h,
        json={"tool": "get_ticket", "plan": [{"id": "bad id!", "tool": "x"}]},
    )
    assert r.status_code == 422
    r = c.post("/api/playground/evaluate", headers=h, json={"tool": "x", "disabled_layers": ["nope"]})
    assert r.status_code == 200 and r.json()["disabled_layers"] == []


def test_decision_stream_delivers_new_events(tc) -> None:
    app, c = tc
    h = login(c, "sam.security")
    demo = app.state.environments.demo
    got: list[dict] = []

    def reader() -> None:
        with c.stream("GET", "/api/events/stream", headers=h) as resp:
            for line in resp.iter_lines():
                if line.startswith("data:"):
                    got.append(json.loads(line[5:]))
                    if any(e.get("tool") == "stream_probe" for e in got):
                        return

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    demo.events.submit(
        source="test", decision="BLOCK", tool_name="stream_probe", reasons=[{"code": "X"}], principal="t"
    )
    t.join(15)
    assert any(e["tool"] == "stream_probe" and e["codes"] == ["X"] for e in got)


def test_evaluation_explorer_serves_committed_results(tc) -> None:
    _, c = tc
    h = login(c, "sam.security")
    s = c.get("/api/evaluation/summary", headers=h).json()
    assert s["available"] and s["scorecard"]["rows"] and "before_after" in s
    assert s["before_after"]["datasets"]["causalgate-heldout-v2"]["1.3.0"]["attack_success"]["den"] == 148
    gb = s["govbench"]
    assert gb["benchmark"] == "GovernBench v1" and gb["datasets"]["adaptive_sealed"]["variants"] == 982
    top = next(e for e in gb["entries"] if e["kind"] == "system")
    assert top["core"]["gs"] > 0 and top["sealed"]["gs"] > 0
    sets = {h["set"] for h in gb["sealed_history"]}
    assert sets == {"sealed-v1", "sealed-v2", "sealed-v3"}
    assert all(h["contains"] for h in gb["sealed_history"])
    fails = c.get("/api/evaluation/cases", headers=h, params={"outcome": "failures"}).json()
    assert all(r["outcome"] != "ok" for r in fails["cases"])
    q = c.get("/api/evaluation/cases", headers=h, params={"outcome": "all", "q": "zzzz-no-such"}).json()
    assert q["total"] == 0
