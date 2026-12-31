"""Every mutating route, as a public-demo visitor (1.3.2 audit finding F-08).

The read-only test in test_public_demo.py checks a hand-written list. This one walks the application's routes, so a
route added later is covered automatically: it must either be a declared visitor action (which runs in the visitor's
own sandbox or is a dry run) or refuse the visitor with 403 "read-only public demo". Another visitor's execution is
404 on every control route. Shared state must not change.
"""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

from causalgate.app import create_app
from tests.test_public_demo import _settings, _shared_state, _wait, visitor

# Visitor actions: sandboxed, private to the visitor, or pure evaluation. Anything else must be refused.
VISITOR_ACTIONS = {
    "/api/auth/demo-login",
    "/api/auth/logout",
    "/api/auth/sessions/revoke-mine",
    "/api/auth/oidc/complete",
    "/api/scenarios/validate",
    "/api/scenarios/{scenario_id}/execute",
    "/api/scenarios/{scenario_id}/favorite",
    "/api/benchmark-runs",
    "/api/rag/query",
    "/api/mcp/evaluate",
    "/api/mcp/inspect-definition",
    "/api/mcp/scan-response",
    "/api/plans/validate",
    "/api/playground/evaluate",
    "/api/timemachine/replay",  # pure computation over the shared journal; nothing is written
    "/api/redteam/runs",  # pure computation; the run is private to the visitor and rate-limited
    "/api/receipts/verify",  # pure verification of a bundle the visitor supplies
}
EXECUTION_CONTROLS = {
    "/api/scenario-executions/{execution_id}/approval",
    "/api/scenario-executions/{execution_id}/cancel",
    "/api/scenario-executions/{execution_id}/pause",
    "/api/scenario-executions/{execution_id}/replay",
    "/api/scenario-executions/{execution_id}/reset",
    "/api/scenario-executions/{execution_id}/resume",
}
VIRTUAL_KEY_ONLY = {"/v1/chat/completions"}  # the LLM gateway never accepts session tokens


def _mutating_routes(app) -> list[tuple[str, str]]:
    out: set[tuple[str, str]] = set()

    def walk(router) -> None:
        for r in getattr(router, "routes", []):
            inner = getattr(r, "original_router", None)  # FastAPI's included-router wrapper
            if inner is not None:
                walk(inner)
                continue
            for m in getattr(r, "methods", None) or ():
                if m in ("POST", "PUT", "PATCH", "DELETE"):
                    out.add((m, r.path))

    walk(app.router)
    return sorted(out, key=lambda x: x[1])


def test_every_mutating_route_is_a_visitor_action_or_refused(tmp_path) -> None:
    app = create_app(_settings(tmp_path), background=False)
    with TestClient(app) as tc:
        demo = app.state.environments.demo
        routes = _mutating_routes(app)
        assert len(routes) >= 40, routes  # the walk found the API, not just the docs routes
        a, b = visitor(tc), visitor(tc)
        ex = tc.post("/api/scenarios/mcp-rug-pull/execute", json={}, headers=a).json()
        _wait(tc, a, ex["id"])
        before = _shared_state(demo)
        ids = {"{execution_id}": ex["id"], "{scenario_id}": "mcp-rug-pull", "{server_id}": "partner-analytics"}
        for method, path in routes:
            if path in VISITOR_ACTIONS:
                continue
            url = path
            for k, v in ids.items():
                url = url.replace(k, v)
            url = url.replace("{", "").replace("}", "")  # any other id: a placeholder value
            body = (
                {"model": "auto", "messages": [{"role": "user", "content": "hi"}]}
                if path in VIRTUAL_KEY_ONLY
                else {}
            )
            r = tc.request(method, url, json=body or {"approve": True, "mode": "rerun"}, headers=b)
            if path in EXECUTION_CONTROLS:
                assert r.status_code == 404, (method, path, r.status_code)  # another visitor's run does not exist
            elif path in VIRTUAL_KEY_ONLY:
                assert r.status_code == 401, (method, path, r.status_code)
            else:
                assert r.status_code == 403 and "read-only public demo" in r.text, (method, path, r.status_code)
        time.sleep(1.2)  # let the batched event writer flush anything that might have been submitted
        assert _shared_state(demo) == before
        # the owner still controls their own run
        assert (
            tc.post(
                f"/api/scenario-executions/{ex['id']}/replay", json={"mode": "reevaluate"}, headers=a
            ).status_code
            == 202
        )
