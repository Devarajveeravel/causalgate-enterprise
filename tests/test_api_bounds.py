"""Regressions for the server errors API fuzzing (schemathesis) found: out-of-range integers and unknown
registry versions are client errors (4xx), never 500s."""

from __future__ import annotations

import pytest

from tests.conftest import login


@pytest.mark.parametrize(
    "path",
    [
        "/api/events?limit=-1",
        "/api/events?limit=99999999999999999999999",
        "/api/governance/audit?limit=-12407416973405716472",
        "/api/runs?limit=-5",
        "/api/resolveops/tickets?connector=sqlite&query=&page=9223372036854775808",
    ],
)
def test_out_of_range_query_integers_are_422(client, path) -> None:
    h = login(client, "admin")
    assert client.get(path, headers=h).status_code == 422


def test_out_of_range_body_integers_and_unknown_versions(client) -> None:
    h = login(client, "admin")
    r = client.post("/api/gateway/keys", headers=h, json={"team": "t", "name": "n", "request_budget": 2**63})
    assert r.status_code == 422
    r = client.post("/api/mcp/evaluate", headers=h, json={"tool": "get_ticket", "policy_version": 2**31 - 2})
    assert r.status_code == 404 and r.json()["error"] == "not_found"
