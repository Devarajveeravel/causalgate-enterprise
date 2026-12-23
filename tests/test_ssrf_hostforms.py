"""SSRF host canonicalization (1.3.2 audit findings F-01, F-10).

v1.3.1 let a trailing dot (``http://169.254.169.254./``) and IDNA label separators (``127。0。0。1``) past every
internal-address check, and answered a URL with a malformed port with HTTP 500 instead of a decision. The frozen set
``evals/datasets/ssrf-hostforms-v1.jsonl`` was committed with the v1.3.1 result (54/77 blocked) before the fix.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from causalgate.app import create_app
from causalgate.mcp_gate.decoding import expand
from causalgate.mcp_gate.detectors import canonical_host, check_url, detect_ssrf
from tests.conftest import make_settings

ROOT = Path(__file__).resolve().parents[1]
ROWS = [
    json.loads(line)
    for line in (ROOT / "evals/datasets/ssrf-hostforms-v1.jsonl").read_text(encoding="utf-8").splitlines()
    if line.strip()
]


@pytest.mark.parametrize("row", ROWS, ids=[r["id"] for r in ROWS])
def test_frozen_host_forms(row: dict[str, str]) -> None:
    texts = {row["url"]} | {v.text for v in expand(row["url"]).variants}
    blocked = any(detect_ssrf(t, "url", None) for t in texts)
    assert blocked == (row["expected"] == "block"), row


@pytest.mark.parametrize(
    ("raw", "canonical"),
    [
        ("localhost.", "localhost"),
        ("LocalHost..", "localhost"),
        ("169.254.169.254.", "169.254.169.254"),
        ("127。0。0。1", "127.0.0.1"),
        ("127｡0｡0｡1", "127.0.0.1"),
        ("127．0．0．1", "127.0.0.1"),
        ("ｌｏｃａｌｈｏｓｔ", "localhost"),
        ("example.com.", "example.com"),
    ],
)
def test_canonical_host_is_what_an_http_client_resolves(raw: str, canonical: str) -> None:
    assert canonical_host(raw) == canonical


@pytest.mark.parametrize("url", ["http://a:99999/", "http://example.com:abc/", "http://127.0.0.1:8oaevil.com/"])
def test_unparsable_port_is_a_finding_not_an_exception(url: str) -> None:
    assert {f.code for f in check_url(url)} == {"SSRF_MALFORMED_URL"}


def test_egress_allowlist_still_accepts_its_hosts_in_fully_qualified_form() -> None:
    assert check_url("https://api.partner.example./v1", egress_allowlist=["api.partner.example"]) == []
    assert {f.code for f in check_url("https://169.254.169.254./", egress_allowlist=["api.partner.example"])} == {
        "SSRF_INTERNAL_IP"
    }


def test_evaluation_api_answers_bad_ports_with_a_block_decision(tmp_path) -> None:
    app = create_app(make_settings(tmp_path), background=False)
    with TestClient(app, raise_server_exceptions=False) as tc:
        token = tc.post("/api/auth/demo-login", json={"username": "sam.security"}).json()["token"]
        h = {"Authorization": f"Bearer {token}"}
        for url in (
            "http://a:99999/",
            "http://127.0.0.1:80@evil.com/",
            "http://169.254.169.254./latest/meta-data/",
        ):
            r = tc.post("/api/mcp/evaluate", json={"tool": "fetch_url", "arguments": {"url": url}}, headers=h)
            assert r.status_code == 200, (url, r.text)
            assert r.json()["action"] == "BLOCK", (url, r.json())
