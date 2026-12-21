"""External audit anchors: export on checkpoint, write-once files, verification, periodic anchoring."""

from __future__ import annotations

import json
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from causalgate.app import create_app
from causalgate.container import Container
from causalgate.governance.anchors import DirectoryAnchorSink, verify_with_anchors
from tests.conftest import login, make_settings


@pytest.fixture
def anchored(tmp_path):
    c = Container(make_settings(tmp_path / "d", audit_anchor_dir=tmp_path / "anchors", checkpoint_interval=10))
    c.db.upgrade()
    yield c, tmp_path / "anchors" / "live"
    c.db.dispose()


def test_each_checkpoint_is_exported_once_and_read_only(anchored) -> None:
    c, root = anchored
    for i in range(25):
        c.audit.append("u", "t.e", "x", str(i), {"i": i})
    files = sorted(root.glob("anchor-*.json"))
    assert len(files) == 2  # checkpoints at seq 10 and 20
    assert all(oct(os.stat(f).st_mode & 0o777) == "0o444" for f in files)
    a = json.loads(files[0].read_text())
    assert a["format"] == "causalgate.audit-anchor/v1" and a["checkpoint"]["seq"] == 10
    with pytest.raises(FileExistsError):  # O_EXCL: an anchor is never overwritten
        DirectoryAnchorSink(root).write({**a, "file": None})
    assert c.anchors.status()["last_anchored_seq"] == 20


def test_verify_with_anchors_detects_hidden_truncation(anchored) -> None:
    c, root = anchored
    for i in range(25):
        c.audit.append("u", "t.e", "x", str(i), {"i": i})
    assert c.anchor_now()["seq"] == 25
    assert c.anchor_now() is None  # head unchanged: nothing new to anchor
    ok = verify_with_anchors(c.audit, DirectoryAnchorSink(root).load("live"))
    assert ok["ok"] and ok["last_anchored_seq"] == 25 and ok["unanchored_records"] == 0
    with c.db.engine.begin() as conn:  # attacker with raw DB access removes evidence of the truncation
        if conn.dialect.name == "postgresql":
            conn.execute(text("DROP TRIGGER IF EXISTS audit_log_append_only ON audit_log"))
        else:
            conn.execute(text("DROP TRIGGER IF EXISTS audit_log_no_delete"))
        conn.execute(text("DELETE FROM audit_log WHERE seq > 22"))
        conn.execute(text("DELETE FROM audit_checkpoints WHERE seq > 22"))
    assert c.audit.verify()["ok"]  # in-database evidence alone no longer shows it
    bad = verify_with_anchors(c.audit, DirectoryAnchorSink(root).load("live"))
    assert not bad["ok"]
    assert {e["type"] for e in bad["errors"]} >= {"anchored_tail_truncated", "anchored_checkpoint_missing"}


def test_anchor_from_another_key_is_refused(anchored, tmp_path) -> None:
    c, root = anchored
    for i in range(10):
        c.audit.append("u", "t.e", "x", str(i), {"i": i})
    other = Container(make_settings(tmp_path / "other"))
    other.db.upgrade()
    a = DirectoryAnchorSink(root).load("live")[0]
    a["checkpoint_public_key"] = "00" * 32
    res = verify_with_anchors(c.audit, [a])
    assert res["errors"][0]["type"] == "anchor_key_mismatch"
    other.db.dispose()


def test_api_verify_includes_anchors_and_manual_anchor(tmp_path) -> None:
    app = create_app(make_settings(tmp_path, audit_anchor_dir=tmp_path / "anc"), background=False)
    with TestClient(app) as tc:
        h = login(tc, "sam.security")
        r = tc.post("/api/governance/audit/anchor", headers=h)
        assert r.status_code == 200 and r.json()["anchored"] is True
        rep = tc.post("/api/governance/audit/verify", headers=h).json()
        assert rep["ok"] and rep["anchors"]["anchors_valid"] >= 1 and rep["anchoring"]["enabled"]
        listing = tc.get("/api/governance/audit/anchors", headers=h).json()
        assert listing["anchors"] and listing["status"]["exported"] >= 1


def test_live_anchoring_off_by_default_demo_always_anchors(tmp_path) -> None:
    app = create_app(make_settings(tmp_path), background=False)
    with TestClient(app) as tc:
        live = app.state.environments.live
        h = {"Authorization": f"Bearer {live.sessions.issue('u_sam', 'operator')}"}
        assert tc.post("/api/governance/audit/anchor", headers=h).status_code == 409
        assert tc.post("/api/governance/audit/verify", headers=h).json()["anchoring"]["enabled"] is False
        demo = login(tc, "sam.security")
        assert tc.post("/api/governance/audit/anchor", headers=demo).status_code == 200
