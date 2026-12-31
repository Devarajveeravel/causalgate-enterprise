"""Assurance loop (1.4.0): Merkle proofs, Decision Receipts, Autonomy Budget, Policy Time Machine, Red Team, API."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from causalgate.app import create_app
from causalgate.assurance import autonomy, merkle, receipts
from causalgate.assurance.redteam import DEV_DATASET, weakened_preset
from causalgate.assurance.timemachine import TimeMachine, apply_patch
from causalgate.auth import Principal
from causalgate.container import Container
from causalgate.db.models import DecisionJournalEntry, RegistryVersion
from causalgate.mcp_gate.engine import ToolCallContext
from tests.conftest import login, make_settings


# --------------------------------------------------------------------------- Merkle (RFC 6962)
@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 9, 13, 16, 17, 31])
def test_every_inclusion_proof_verifies_and_nothing_else_does(n: int) -> None:
    leaves = [merkle.leaf_hash(f"leaf-{i}".encode()) for i in range(n)]
    root = merkle.root(leaves)
    for i in range(n):
        path = merkle.inclusion_path(i, leaves)
        assert merkle.verify_inclusion(leaves[i], i, n, path, root)
        assert not merkle.verify_inclusion(merkle.leaf_hash(b"other"), i, n, path, root)
        if n > 1:
            assert not merkle.verify_inclusion(leaves[i], (i + 1) % n, n, path, root)
    assert not merkle.verify_inclusion(leaves[0], n, n, [], root)


def test_merkle_matches_the_rfc6962_construction() -> None:
    a, b, c = (merkle.leaf_hash(x) for x in (b"a", b"b", b"c"))
    assert merkle.root([a, b, c]) == merkle.node_hash(merkle.node_hash(a, b), c)  # split at the largest power of 2
    assert merkle.leaf_hash(b"").hex() == "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"


# --------------------------------------------------------------------------- Autonomy Budget (pure parts)
def test_overlay_only_ever_tightens() -> None:
    for action in ("ALLOW", "REQUIRE_APPROVAL", "BLOCK"):
        for cls in ("green", "amber", "red", "unknown"):
            for mode in (None, *autonomy.MODES):
                new, _ = autonomy.overlay(action, cls, mode)
                order = ["ALLOW", "REQUIRE_APPROVAL", "BLOCK"]
                assert order.index(new) >= order.index(action)
    assert autonomy.overlay("ALLOW", "green", "supervised") == ("ALLOW", None)
    assert autonomy.overlay("ALLOW", "amber", "supervised")[0] == "REQUIRE_APPROVAL"
    assert autonomy.overlay("ALLOW", "green", "approval_only")[1]["code"] == "AUTONOMY_BUDGET_EXHAUSTED"


def test_cost_model_is_the_documented_one() -> None:
    cfg = autonomy.settings_from({})
    cost, parts = autonomy.decision_cost(
        "amber",
        [{"severity": "medium"}, {"severity": "high"}, {"severity": "info"}],
        {"amount_field": "amount"},
        {"amount": 2000},
        cfg,
    )
    assert parts == {"base": 4.0, "medium_findings": 8.0, "high_findings": 20.0, "irreversibility": 20.0}
    assert cost == 52.0
    assert (
        autonomy.settings_from({"autonomy_budget": {"capacity": 50, "costs": {"high": 99}}})["costs"]["high"] == 99
    )


@pytest.mark.asyncio
async def test_budget_spends_earns_refills_and_changes_mode(fresh_container: Container) -> None:
    now = [datetime(2026, 12, 31, 12, 0, tzinfo=UTC)]
    b = autonomy.AutonomyBudgets(fresh_container.db, clock=lambda: now[0])
    pol: dict = {}
    assert b.get("agt", pol).mode == "autonomous" and b.get("agt", pol).balance == 100
    v = b.charge("agt", pol, decision_id="d1", tool="x", action="BLOCK", cost=50, parts={}, clean=False)
    assert v.balance == 50 and v.mode == "supervised"
    v = b.charge("agt", pol, decision_id="d2", tool="x", action="BLOCK", cost=40, parts={}, clean=False)
    assert v.mode == "approval_only"
    v = b.charge("agt", pol, decision_id="d3", tool="x", action="ALLOW", cost=1, parts={}, clean=True)
    assert v.balance == pytest.approx(11.0)  # 10 - 1 + 2 earned
    now[0] += timedelta(minutes=20)  # 1.5 points / minute
    assert b.get("agt", pol).balance == pytest.approx(41.0) and b.get("agt", pol).mode == "supervised"
    assert b.get("agt", pol).history[0]["decision"] == "d3"
    assert b.reset("agt") and b.get("agt", pol).balance == 100


# --------------------------------------------------------------------------- governed path end to end
@pytest.fixture
def demo(tmp_path):
    c = Container(make_settings(tmp_path, demo_traffic=True), environment="demo")
    c.init_db(seed=True)
    return c


def test_demo_traffic_is_journaled_sealed_and_budgeted(demo: Container) -> None:
    stats = demo.assurance.stats()
    assert stats["decisions"] == len(__import__("causalgate.assurance.demo_traffic", fromlist=["SCRIPT"]).SCRIPT)
    assert stats["pending"] == 0 and stats["batches"] == 1
    modes = {b.principal_id: b.mode for b in demo.assurance.budgets.all(demo.tool_policy()[1])}
    assert modes["agt_triage"] == "autonomous" and modes["agt_compromised"] == "approval_only"
    exhausted = demo.assurance.entries(principal="agt_compromised", limit=5)
    assert any("AUTONOMY_BUDGET_EXHAUSTED" in e["codes"] for e in exhausted)
    assert demo.init_db(seed=True)["demo_traffic"] == {"skipped": True}  # idempotent


def test_receipt_bundle_verifies_offline_and_detects_tampering(demo: Container) -> None:
    rid = demo.assurance.entries(limit=1)[0]["id"]
    bundle = demo.assurance.bundle(rid)
    assert bundle is not None and bundle["type"] == receipts.BUNDLE_TYPE
    key = demo.assurance.public_key_hex()
    good = receipts.verify_bundle(bundle, key)
    assert good["valid"], good["checks"]
    assert good["receipt"]["policy"]["sha256"] == receipts.policy_hash(demo.tool_policy()[1])
    assert "arguments" not in bundle["receipt"]  # minimal disclosure: a salted commitment only

    def broken(**change) -> bool:
        return receipts.verify_bundle({**copy.deepcopy(bundle), **change}, key)["valid"]

    rec = json.loads(bundle["receipt"])
    rec["decision"]["action"] = "ALLOW" if rec["decision"]["action"] != "ALLOW" else "BLOCK"
    assert not broken(receipt=receipts.canonical_json(rec))
    assert not broken(receipt=bundle["receipt"].replace("{", "{ ", 1))  # non-canonical bytes
    assert not broken(signature="00" * 64)
    assert not broken(head=bundle["head"].replace('"size":', '"size": 1, "x":'))
    if bundle["proof"]["path"]:
        p = copy.deepcopy(bundle["proof"])
        p["path"][0] = "11" * 32
        assert not broken(proof=p)
    assert not receipts.verify_bundle(bundle, "00" * 32)["valid"]  # a key the verifier does not trust


def test_commitment_opens_only_with_the_salt(demo: Container) -> None:
    with demo.db.session() as s:
        e = s.query(DecisionJournalEntry).first()
    rec = json.loads(e.receipt)
    assert rec["input_commitment"] == receipts.commitment(e.input_salt, e.arguments)
    assert rec["input_commitment"] != receipts.commitment("0" * 32, e.arguments)


@pytest.mark.asyncio
async def test_only_governed_calls_are_journaled(fresh_container: Container) -> None:
    c = fresh_container
    before = c.assurance.stats()["decisions"]
    c.engine.evaluate(ToolCallContext(tool_name="search_tickets", arguments={"query": "x"}))  # benchmark / dry run
    assert c.assurance.stats()["decisions"] == before
    p = Principal("u_alex", "alex", "Alex", "support_agent", "support", 1, frozenset())
    run_id = c.recorder.start_run("test", p.id, {})
    out = await c.executor.call(
        principal=p,
        run_id=run_id,
        server_id="helpdesk-sqlite",
        tool="search_tickets",
        args={"query": "ORD-5011"},
    )
    assert out.decision.action in ("ALLOW", "BLOCK", "REQUIRE_APPROVAL")
    entries = c.assurance.entries(principal="u_alex", limit=5)
    assert len(entries) == 1 and entries[0]["source"] == "agent" and entries[0]["tool"] == "search_tickets"


# --------------------------------------------------------------------------- Policy Time Machine
def test_time_machine_reproduces_history_and_flags_a_loosened_policy(demo: Container) -> None:
    tm = TimeMachine(demo)
    entries = tm.load(limit=500)
    same = tm.replay(entries, demo.tool_policy()[1])
    assert same["fidelity"] == 1.0 and same["flips"] == 0 and same["verdict"] == "safe"
    loose = tm.replay(entries, weakened_preset(demo.tool_policy()[1]))
    assert loose["reopened_attacks"] >= 1 and loose["verdict"] == "unsafe_reopens_attacks"
    assert any(
        f["tool"] == "export_customer_data" and f["flag"] == "reopens_attack" for f in loose["flip_details"]
    )
    strict = apply_patch(
        demo.tool_policy()[1], [{"op": "replace", "path": "/tools/search_tickets/autonomy", "value": "red"}]
    )
    report = tm.replay(entries, strict)
    assert report["stricter"] >= 1 and report["new_friction"] >= 1 and report["verdict"] == "safe_with_friction"


def test_time_machine_refuses_to_guess_when_the_policy_changed(demo: Container) -> None:
    v = demo.tool_policy()[0]
    with demo.db.session() as s:
        row = s.query(RegistryVersion).filter_by(kind="tool_permission", name="default", version=v).one()
        row.content = {**row.content, "prompt_injection_threshold": 0.11}
    report = TimeMachine(demo).replay(TimeMachine(demo).load(limit=500), demo.tool_policy()[1])
    assert report["reproduced"] == 0 and report["unreproducible_count"] == report["replayed"] > 0
    assert report["verdict"] == "no_reproducible_history"


def test_apply_patch_handles_add_remove_and_lists() -> None:
    pol = {"a": {"b": 1}, "l": [1, 2]}
    out = apply_patch(pol, [{"op": "replace", "path": "/a/b", "value": 2}, {"op": "add", "path": "/l/-", "value": 3},
                            {"op": "remove", "path": "/l/0"}, {"op": "add", "path": "/n/x", "value": True}])  # fmt: skip
    assert out == {"a": {"b": 2}, "l": [2, 3], "n": {"x": True}} and pol == {"a": {"b": 1}, "l": [1, 2]}


# --------------------------------------------------------------------------- Autonomous Red Team
def test_red_team_repairs_the_legacy_preset_without_breaking_benign_work(demo: Container) -> None:
    run = demo.redteam.run(target="legacy_preset", owner="u_sam", max_variants=150)
    assert run["dataset"] == DEV_DATASET and run["bypasses"] > 0
    assert run["attacks_by_kind"].get("recorded", 0) >= 1  # recorded attacks are regression tests
    assert run["reattack"]["bypasses"] == 0 and run["verdict"] == "repaired"
    assert run["benign"]["blocked_after"] == run["benign"]["blocked_before"]
    assert run["replay"]["reopened_attacks"] == 0
    edits = " | ".join(s["edit"] for s in run["repair"])
    assert "medium findings require approval" in edits and "deny export_customer_data" in edits
    assert not any(x["id"].startswith(("H-", "H2-")) for x in run["bypass_examples"])  # never the held-out sets
    again = demo.redteam.run(target="legacy_preset", owner="u_sam", max_variants=150)
    assert again["draft_sha256"] == run["draft_sha256"]  # deterministic for a seed


def test_red_team_finds_no_bypass_in_the_active_policy(demo: Container) -> None:
    run = demo.redteam.run(target="active", owner="u_sam", max_variants=150)
    assert run["bypasses"] == 0 and run["verdict"] == "no_bypass_found" and run["draft_policy"] is None


# --------------------------------------------------------------------------- API, permissions, public demo
@pytest.fixture(scope="module")
def api(tmp_path_factory):
    app = create_app(make_settings(tmp_path_factory.mktemp("assure"), demo_traffic=True), background=False)
    with TestClient(app) as tc:
        yield tc


def test_api_read_roles_and_replay_permissions(api: TestClient) -> None:
    viewer, sec = login(api, "victor.viewer"), login(api, "sam.security")
    items = api.get("/api/receipts", headers=viewer).json()["items"]
    assert items and "arguments" not in items[0]
    b = api.get(f"/api/receipts/{items[0]['id']}", headers=viewer).json()
    assert api.post("/api/receipts/verify", json={"bundle": b}, headers=viewer).json()["valid"]
    assert api.get("/api/autonomy", headers=viewer).status_code == 200
    assert api.get("/api/timemachine/journal", headers=viewer).status_code == 403
    assert api.post("/api/redteam/runs", json={}, headers=viewer).status_code == 403
    rep = api.post("/api/timemachine/replay", json={"candidate": {"kind": "preset", "preset": "legacy_preset"}},
                   headers=sec).json()  # fmt: skip
    assert rep["verdict"] == "unsafe_reopens_attacks" and rep["policy_diff"]
    bad = api.post("/api/timemachine/replay", json={"candidate": {"kind": "patch", "patch": [{"op": "replace",
                   "path": "/tools/search_tickets/autonomy", "value": "purple"}]}}, headers=sec)  # fmt: skip
    assert bad.status_code == 400


def test_api_red_team_run_replay_of_draft_and_proposal(api: TestClient) -> None:
    sec = login(api, "sam.security")
    run = api.post("/api/redteam/runs", json={"target": "legacy_preset"}, headers=sec).json()
    assert run["verdict"] == "repaired"
    rep = api.post("/api/timemachine/replay", json={"candidate": {"kind": "redteam_run", "redteam_run": run["id"]}},
                   headers=sec).json()  # fmt: skip
    assert rep["reopened_attacks"] == 0
    assert (
        api.post(f"/api/redteam/runs/{run['id']}/propose", headers=sec).status_code == 409
    )  # preset drafts stay drafts
    assert api.get("/api/redteam/runs", headers=sec).json()["items"][0]["id"] == run["id"]


@pytest.fixture(scope="module")
def pub(tmp_path_factory):
    s = make_settings(tmp_path_factory.mktemp("pubassure"), live_environment_enabled=False, public_demo=True,
                      rate_limit="off", public_demo_redteam_runs_per_hour=2)  # fmt: skip
    with TestClient(create_app(s, background=False)) as tc:
        yield tc


def _visitor(tc: TestClient, user: str = "sam.security") -> dict[str, str]:
    r = tc.post("/api/auth/demo-login", json={"username": user})
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_public_demo_visitors_compute_privately_but_cannot_change_shared_state(pub: TestClient) -> None:
    a, b = _visitor(pub), _visitor(pub)
    assert (
        pub.get("/api/assurance/overview", headers=a).json()["receipts"]["decisions"] > 0
    )  # demo traffic at boot
    run = pub.post("/api/redteam/runs", json={"target": "legacy_preset", "max_variants": 400}, headers=a).json()
    assert run["attacks_by_kind"]["variant"] <= 150  # visitors are capped
    assert pub.get(f"/api/redteam/runs/{run['id']}", headers=b).status_code == 404  # private to the visitor
    assert pub.get("/api/redteam/runs", headers=b).json()["items"] == []
    assert pub.post("/api/timemachine/replay", json={"candidate": {"kind": "version", "version": 1}},
                    headers=a).status_code == 200  # fmt: skip
    for path in (
        "/api/receipts/seal",
        "/api/autonomy/agt_compromised/reset",
        f"/api/redteam/runs/{run['id']}/propose",
    ):
        assert pub.post(path, headers=a).status_code == 403
    pub.post("/api/redteam/runs", json={"target": "active"}, headers=a)
    assert pub.post("/api/redteam/runs", json={"target": "active"}, headers=a).status_code == 429


def test_cli_verifies_a_bundle_offline(demo: Container, tmp_path) -> None:
    from typer.testing import CliRunner

    from causalgate.cli import app

    rid = demo.assurance.entries(limit=1)[0]["id"]
    f = tmp_path / "bundle.json"
    f.write_text(json.dumps(demo.assurance.bundle(rid)))
    ok = CliRunner().invoke(app, ["receipts", "verify", str(f), "--trusted-key", demo.assurance.public_key_hex()])
    assert ok.exit_code == 0 and "VALID" in ok.output
    bad = CliRunner().invoke(app, ["receipts", "verify", str(f), "--trusted-key", "00" * 32])
    assert bad.exit_code == 1 and "INVALID" in bad.output
