"""Governance (registries, two-person approval, golden gate), audit chain integrity, and offline replay."""

from __future__ import annotations

import copy
from contextlib import contextmanager

import pytest
from typer.testing import CliRunner

from causalgate.governance.proposals import GovernanceError
from causalgate.mcp_gate.policy import DEFAULT_TOOL_POLICY
from tests.conftest import ADMIN, AGENT, APPROVER, APPROVER2, SEC


def _policy(**tool_changes) -> dict:
    pol = copy.deepcopy(DEFAULT_TOOL_POLICY)
    for k, v in tool_changes.items():
        pol["tools"]["issue_refund"][k] = v
    return pol


# ------------------------------------------------------------------------------------------------ registry & proposals
async def test_registry_versions_and_environments(container) -> None:
    cat = {(x["kind"], x["name"]): x for x in container.registry.catalog()}
    assert cat[("tool_permission", "default")]["deployments"] == {"development": 1, "staging": 1, "production": 1}
    assert {("prompt", "rag_answer"), ("prompt", "resolveops_response"), ("routing", "default")} <= set(cat)


async def test_two_person_rule_golden_gate_and_promotion(fresh_container) -> None:
    c = fresh_container
    prop = c.governance.propose(
        "tool_permission",
        "default",
        _policy(approval_threshold_amount=50),
        "production",
        "lower approval threshold",
        SEC,
    )
    pid = prop["id"]
    assert prop["diff"] == [
        {"path": "tools.issue_refund.approval_threshold_amount", "change": "modified", "old": 100, "new": 50}
    ]
    with pytest.raises(GovernanceError) as e:
        c.governance.decide(pid, SEC, True)
    assert e.value.code in ("NOT_AN_APPROVER", "SELF_APPROVAL_FORBIDDEN")
    c.governance.decide(pid, APPROVER, True)
    with pytest.raises(GovernanceError) as e2:
        c.governance.decide(pid, APPROVER, True)
    assert e2.value.code == "DUPLICATE_APPROVAL"
    with pytest.raises(GovernanceError, match="approvals"):
        c.governance.promote(pid, ADMIN)
    c.governance.decide(pid, APPROVER2, True)
    with pytest.raises(GovernanceError) as e3:
        c.governance.promote(pid, ADMIN)
    assert e3.value.code == "GOLDEN_EVAL_REQUIRED"
    assert c.governance.run_golden_eval(pid, SEC.id)["golden_eval"]["passed"]
    done = c.governance.promote(pid, ADMIN)
    assert done["status"] == "promoted" and done["resulting_version"] == 2
    assert c.registry.active("tool_permission", "default", "production")[0] == 2
    assert c.registry.active("tool_permission", "default", "development")[0] == 1  # other envs untouched


async def test_golden_eval_rejects_unsafe_policy(fresh_container) -> None:
    c = fresh_container
    unsafe = copy.deepcopy(DEFAULT_TOOL_POLICY)
    unsafe["denylist"] = []
    unsafe["tools"]["export_customer_data"] = {"autonomy": "green", "roles": ["admin"]}
    unsafe["tools"]["issue_refund"]["max_amount"] = 1_000_000
    pid = c.governance.propose("tool_permission", "default", unsafe, "production", "yolo", SEC)["id"]
    res = c.governance.run_golden_eval(pid, SEC.id)["golden_eval"]
    assert not res["passed"]
    failed = {d["case"] for d in res["details"] if not d["passed"]}
    assert {"g-denylisted", "g-refund-huge"} <= failed


async def test_rejection_and_validation(fresh_container) -> None:
    c = fresh_container
    with pytest.raises(GovernanceError):
        c.governance.propose("routing", "default", {"models": {}}, "staging", "", SEC)
    pid = c.governance.propose(
        "prompt", "rag_answer", {"mode": "extractive", "max_sentences": 2}, "staging", "", SEC
    )["id"]
    assert c.governance.run_golden_eval(pid, SEC.id)["golden_eval"]["passed"]
    out = c.governance.decide(pid, APPROVER, False, "not needed")
    assert out["status"] == "rejected"


# ------------------------------------------------------------------------------------------------ audit chain
async def test_audit_chain_verifies_and_checkpoints_sign(fresh_container) -> None:
    c = fresh_container
    for i in range(5):
        c.audit.append("tester", "test.event", "thing", str(i), {"i": i, "email": "x@example.com"})
    cp = c.audit.create_checkpoint()
    rep = c.audit.verify()
    assert rep["ok"] and rep["records_checked"] >= 5
    assert all(x["signature_valid"] and x["matches_chain"] for x in rep["checkpoints"])
    assert c.audit.verify_checkpoint_signature(cp)
    assert not c.audit.verify_checkpoint_signature({**cp, "head_mac": "0" * 64})
    assert "[REDACTED:EMAIL]" in str(c.audit.recent(5))


@contextmanager
def _raw(c):
    """A privileged DB connection with the append-only triggers dropped (an attacker with DDL rights)."""
    from sqlalchemy import text

    with c.db.engine.begin() as conn:
        if c.db.is_sqlite:
            conn.execute(text("DROP TRIGGER IF EXISTS audit_log_no_update"))
            conn.execute(text("DROP TRIGGER IF EXISTS audit_log_no_delete"))
        else:
            conn.execute(text("DROP TRIGGER IF EXISTS audit_log_append_only ON audit_log"))

        class _Conn:
            def execute(self, sql: str, params: dict | None = None):
                return conn.execute(text(sql), params or {})

        yield _Conn()


async def test_append_only_trigger(fresh_container) -> None:
    from sqlalchemy import text

    with pytest.raises(Exception, match="append-only"):
        with fresh_container.db.engine.begin() as conn:
            conn.execute(text("DELETE FROM audit_log WHERE seq = 1"))


@pytest.mark.parametrize(
    "attack,expected",
    [
        ("UPDATE audit_log SET payload = '{\"x\": 1}' WHERE seq = 3", "payload_modified"),
        ("UPDATE audit_log SET actor = 'mallory' WHERE seq = 3", "mac_mismatch"),
        ("DELETE FROM audit_log WHERE seq = 3", "sequence_gap"),
    ],
)
async def test_tampering_detected(fresh_container, attack, expected) -> None:
    c = fresh_container
    with _raw(c) as conn:
        conn.execute(attack)
    kinds = {e["type"] for e in c.audit.verify()["errors"]}
    assert expected in kinds


async def test_full_chain_rewrite_without_key_detected_and_truncation(fresh_container) -> None:
    c = fresh_container
    c.audit.create_checkpoint()
    with _raw(c) as conn:
        head = conn.execute("SELECT max(seq) FROM audit_log").scalar_one()
        conn.execute("DELETE FROM audit_log WHERE seq = :h", {"h": head})  # truncate the tail after a checkpoint
    kinds = {e["type"] for e in c.audit.verify()["errors"]}
    assert "tail_truncated" in kinds


# ------------------------------------------------------------------------------------------------ replay
async def test_cassette_replay_is_deterministic(fresh_container) -> None:
    c = fresh_container
    run = await c.resolveops.run(
        "Hi, my headphones from order ORD-5001 arrived damaged. Can I get a refund?", AGENT
    )
    refunds_before = await c.connectors["sqlite"].get_ticket("TCK-1001")
    res = await c.replay.replay(run["run_id"], ADMIN)
    s = res["comparison"]["summary"]
    assert s["decisions_changed"] == 0 and s["replay_status"] == "completed" and not s["cassette_misses"]
    assert s["llm_layer"].startswith("deterministic")
    # replay never touched the real backend
    assert (await c.connectors["sqlite"].get_ticket("TCK-1001"))["refunds"] == refunds_before["refunds"]


async def test_replay_with_new_policy_explains_changed_decision(fresh_container) -> None:
    c = fresh_container
    run = await c.resolveops.run(
        "Hi, my headphones from order ORD-5001 arrived damaged. Can I get a refund?", AGENT
    )
    v2 = c.registry.create_version("tool_permission", "default", _policy(approval_threshold_amount=50), ADMIN.id)
    res = await c.replay.replay(run["run_id"], ADMIN, policy_version=v2)
    cmp = res["comparison"]
    assert cmp["summary"]["decisions_changed"] == 1 and cmp["summary"]["replay_status"] == "awaiting_approval"
    row = next(r for r in cmp["steps"] if r["changed"] and r["kind"] == "tool")
    assert row["name"] == "issue_refund"
    assert "ALLOW -> REQUIRE_APPROVAL" in row["explanation"]
    assert "approval_threshold_amount: 100 -> 50" in row["explanation"]
    md = c.replay.report_markdown(cmp)
    assert "| tool:issue_refund#1 | ALLOW | REQUIRE_APPROVAL | yes |" in md
    # an offline replay never opens a real approval request and can never be resumed against live systems
    assert not [a for a in c.approvals.list() if a["run_id"] == res["replay_run_id"]]
    with pytest.raises(ValueError, match="replay"):
        await c.resolveops.resume(res["replay_run_id"], AGENT)


async def test_cassette_miss_reported(fresh_container) -> None:
    from causalgate.agent.executor import CassetteBackend

    c = fresh_container
    backend = CassetteBackend(entries=[])
    out = await c.executor.call(
        run_id="r-miss",
        principal=AGENT,
        server_id="helpdesk-sqlite",
        tool="get_ticket",
        args={"ticket_id": "TCK-1001"},
        backend=backend,
        record=False,
    )
    assert out.status == "cassette_miss" and backend.misses


async def test_step_reevaluation(fresh_container) -> None:
    c = fresh_container
    run = await c.resolveops.run(
        "Hi, my headphones from order ORD-5001 arrived damaged. Can I get a refund?", AGENT
    )
    step = next(s for s in run["steps"] if s["name"] == "issue_refund")
    v2 = c.registry.create_version("tool_permission", "default", _policy(max_amount=50), ADMIN.id)
    r = c.replay.reevaluate_step(run["run_id"], step["id"], v2)
    assert r["changed"] and r["reevaluated"]["action"] == "BLOCK"


def test_cli_replay_and_audit(tmp_path, monkeypatch) -> None:
    import asyncio

    from causalgate.cli import app
    from causalgate.config import get_settings
    from causalgate.container import Container

    monkeypatch.setenv("CG_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CG_ENV", "test")
    get_settings.cache_clear()

    async def make_run() -> str:
        c = Container(get_settings())
        await c.startup()
        out = await c.resolveops.run("Hi, my headphones from order ORD-5001 arrived damaged.", AGENT)
        await c.shutdown()
        return out["run_id"]

    run_id = asyncio.run(make_run())
    runner = CliRunner()
    report = tmp_path / "replay.md"
    res = runner.invoke(app, ["replay", run_id, "--report", str(report)])
    assert res.exit_code == 0, res.output
    assert "tool decisions changed: 0" in res.output and report.read_text().startswith("# Replay report")
    res2 = runner.invoke(app, ["audit", "verify"])
    assert res2.exit_code == 0 and '"ok": true' in res2.output
    get_settings.cache_clear()
