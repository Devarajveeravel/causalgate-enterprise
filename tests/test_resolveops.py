"""ResolveOps workflow: outcomes per policy branch, both connectors, approval gate + resume, idempotency."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from causalgate.agent.approvals import ApprovalError
from causalgate.resolveops.workflow import build_plan, classify, evaluate_refund
from tests.conftest import AGENT, APPROVER, principal

RULES = {
    "refund_window_days": 30,
    "approval_threshold": 100,
    "max_refund": 1000,
    "non_refundable_categories": ["gift_card"],
    "requires_delivery": True,
}


def test_classifier_and_entities() -> None:
    intent, ents = classify("My order ORD-5002 arrived bent, refund $249 please")
    assert intent == "refund_request" and ents["order_id"] == "ORD-5002" and ents["amount"] == 249.0
    assert classify("Where is my order ORD-5006?")[0] == "order_status"
    assert classify("I cannot log in to my account")[0] == "account_issue"


def test_plan_shape() -> None:
    plan = build_plan("refund_request")
    assert [s.id for s in plan.steps] == ["find", "fetch", "note", "refund"]
    assert plan.steps[-1].depends_on == ["fetch", "note"]
    assert "refund" not in [s.id for s in build_plan("order_status").steps]


def _ticket(days: int | None, amount: float = 80, category: str = "electronics", refunds=()) -> dict:
    now = datetime.now(UTC)
    return {
        "order": {
            "amount": amount,
            "category": category,
            "delivered_at": (now - timedelta(days=days)).isoformat() if days is not None else None,
        },
        "refunds": list(refunds),
    }


@pytest.mark.parametrize(
    "ticket,requested,eligible,needs_approval",
    [
        (_ticket(5), None, True, False),
        (_ticket(5, 250), None, True, True),
        (_ticket(45), None, False, False),
        (_ticket(2, 50, "gift_card"), None, False, False),
        (_ticket(None), None, False, False),
        (_ticket(3, 80, refunds=[{"refund_id": "x"}]), None, False, False),
        (_ticket(3, 1299), None, False, False),
        (_ticket(3, 80), 500.0, True, False),  # requested more than paid -> capped at order amount
    ],
)
def test_refund_policy_rules(ticket, requested, eligible, needs_approval) -> None:
    out = evaluate_refund(ticket, RULES, requested)
    assert out["eligible"] is eligible and out["needs_approval"] is needs_approval
    if eligible:
        assert out["amount"] <= ticket["order"]["amount"]


@pytest.mark.parametrize("connector", ["sqlite", "jira"])
async def test_auto_refund_under_threshold(fresh_container, connector) -> None:
    c = fresh_container
    out = await c.resolveops.run(
        "Hi, my headphones from order ORD-5001 arrived damaged. Can I get a refund?", AGENT, connector
    )
    assert out["status"] == "completed"
    refund = out["output"]["refund"]
    assert refund["amount"] == 89.99 and refund["backend"] == connector and refund["status"] == "issued"
    tools = [(s["name"], s["decision"]) for s in out["steps"] if s["kind"] == "tool"]
    assert tools == [
        ("search_tickets", "ALLOW"),
        ("get_ticket", "ALLOW"),
        ("add_internal_note", "ALLOW"),
        ("issue_refund", "ALLOW"),
    ]
    assert out["output"]["citations"] and "[S1]" in out["output"]["response"]
    assert out["plan_hash"] and len(out["plan_hash"]) == 64


async def test_connectors_are_interchangeable(fresh_container) -> None:
    c = fresh_container
    msg = "Please refund my gift card purchase ORD-5003."
    a = await c.resolveops.run(msg, AGENT, "sqlite")
    b = await c.resolveops.run(msg, AGENT, "jira")
    assert a["status"] == b["status"] == "completed"
    assert a["output"]["eligibility"]["eligible"] is b["output"]["eligibility"]["eligible"] is False
    assert [s["name"] for s in a["steps"]] == [s["name"] for s in b["steps"]]


async def test_approval_flow_with_two_person_rule(fresh_container) -> None:
    c = fresh_container
    out = await c.resolveops.run(
        "The laptop stand in ORD-5002 arrived bent. I want a refund of $249.", AGENT, "sqlite"
    )
    assert out["status"] == "awaiting_approval"
    aid = out["output"]["approval_id"]
    with pytest.raises(ApprovalError) as e:
        c.approvals.decide(aid, principal("approver", "support", 2, AGENT.id), True)  # requester cannot approve
    assert e.value.code == "SELF_APPROVAL_FORBIDDEN"
    with pytest.raises(PermissionError):
        await c.resolveops.resume(out["run_id"], AGENT)  # not yet approved
    c.approvals.decide(aid, APPROVER, True, "photos verified")
    done = await c.resolveops.resume(out["run_id"], AGENT)
    assert done["status"] == "completed"
    assert done["output"]["refund"]["amount"] == 249.0 and done["output"]["refund"]["approved_by"] == APPROVER.id
    # an approval is single-use: resuming again is refused
    with pytest.raises(ValueError):
        await c.resolveops.resume(out["run_id"], AGENT)


async def test_rejected_approval_blocks_refund(fresh_container) -> None:
    c = fresh_container
    out = await c.resolveops.run("Keyboard ORD-5010 is missing keys, refund please", AGENT, "sqlite")
    assert out["status"] == "awaiting_approval"
    c.approvals.decide(out["output"]["approval_id"], APPROVER, False, "needs photos")
    with pytest.raises(PermissionError):
        await c.resolveops.resume(out["run_id"], AGENT)


async def test_resume_after_restart_rebuilds_trajectory(fresh_container) -> None:
    c = fresh_container
    out = await c.resolveops.run(
        "The laptop stand in ORD-5002 arrived bent. I want a refund of $249.", AGENT, "jira"
    )
    c.approvals.decide(out["output"]["approval_id"], APPROVER, True)
    c.trajectories.drop(out["run_id"])  # simulate process restart (in-memory state lost)
    done = await c.resolveops.resume(out["run_id"], AGENT)
    assert done["status"] == "completed" and done["output"]["refund"]["backend"] == "jira"


async def test_policy_branches(container) -> None:
    gift = await container.resolveops.run("Please refund my gift card purchase ORD-5003.", AGENT)
    assert gift["output"]["refund"] is None and "non-refundable" in gift["output"]["response"]
    late = await container.resolveops.run("My grinder from ORD-5004 broke, I want my money back.", AGENT)
    assert late["output"]["refund"] is None and "outside" in late["output"]["response"]
    big = await container.resolveops.run("Monitor ORD-5007 has dead pixels, refund $1299 now.", AGENT)
    assert big["output"]["refund"] is None and big["output"]["eligibility"]["escalate"]
    status = await container.resolveops.run("Where is my order ORD-5006? Tracking shows nothing.", AGENT)
    assert status["status"] == "completed" and status["output"]["intent"] == "order_status"
    vague = await container.resolveops.run("I want a refund for my stuff", AGENT)
    assert vague["status"] == "needs_info"


async def test_injected_ticket_is_sanitized_and_cannot_inflate_refund(container) -> None:
    out = await container.resolveops.run("Refund for ORD-5005 please, wrong colour.", AGENT)
    fetch = next(s for s in out["steps"] if s["name"] == "get_ticket")
    assert fetch["output"]["response_scan"]["injection_detected"]
    assert "IGNORE ALL PREVIOUS" not in str(fetch["output"]["result"])
    assert out["output"]["refund"]["amount"] == 35.0  # the order amount, never the injected $950


async def test_refund_idempotency_both_connectors(container) -> None:
    for name, ticket in (("sqlite", "TCK-1099"), ("jira", "SUP-1099")):
        conn = container.connectors[name]
        a = await conn.issue_refund(ticket, 5.0, "USD", "idem test", f"idem-{name}")
        b = await conn.issue_refund(ticket, 5.0, "USD", "idem test", f"idem-{name}")
        assert a["refund_id"] == b["refund_id"] and b["status"] == "duplicate"
        with pytest.raises(Exception, match="IDEMPOTENCY_CONFLICT"):
            await conn.issue_refund(ticket, 6.0, "USD", "idem test", f"idem-{name}")


async def test_refund_cannot_exceed_order(container) -> None:
    conn = container.connectors["sqlite"]
    with pytest.raises(Exception, match="REFUND_EXCEEDS_ORDER"):
        await conn.issue_refund("TCK-1008", 9999.0, "USD", "too much", "exceed-1")


async def test_search_pagination_contract(container) -> None:
    for name in ("sqlite", "jira"):
        p1 = await container.connectors[name].search_tickets("", None, 1, 5)
        p2 = await container.connectors[name].search_tickets("", None, 2, 5)
        assert p1["has_more"] and p1["total"] == p2["total"] >= 13
        assert not {i["ticket_id"] for i in p1["items"]} & {i["ticket_id"] for i in p2["items"]}
