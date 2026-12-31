"""Autonomy Budget: each acting principal holds a risk budget that its own decisions spend and earn back.

Cost of one decision (deterministic, documented in docs/ASSURANCE_LOOP.md):

    base by the tool's autonomy class   green 1 | amber 4 | red 10 | unknown/denied 6
    + per finding                       medium 8 | high 20 (info and low: 0)
    + irreversibility                   amount / 50 for amount-bearing tools, at most 20

A decision that is allowed with no non-informational finding *earns* ``clean_earn`` points; time refills the budget
at ``refill_per_minute``; the balance never exceeds ``capacity``. The current balance sets the mode the *next*
decision runs under:

    autonomous     balance >= supervised_below      nothing changes
    supervised     approval_only_below <= balance   amber and red actions need a human approval
    approval_only  balance <  approval_only_below   every action needs a human approval

The overlay only ever turns ALLOW into REQUIRE_APPROVAL (reason ``AUTONOMY_BUDGET_SUPERVISED`` or
``AUTONOMY_BUDGET_EXHAUSTED``); it never loosens a decision. Settings come from the policy's optional
``autonomy_budget`` section, so a policy change (and its Time Machine replay) can tune them.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from causalgate.db.models import AutonomyBudgetState

if TYPE_CHECKING:
    from causalgate.db import Database

DEFAULTS: dict[str, Any] = {
    "enabled": True,
    "capacity": 100.0,
    "refill_per_minute": 1.5,
    "clean_earn": 2.0,
    "supervised_below": 60.0,
    "approval_only_below": 25.0,
    "costs": {
        "green": 1, "amber": 4, "red": 10, "unknown": 6, "medium": 8, "high": 20, "amount_divisor": 50, "amount_cap": 20,
    },
}  # fmt: skip
HISTORY = 40
MODES = ("autonomous", "supervised", "approval_only")


def settings_from(policy: dict[str, Any]) -> dict[str, Any]:
    cfg = dict(DEFAULTS)
    over = policy.get("autonomy_budget") or {}
    cfg.update({k: v for k, v in over.items() if k != "costs"})
    cfg["costs"] = {**DEFAULTS["costs"], **(over.get("costs") or {})}
    return cfg


def mode_for(balance: float, cfg: dict[str, Any]) -> str:
    if balance < float(cfg["approval_only_below"]):
        return "approval_only"
    if balance < float(cfg["supervised_below"]):
        return "supervised"
    return "autonomous"


def overlay(action: str, autonomy_class: str, mode: str | None) -> tuple[str, dict[str, Any] | None]:
    """Apply a budget mode to an engine decision. Pure: the Time Machine calls it with recorded balances."""
    if action != "ALLOW" or mode in (None, "autonomous"):
        return action, None
    if mode == "approval_only":
        return "REQUIRE_APPROVAL", {
            "code": "AUTONOMY_BUDGET_EXHAUSTED",
            "detector": "autonomy_budget",
            "severity": "info",
            "detail": "the agent's autonomy budget is exhausted: every action needs a human approval",
        }
    if autonomy_class in ("amber", "red"):
        return "REQUIRE_APPROVAL", {
            "code": "AUTONOMY_BUDGET_SUPERVISED",
            "detector": "autonomy_budget",
            "severity": "info",
            "detail": f"the agent's autonomy budget is low: {autonomy_class} actions need a human approval",
        }
    return action, None


def decision_cost(
    autonomy_class: str, reasons: list[dict[str, Any]], tool_cfg: dict[str, Any], arguments: dict[str, Any],
    cfg: dict[str, Any],
) -> tuple[float, dict[str, float]]:  # fmt: skip
    costs = cfg["costs"]
    parts: dict[str, float] = {"base": float(costs.get(autonomy_class, costs["unknown"]))}
    sev = [r.get("severity") for r in reasons]
    if sev.count("medium"):
        parts["medium_findings"] = float(costs["medium"]) * sev.count("medium")
    if sev.count("high"):
        parts["high_findings"] = float(costs["high"]) * sev.count("high")
    amt_field = tool_cfg.get("amount_field")
    if amt_field and amt_field in arguments:
        try:
            amount = abs(float(arguments[amt_field]))
        except (TypeError, ValueError):
            amount = 0.0
        if amount:
            parts["irreversibility"] = min(amount / float(costs["amount_divisor"]), float(costs["amount_cap"]))
    return round(sum(parts.values()), 3), parts


def is_clean(action: str, reasons: list[dict[str, Any]]) -> bool:
    return action == "ALLOW" and all(r.get("severity") in ("info", "low") for r in reasons)


@dataclass
class BudgetView:
    principal_id: str
    balance: float
    capacity: float
    mode: str
    spent_total: float
    earned_total: float
    decisions: int
    history: list[dict[str, Any]]
    updated_at: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "principal_id": self.principal_id,
            "balance": round(self.balance, 2),
            "capacity": self.capacity,
            "percent": round(100 * self.balance / self.capacity, 1) if self.capacity else 0.0,
            "mode": self.mode,
            "spent_total": round(self.spent_total, 2),
            "earned_total": round(self.earned_total, 2),
            "decisions": self.decisions,
            "history": self.history,
            "updated_at": self.updated_at,
        }


class AutonomyBudgets:
    def __init__(self, db: Database, clock: Any = None):
        self.db = db
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()

    def _refilled(self, row: AutonomyBudgetState | None, cfg: dict[str, Any], now: datetime) -> float:
        if row is None:
            return float(cfg["capacity"])
        last = row.updated_at if row.updated_at.tzinfo else row.updated_at.replace(tzinfo=UTC)
        minutes = max(0.0, (now - last).total_seconds() / 60.0)
        return min(float(cfg["capacity"]), row.balance + minutes * float(cfg["refill_per_minute"]))

    def _view(
        self, principal_id: str, row: AutonomyBudgetState | None, cfg: dict[str, Any], now: datetime
    ) -> BudgetView:
        bal = self._refilled(row, cfg, now)
        return BudgetView(
            principal_id=principal_id,
            balance=bal,
            capacity=float(cfg["capacity"]),
            mode=mode_for(bal, cfg),
            spent_total=row.spent_total if row else 0.0,
            earned_total=row.earned_total if row else 0.0,
            decisions=row.decisions if row else 0,
            history=list(row.history or []) if row else [],
            updated_at=(row.updated_at.isoformat() if row else now.isoformat()),
        )

    def get(self, principal_id: str, policy: dict[str, Any]) -> BudgetView:
        cfg = settings_from(policy)
        with self.db.session() as s:
            return self._view(principal_id, s.get(AutonomyBudgetState, principal_id), cfg, self._clock())

    def all(self, policy: dict[str, Any]) -> list[BudgetView]:
        from sqlalchemy import select

        cfg = settings_from(policy)
        now = self._clock()
        with self.db.session() as s:
            rows = s.scalars(select(AutonomyBudgetState).order_by(AutonomyBudgetState.principal_id)).all()
            return [self._view(r.principal_id, r, cfg, now) for r in rows]

    def charge(
        self, principal_id: str, policy: dict[str, Any], *, decision_id: str, tool: str, action: str,
        cost: float, parts: dict[str, float], clean: bool,
    ) -> BudgetView:  # fmt: skip
        cfg = settings_from(policy)
        now = self._clock()
        with self._lock, self.db.session() as s:
            row = s.get(AutonomyBudgetState, principal_id)
            before = self._refilled(row, cfg, now)
            earned = float(cfg["clean_earn"]) if clean else 0.0
            after = max(0.0, min(float(cfg["capacity"]), before - cost + earned))
            if row is None:
                row = AutonomyBudgetState(principal_id=principal_id, balance=after, spent_total=0.0,
                                          earned_total=0.0, decisions=0, history=[], updated_at=now)  # fmt: skip
                s.add(row)
            row.balance = after
            row.spent_total = (row.spent_total or 0.0) + cost
            row.earned_total = (row.earned_total or 0.0) + earned
            row.decisions = (row.decisions or 0) + 1
            entry = {"ts": now.isoformat(timespec="seconds"), "decision": decision_id, "tool": tool,
                     "action": action, "cost": cost, "earned": earned, "parts": parts,
                     "before": round(before, 2), "after": round(after, 2), "mode_after": mode_for(after, cfg)}  # fmt: skip
            row.history = [entry, *list(row.history or [])][:HISTORY]
            row.updated_at = now
            s.flush()
            return self._view(principal_id, row, cfg, now)

    def reset(self, principal_id: str) -> bool:
        with self._lock, self.db.session() as s:
            row = s.get(AutonomyBudgetState, principal_id)
            if row is None:
                return False
            s.delete(row)
            return True
