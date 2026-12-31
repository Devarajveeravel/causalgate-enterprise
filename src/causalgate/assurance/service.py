"""AssuranceService: the journal + receipts + autonomy budget around *governed* decisions.

Only real action paths call it (the agent executor and the demo traffic generator). Benchmarks, dry runs
(``/api/mcp/evaluate``), the playground and replays never do, so their results are unaffected by construction.

Per governed decision:
1. ``govern`` applies the acting principal's autonomy-budget mode to the engine decision (it can only tighten);
2. the caller applies human approvals as before;
3. ``record`` snapshots the inputs the engine saw (integrity status, the run's trajectory counters/findings and
   value provenance) so the Policy Time Machine can replay it, issues the receipt, charges the budget, and seals a
   Merkle batch once enough receipts are pending.
"""

from __future__ import annotations

import logging
import secrets
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select

from causalgate import __version__
from causalgate.assurance import autonomy, merkle, receipts
from causalgate.db.models import DecisionJournalEntry, ReceiptBatch
from causalgate.security.canonical import canonical_json

if TYPE_CHECKING:
    from causalgate.container import Container
    from causalgate.mcp_gate.engine import Decision, ToolCallContext

log = logging.getLogger(__name__)

SEAL_EVERY = 64  # receipts per Merkle batch (a pending receipt is also sealed on demand by an operator)
MAX_BATCH = 1024


@dataclass
class Governed:
    """What ``govern`` decided; handed back to ``record`` so the receipt and the charge use the same view."""

    base_action: str
    autonomy_mode: str | None
    balance_before: float | None
    overlay_reason: dict[str, Any] | None = None
    extra: dict[str, Any] = field(default_factory=dict)


def _scalar_args(args: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in args.items() if isinstance(v, (str, int, float, bool)) and not isinstance(v, bool)}


class AssuranceService:
    def __init__(self, c: Container):
        self.c = c
        self.budgets = autonomy.AutonomyBudgets(c.db)
        self._seal_lock = threading.Lock()
        self.enabled = bool(getattr(c.settings, "decision_journal", True))

    # ------------------------------------------------------------------ 1. govern (before human approval)
    def govern(self, ctx: ToolCallContext, decision: Decision, policy: tuple[int, dict[str, Any]]) -> Governed:
        base = decision.action
        cfg = autonomy.settings_from(policy[1])
        if not self.enabled or not cfg.get("enabled", True):
            return Governed(base_action=base, autonomy_mode=None, balance_before=None)
        view = self.budgets.get(ctx.principal_id, policy[1])
        new_action, reason = autonomy.overlay(decision.action, decision.risk, view.mode)
        if reason is not None:
            decision.action = new_action
            decision.reasons.append(reason)
        return Governed(
            base_action=base, autonomy_mode=view.mode, balance_before=view.balance, overlay_reason=reason
        )

    # ------------------------------------------------------------------ 3. record (after human approval)
    def _observed(self, ctx: ToolCallContext, governed: Governed) -> dict[str, Any]:
        obs: dict[str, Any] = {"budget": {"mode": governed.autonomy_mode, "balance": governed.balance_before}}
        if ctx.server_id is not None:
            try:
                st = self.c.mcp_registry.integrity(ctx.server_id, ctx.tool_name)
                obs["integrity"] = {"ok": st.ok, "code": st.code, "detail": st.detail,
                                    "input_schema": st.input_schema}  # fmt: skip
            except Exception as e:  # pragma: no cover - integrity is read-only; never fail a decision over it
                obs["integrity_error"] = type(e).__name__
        traj = ctx.trajectory
        if traj is not None:
            try:
                total, per_tool, refund_total = traj.call_counts()
                # check() and value_provenance() only read run state, so calling them here is side-effect free.
                found = traj.check(ctx.tool_name, ctx.arguments, ctx.plan_step_id)
                classify = getattr(traj, "value_provenance", None)
                prov = {}
                if classify is not None:
                    for k, v in _scalar_args(ctx.arguments).items():
                        cls = classify(v)
                        if cls is not None:
                            prov[k] = cls
                obs["trajectory"] = {"total": total, "per_tool": dict(per_tool), "refund_total": refund_total,
                                     "findings": [f.as_dict() | {"severity": f.severity} for f in found],
                                     "provenance": prov}  # fmt: skip
            except Exception as e:  # pragma: no cover
                obs["trajectory_error"] = type(e).__name__
        return obs

    def record(
        self, ctx: ToolCallContext, decision: Decision, policy: tuple[int, dict[str, Any]], governed: Governed,
        source: str,
    ) -> dict[str, Any] | None:  # fmt: skip
        if not self.enabled:
            return None
        try:
            return self._record(ctx, decision, policy, governed, source)
        except Exception:  # never let the assurance layer break a decision that has already been made
            log.exception("assurance record failed for %s", ctx.tool_name)
            return None

    def _record(
        self, ctx: ToolCallContext, decision: Decision, policy: tuple[int, dict[str, Any]], governed: Governed,
        source: str,
    ) -> dict[str, Any]:  # fmt: skip
        pv, pol = policy
        rid = f"dr_{secrets.token_hex(8)}"
        ts = receipts.now_iso()
        salt = receipts.new_salt()
        phash = receipts.policy_hash(pol)
        codes = sorted({r.get("code", "") for r in decision.reasons if r.get("code")})
        receipt = receipts.build_receipt(
            receipt_id=rid, ts=ts, environment=self.c.environment, source=source,
            principal_id=ctx.principal_id, principal_role=ctx.principal_role, tool=ctx.tool_name,
            server_id=ctx.server_id, run_id=ctx.run_id, action=decision.action, base_action=governed.base_action,
            codes=codes, policy_version=pv, policy_sha256=phash,
            input_commitment=receipts.commitment(salt, ctx.arguments), autonomy_mode=governed.autonomy_mode,
            engine_version=__version__,
        )  # fmt: skip
        entry = DecisionJournalEntry(
            id=rid, ts=ts, source=source, run_id=ctx.run_id, principal_id=ctx.principal_id,
            principal_role=ctx.principal_role, tool_name=ctx.tool_name, server_id=ctx.server_id,
            plan_step_id=ctx.plan_step_id, arguments=ctx.arguments, observed=self._observed(ctx, governed),
            policy_version=pv, policy_hash=phash, base_action=governed.base_action, action=decision.action,
            codes=codes, engine_version=__version__, input_salt=salt, receipt=receipt,
            leaf_hash=receipts.leaf_hex(receipt),
        )  # fmt: skip
        with self.c.db.session() as s:
            s.add(entry)
        budget = None
        cfg = autonomy.settings_from(pol)
        if governed.autonomy_mode is not None and cfg.get("enabled", True):
            tool_cfg = (pol.get("tools") or {}).get(ctx.tool_name) or {}
            cost, parts = autonomy.decision_cost(decision.risk, decision.reasons, tool_cfg, ctx.arguments, cfg)
            budget = self.budgets.charge(
                ctx.principal_id, pol, decision_id=rid, tool=ctx.tool_name, action=decision.action, cost=cost,
                parts=parts, clean=autonomy.is_clean(decision.action, decision.reasons),
            ).as_dict()  # fmt: skip
        if self.pending_count() >= SEAL_EVERY:
            self.seal(actor="system")
        return {"receipt_id": rid, "budget": budget}

    # ------------------------------------------------------------------ receipts: sealing and bundles
    def pending_count(self) -> int:
        with self.c.db.session() as s:
            return int(s.scalar(select(func.count()).where(DecisionJournalEntry.batch_id.is_(None))) or 0)

    def seal(self, actor: str = "system") -> dict[str, Any] | None:
        """Seal every pending receipt (oldest first, at most MAX_BATCH) into one signed Merkle batch."""
        with self._seal_lock:
            with self.c.db.session() as s:
                rows = s.scalars(
                    select(DecisionJournalEntry)
                    .where(DecisionJournalEntry.batch_id.is_(None))
                    .order_by(DecisionJournalEntry.ts, DecisionJournalEntry.id)
                    .limit(MAX_BATCH)
                ).all()
                if not rows:
                    return None
                leaves = [bytes.fromhex(r.leaf_hash) for r in rows]
                root_hex = merkle.root(leaves).hex()
                batch = ReceiptBatch(root=root_hex, size=len(rows), head="", signature="",
                                     public_key_id=self.c.keys.checkpoint_key_id, created_at=receipts.now_iso())  # fmt: skip
                s.add(batch)
                s.flush()
                head = receipts.head_body(batch.id, root_hex, len(rows), self.c.environment,
                                          self.c.keys.checkpoint_key_id, batch.created_at)  # fmt: skip
                batch.head = head
                batch.signature = self.c.keys.checkpoint_private.sign(head.encode("utf-8")).hex()
                for i, r in enumerate(rows):
                    r.batch_id, r.leaf_index = batch.id, i
                bid, size = batch.id, len(rows)
            audit = self.c.audit.append(actor, "receipts.seal", "receipt_batch", str(bid),
                                        {"root": root_hex, "size": size})  # fmt: skip
            with self.c.db.session() as s:
                b = s.get(ReceiptBatch, bid)
                if b is not None:
                    b.audit_seq = int(audit["seq"])
            self._prune()
            return {"batch": bid, "root": root_hex, "size": size, "audit_seq": audit["seq"]}

    def _prune(self) -> int:
        """Drop the journal rows of the oldest sealed batches beyond ``decision_journal_max`` (whole batches only, so
        every remaining receipt stays provable; batch heads are kept)."""
        cap = int(getattr(self.c.settings, "decision_journal_max", 20000))
        removed = 0
        with self.c.db.session() as s:
            total = int(s.scalar(select(func.count()).select_from(DecisionJournalEntry)) or 0)
            if total <= cap:
                return 0
            for (bid,) in s.execute(select(ReceiptBatch.id).order_by(ReceiptBatch.id)).all():
                if total - removed <= cap:
                    break
                n = s.query(DecisionJournalEntry).filter(DecisionJournalEntry.batch_id == bid).delete()
                removed += int(n)
        return removed

    def public_key_hex(self) -> str:
        return receipts.public_key_hex(self.c.keys.checkpoint_public)

    def bundle(self, receipt_id: str) -> dict[str, Any] | None:
        with self.c.db.session() as s:
            e = s.get(DecisionJournalEntry, receipt_id)
            if e is None:
                return None
            if e.batch_id is None:
                return {"type": "pending", "receipt": e.receipt, "detail": "not sealed into a batch yet"}
            b = s.get(ReceiptBatch, e.batch_id)
            leaves = s.scalars(
                select(DecisionJournalEntry.leaf_hash)
                .where(DecisionJournalEntry.batch_id == e.batch_id)
                .order_by(DecisionJournalEntry.leaf_index)
            ).all()
            assert b is not None and e.leaf_index is not None
            return receipts.build_bundle(e.receipt, e.leaf_index, list(leaves), b.head, b.signature,
                                         self.public_key_hex(), b.audit_seq)  # fmt: skip

    # ------------------------------------------------------------------ reads
    def entries(
        self, *, limit: int = 100, source: str | None = None, principal: str | None = None, tool: str | None = None,
        action: str | None = None, include_arguments: bool = False,
    ) -> list[dict[str, Any]]:  # fmt: skip
        q = select(DecisionJournalEntry).order_by(DecisionJournalEntry.ts.desc(), DecisionJournalEntry.id.desc())
        if source:
            q = q.where(DecisionJournalEntry.source == source)
        if principal:
            q = q.where(DecisionJournalEntry.principal_id == principal)
        if tool:
            q = q.where(DecisionJournalEntry.tool_name == tool)
        if action:
            q = q.where(DecisionJournalEntry.action == action)
        with self.c.db.session() as s:
            return [self.entry_dict(e, include_arguments) for e in s.scalars(q.limit(max(1, min(limit, 1000))))]

    @staticmethod
    def entry_dict(e: DecisionJournalEntry, include_arguments: bool = False) -> dict[str, Any]:
        d = {
            "id": e.id, "ts": e.ts, "source": e.source, "run_id": e.run_id, "principal_id": e.principal_id,
            "principal_role": e.principal_role, "tool": e.tool_name, "server_id": e.server_id,
            "policy_version": e.policy_version, "policy_hash": e.policy_hash, "base_action": e.base_action,
            "action": e.action, "codes": e.codes, "engine_version": e.engine_version,
            "sealed": e.batch_id is not None, "batch_id": e.batch_id, "leaf_index": e.leaf_index,
            "autonomy_mode": (e.observed or {}).get("budget", {}).get("mode"),
        }  # fmt: skip
        if include_arguments:
            d["arguments"] = e.arguments
            d["observed"] = e.observed
        return d

    def batches(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.c.db.session() as s:
            rows = s.scalars(select(ReceiptBatch).order_by(ReceiptBatch.id.desc()).limit(limit)).all()
            return [{"id": b.id, "root": b.root, "size": b.size, "created_at": b.created_at, "audit_seq": b.audit_seq,
                     "public_key_id": b.public_key_id} for b in rows]  # fmt: skip

    def stats(self) -> dict[str, Any]:
        with self.c.db.session() as s:
            total = int(s.scalar(select(func.count()).select_from(DecisionJournalEntry)) or 0)
            by_action = dict(s.execute(select(DecisionJournalEntry.action, func.count()).group_by(
                DecisionJournalEntry.action)).all())  # fmt: skip
            batches = int(s.scalar(select(func.count()).select_from(ReceiptBatch)) or 0)
        return {"decisions": total, "by_action": by_action, "batches": batches, "pending": self.pending_count(),
                "public_key": self.public_key_hex(), "public_key_id": self.c.keys.checkpoint_key_id}  # fmt: skip

    def canonical_policy(self, version: int) -> dict[str, Any] | None:
        try:
            return self.c.registry.get_version("tool_permission", "default", version)
        except Exception:
            return None


__all__ = ["AssuranceService", "Governed", "canonical_json"]
