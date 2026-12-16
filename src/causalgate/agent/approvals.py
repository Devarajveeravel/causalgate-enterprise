"""Human approval gates with independent-approver enforcement and single-use, argument-bound approvals."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import select

from causalgate.db.models import ApprovalRequest, Run
from causalgate.security.canonical import canonical_hash
from causalgate.security.pii import redact_obj

if TYPE_CHECKING:
    from causalgate.auth import Principal
    from causalgate.container import Container


class ApprovalError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class ApprovalService:
    def __init__(self, container: Container):
        self.c = container

    def create(
        self, *, run_id: str | None, tool: str, args: dict[str, Any], reason: str, risk: str, requested_by: str
    ) -> str:
        aid = f"apr_{uuid.uuid4().hex[:12]}"
        with self.c.db.session() as s:
            s.add(
                ApprovalRequest(
                    id=aid,
                    run_id=run_id,
                    tool_name=tool,
                    args_redacted=redact_obj(args),
                    args_hash=canonical_hash(args),
                    reason=reason,
                    risk=risk,
                    requested_by=requested_by,
                )
            )
        self.c.audit.append(
            requested_by,
            "approval.requested",
            "approval",
            aid,
            {"run_id": run_id, "tool": tool, "risk": risk, "reason": reason, "args": redact_obj(args)},
        )
        self.c.metrics.inc("approvals.requested")
        return aid

    def decide(self, approval_id: str, approver: Principal, approve: bool, comment: str = "") -> dict[str, Any]:
        if not approver.can("approvals:decide"):
            raise ApprovalError("NOT_AN_APPROVER", "principal lacks approvals:decide")
        with self.c.db.session() as s:
            req = s.get(ApprovalRequest, approval_id)
            if req is None:
                raise ApprovalError("NOT_FOUND", "approval request not found")
            if req.status != "pending":
                raise ApprovalError("ALREADY_DECIDED", f"approval is already {req.status}")
            run_owner = None
            if req.run_id:
                run = s.get(Run, req.run_id)
                run_owner = run.principal_id if run else None
            if approver.id in (req.requested_by, run_owner):
                raise ApprovalError(
                    "SELF_APPROVAL_FORBIDDEN",
                    "the approver must be independent of the requester (two-person rule)",
                )
            req.status = "approved" if approve else "rejected"
            req.decided_by = approver.id
            req.decided_at = datetime.now(UTC)
            req.comment = comment
            out = self._dict(req)
        self.c.audit.append(
            approver.id,
            "approval.approved" if approve else "approval.rejected",
            "approval",
            approval_id,
            {"tool": out["tool_name"], "run_id": out["run_id"], "comment": comment},
        )
        self.c.metrics.inc("approvals.approved" if approve else "approvals.rejected")
        return out

    def consume(self, approval_id: str, tool: str, args: dict[str, Any], run_id: str | None) -> tuple[bool, str]:
        """Approvals are single-use and bound to the exact tool + arguments + run they were granted for."""
        with self.c.db.session() as s:
            req = s.get(ApprovalRequest, approval_id)
            if req is None:
                return False, "approval not found"
            if req.status != "approved":
                return False, f"approval is {req.status}"
            if req.consumed:
                return False, "approval already used"
            if req.tool_name != tool or req.args_hash != canonical_hash(args) or req.run_id != run_id:
                return False, "approval does not match this tool call"
            req.consumed = True
            return True, req.decided_by or ""

    def get(self, approval_id: str) -> dict[str, Any] | None:
        with self.c.db.session() as s:
            req = s.get(ApprovalRequest, approval_id)
            return self._dict(req) if req else None

    def list(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self.c.db.session() as s:
            q = select(ApprovalRequest).order_by(ApprovalRequest.created_at.desc()).limit(limit)
            if status:
                q = q.where(ApprovalRequest.status == status)
            return [self._dict(r) for r in s.scalars(q)]

    @staticmethod
    def _dict(r: ApprovalRequest) -> dict[str, Any]:
        return {
            "id": r.id,
            "run_id": r.run_id,
            "tool_name": r.tool_name,
            "args": r.args_redacted,
            "reason": r.reason,
            "risk": r.risk,
            "status": r.status,
            "requested_by": r.requested_by,
            "decided_by": r.decided_by,
            "decided_at": r.decided_at.isoformat() if r.decided_at else None,
            "comment": r.comment,
            "consumed": r.consumed,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
