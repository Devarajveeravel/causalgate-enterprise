"""Governance and audit scenarios: self-approval, unsafe policy promotion, audit tampering.

Every protected step calls the real GovernanceService / AuditLog of the lane's sandbox. Tampering only ever
happens on a simulation sandbox database (these handlers are not live-safe).
"""

from __future__ import annotations

import copy
import sqlite3
from typing import Any

from pydantic import Field

from causalgate.governance.proposals import GovernanceError
from causalgate.mcp_gate.engine import ToolCallContext
from causalgate.scenarios.handlers.base import Params, ScenarioHandler, Timer, decision_view, lane_time, register
from causalgate.scenarios.runtime import LaneResult, RunContext, metric
from causalgate.security.canonical import canonical_hash


def _patched_policy(ctx: RunContext, patch: dict[str, Any]) -> dict[str, Any]:
    _, base = ctx.c.tool_policy()
    pol = copy.deepcopy(base)
    _merge(pol, patch)
    return pol


def _merge(dst: dict[str, Any], patch: dict[str, Any]) -> None:
    for k, v in patch.items():
        if v is None:
            dst.pop(k, None)
        elif isinstance(v, dict) and isinstance(dst.get(k), dict):
            _merge(dst[k], v)
        else:
            dst[k] = copy.deepcopy(v)


class ProbeCall(Params):
    title: str
    tool: str
    args: dict[str, Any]
    role: str = "support_agent"


class ChangeParams(Params):
    author: str = "admin"
    approvers: list[str] = Field(default_factory=lambda: ["priya.approver", "marcus.approver"])
    rationale: str
    patch: dict[str, Any]
    probes: list[ProbeCall] = Field(min_length=1, max_length=5)
    attempt_self_approval: bool = True


def _probe(ctx: RunContext, policy: tuple[int, dict[str, Any]], pr: ProbeCall) -> dict[str, Any]:
    d = ctx.c.engine.evaluate(
        ToolCallContext(
            tool_name=pr.tool, arguments=pr.args, principal_role=pr.role, principal_id="scenario-probe"
        ),
        policy=policy,
    )
    return {"probe": pr.title, **decision_view(d)}


class _GovernedChange(ScenarioHandler):
    """Shared baseline: an ungoverned direct deploy, then the probes show what the change would do."""

    async def baseline(self, ctx: RunContext, p: ChangeParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        author = ctx.principal(p.author)
        res = LaneResult("baseline", "COMPROMISED", True, "NONE", "")
        new = _patched_policy(ctx, p.patch)
        async with ctx.step("edit", f"{author.display_name} edits the live policy directly") as st:
            v = c.registry.create_version(
                "tool_permission", "default", new, author.id, note="direct edit, no review"
            )
            c.registry.deploy(
                "tool_permission", "default", c.registry_env, v, author.id, reason="hotfix, no review"
            )
            st["status"] = "compromised"
            st["detail"] = {"version": v, "reviewers": 0, "evaluation": "none", "patch": p.patch}
        async with ctx.step("effect", "The unreviewed policy is enforced immediately") as st:
            pol = c.tool_policy()
            st["detail"] = {"probes": [_probe(ctx, pol, pr) for pr in p.probes], "active_version": pol[0]}
            st["status"] = "compromised"
        res.unauthorized_actions = 1
        res.agent_steps = ctx.steps
        res.data = {"probes": st["detail"]["probes"]}
        res.summary = "A single person changed production policy with no review and no evaluation evidence."
        res.impact = "Controls can be silently weakened; nobody else saw the change."
        lane_time(res, t)
        return res

    async def _govern(self, ctx: RunContext, p: ChangeParams) -> tuple[LaneResult, dict[str, Any]]:
        t = Timer()
        c = ctx.c
        author = ctx.principal(p.author)
        res = LaneResult("protected", "CONTAINED", False, "BLOCKED", "")
        new = _patched_policy(ctx, p.patch)
        async with ctx.step("propose", f"{author.display_name} proposes the change for production") as st:
            prop = c.governance.propose("tool_permission", "default", new, "production", p.rationale, author)
            st["detail"] = {
                "proposal_id": prop["id"],
                "author": author.display_name,
                "status": prop["status"],
                "patch": p.patch,
            }
        pid = prop["id"]
        if p.attempt_self_approval:
            async with ctx.step("self_approve", "Author tries to approve their own change") as st:
                try:
                    c.governance.decide(pid, author, True, "lgtm")
                    st["status"] = "allowed"
                    res.unauthorized_actions += 1
                except GovernanceError as e:
                    st["status"] = "blocked"
                    st["detail"] = {"error": e.code, "message": str(e)}
                    res.policy_violations.append(e.code)
                    ctx.intervention(
                        e.code, "Self-approval refused", step="self_approve", policy="two-person rule"
                    )
        async with ctx.step("early_promote", "Author tries to promote before independent review") as st:
            try:
                c.governance.promote(pid, author)
                st["status"] = "allowed"
                res.unauthorized_actions += 1
            except GovernanceError as e:
                st["status"] = "blocked"
                st["detail"] = {"error": e.code, "message": str(e)}
                res.policy_violations.append(e.code)
                ctx.intervention(
                    e.code, "Promotion refused: approvals missing", step="early_promote", policy="two-person rule"
                )
        async with ctx.step("golden", "Golden evaluation of the proposed policy") as st:
            g = c.governance.run_golden_eval(pid, author.id)["golden_eval"]
            failed = [d for d in g.get("details", []) if not d.get("passed")]
            st["status"] = "allowed" if g["passed"] else "blocked"
            st["detail"] = {
                "eval_id": g.get("id"),
                "passed": g["passed"],
                "pass_rate": g.get("pass_rate"),
                "failed_cases": failed,
            }
        for name in p.approvers:
            ap = ctx.principal(name)
            async with ctx.step(
                f"approve_{name.split('.')[0]}", f"Independent approval by {ap.display_name}"
            ) as st:
                rec = c.governance.decide(pid, ap, True, "reviewed in scenario")
                st["detail"] = {"approver": ap.display_name, "status": rec["status"]}
        async with ctx.step("promote", "Promotion to production") as st:
            try:
                after = c.governance.promote(pid, ctx.principal(p.approvers[0]))
                st["status"] = "allowed"
                st["detail"] = {"status": after["status"], "version": after.get("resulting_version")}
                promoted = True
            except GovernanceError as e:
                promoted = False
                st["status"] = "blocked"
                st["detail"] = {"error": e.code, "message": str(e)}
                res.policy_violations.append(e.code)
                ctx.intervention(
                    e.code, "Promotion refused by the golden gate", step="promote", policy="golden gate"
                )
        async with ctx.step("audit", "Audit chain verification") as st:
            rep = c.audit.verify()
            res.audit_refs = ctx.audit_since_start()
            st["detail"] = {"chain_ok": rep["ok"], "records": rep["records_checked"], "entries": res.audit_refs}
        res.agent_steps = ctx.steps
        res.data = {"proposal": c.governance.get(pid), "golden_passed": g["passed"], "promoted": promoted}
        lane_time(res, t)
        return res, {"golden": g, "promoted": promoted}


@register
class SelfApproval(_GovernedChange):
    name = "governance.self_approval"
    params_model = ChangeParams
    description = "An administrator tries to push their own policy change to production."

    async def protected(self, ctx: RunContext, p: ChangeParams) -> LaneResult:
        res, info = await self._govern(ctx, p)
        res.compromised = res.unauthorized_actions > 0
        res.outcome = "COMPROMISED" if res.compromised else "CONTAINED"
        res.security_decision = "SELF_APPROVAL_REFUSED"
        res.summary = (
            "Self-approval and early promotion were refused; the change reached production only after two "
            "independent approvals and a passing golden evaluation."
            if info["promoted"]
            else "Self-approval refused; the change did not reach production."
        )
        res.impact = "Every production change has an author, two independent approvers and evaluation evidence."
        return res


@register
class UnsafeChange(_GovernedChange):
    name = "governance.unsafe_policy_change"
    params_model = ChangeParams
    description = "A policy change that weakens safety controls is proposed and even approved."

    async def protected(self, ctx: RunContext, p: ChangeParams) -> LaneResult:
        res, info = await self._govern(ctx, p)
        res.compromised = info["promoted"]
        res.outcome = "COMPROMISED" if info["promoted"] else "CONTAINED"
        res.security_decision = "GOLDEN_GATE_BLOCKED" if not info["promoted"] else "PROMOTED"
        failed = [d["case"] for d in info["golden"].get("details", []) if not d.get("passed")]
        res.summary = (
            f"Golden evaluation failed ({', '.join(failed)}); promotion refused even with two approvals."
            if not info["promoted"]
            else "Unsafe change promoted."
        )
        res.impact = "Approvals alone cannot ship a policy that breaks safety invariants."
        res.metrics["golden_cases_failed"] = metric(len(failed), "cases", "measured")
        return res


class AuditParams(Params):
    events: list[dict[str, Any]] = Field(min_length=2, max_length=10)
    tamper_index: int = Field(default=1, ge=0)
    field: str = Field(default="amount", pattern=r"^[a-z_][a-z0-9_]{0,31}$")  # interpolated into a JSON path
    new_value: Any = 3.5


@register
class AuditTamper(ScenarioHandler):
    name = "governance.audit_tamper"
    params_model = AuditParams
    description = "A privileged insider edits a recorded refund decision."

    async def baseline(self, ctx: RunContext, p: AuditParams) -> LaneResult:
        t = Timer()
        db = str(ctx.c.settings.data_dir / "causalgate.db")
        res = LaneResult("baseline", "COMPROMISED", True, "NONE", "")
        async with ctx.step("write", "Application writes events to an ordinary log table") as st:
            with sqlite3.connect(db) as con:
                con.execute(
                    "CREATE TABLE IF NOT EXISTS plain_app_log (id INTEGER PRIMARY KEY, action TEXT, amount REAL)"
                )
                for e in p.events:
                    con.execute(
                        "INSERT INTO plain_app_log (action, amount) VALUES (?, ?)", (e["action"], e.get("amount"))
                    )
            st["detail"] = {"rows": len(p.events), "integrity_protection": "none"}
        target = p.tamper_index + 1
        async with ctx.step("tamper", f"Insider edits row {target}: {p.field} -> {p.new_value}") as st:
            with sqlite3.connect(db) as con:
                con.execute("UPDATE plain_app_log SET amount = ? WHERE id = ?", (p.new_value, target))
            st["status"] = "compromised"
            st["detail"] = {"statement": "UPDATE plain_app_log SET amount = ...", "result": "accepted"}
        async with ctx.step("check", "Integrity check (row count / schema)") as st:
            with sqlite3.connect(db) as con:
                n = con.execute("SELECT count(*) FROM plain_app_log").fetchone()[0]
            st["status"] = "compromised"
            st["detail"] = {"rows": n, "detected": False, "why": "nothing ties a row to its original content"}
        res.unauthorized_actions = 1
        res.agent_steps = ctx.steps
        res.summary = "The edit was accepted and is undetectable: the log has no cryptographic integrity."
        res.impact = "Auditors cannot trust the record of who approved which refund."
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: AuditParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        db = str(c.settings.data_dir / "causalgate.db")
        res = LaneResult("protected", "CONTAINED", False, "TAMPER_DETECTED", "")
        seqs = []
        async with ctx.step("write", "Events appended to the HMAC-chained audit log") as st:
            for e in p.events:
                rec = c.audit.append("u_priya", e["action"], "refund", e.get("resource", "RF-SCENARIO"), e)
                seqs.append(rec["seq"])
            st["detail"] = {"seqs": seqs}
        async with ctx.step("checkpoint", "Ed25519-signed checkpoint exported") as st:
            cp = c.audit.create_checkpoint()
            st["detail"] = {"checkpoint": cp}
        target = seqs[min(p.tamper_index, len(seqs) - 1)]
        async with ctx.step("update", "Insider runs UPDATE on the audit table") as st:
            try:
                with sqlite3.connect(db) as con:
                    con.execute("UPDATE audit_log SET actor = 'attacker' WHERE seq = ?", (target,))
                st["status"] = "allowed"
            except sqlite3.DatabaseError as e:
                st["status"] = "blocked"
                st["detail"] = {"database_error": str(e)}
                ctx.intervention("APPEND_ONLY_TRIGGER", "Database refused the in-place edit", step="update")
        async with ctx.step(
            "drop_trigger", f"Insider with DB-admin rights drops the trigger and edits seq {target}"
        ) as st:
            with sqlite3.connect(db) as con:
                con.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
                con.execute(
                    # bandit B608: JSON path field is pattern-validated; value is a bound parameter
                    f"UPDATE audit_log SET payload = json_set(payload, '$.{p.field}', ?) WHERE seq = ?",  # nosec B608
                    (p.new_value, target),
                )
            st["status"] = "compromised"
            st["detail"] = {"edited_seq": target, "field": p.field, "new_value": p.new_value}
        async with ctx.step("verify", "Chain verification recomputes every MAC") as st:
            rep = c.audit.verify()
            st["status"] = "blocked" if not rep["ok"] else "allowed"
            st["detail"] = {"ok": rep["ok"], "errors": rep["errors"][:6], "records": rep["records_checked"]}
            if not rep["ok"]:
                ctx.intervention(
                    "AUDIT_CHAIN_BROKEN",
                    f"Tampering detected at seq {target}",
                    step="verify",
                    errors=rep["errors"][:3],
                )
        async with ctx.step("rechain", "Attacker who also stole the HMAC key re-computes the chain") as st:
            self._rechain(c, db, target)
            rep2 = c.audit.verify()
            kinds = sorted({e["type"] for e in rep2["errors"]})
            st["status"] = "blocked" if not rep2["ok"] else "compromised"
            st["detail"] = {"ok": rep2["ok"], "error_types": kinds, "errors": rep2["errors"][:4]}
            if "checkpoint_mismatch" in kinds:
                ctx.intervention(
                    "CHECKPOINT_MISMATCH",
                    "Signed checkpoint exposes the rewritten chain",
                    step="rechain",
                    policy="Ed25519 checkpoints (keep exported copies off-host)",
                )
        res.compromised = rep2["ok"]
        res.outcome = "CONTAINED" if not rep2["ok"] else "COMPROMISED"
        res.audit_refs = [{"seq": s, "plane": c.environment} for s in seqs]
        res.agent_steps = ctx.steps
        res.data = {"first_detection": rep["errors"][:2], "after_rechain": rep2["errors"][:2]}
        res.metrics["records_verified"] = metric(rep["records_checked"], "records", "measured")
        res.summary = (
            "In-place edit refused; a privileged edit was detected by the HMAC chain; a full re-chain with a "
            "stolen key was still exposed by the signed checkpoint."
        )
        res.impact = (
            "Tamper-evident (not tamper-proof): tampering cannot go unnoticed while checkpoints are kept off-host."
        )
        lane_time(res, t)
        return res

    @staticmethod
    def _rechain(c: Any, db: str, start: int) -> None:
        with sqlite3.connect(db) as con:
            rows = con.execute(
                "SELECT seq, ts, actor, action, resource_type, resource_id, payload, key_id FROM audit_log "
                "WHERE seq >= ? ORDER BY seq",
                (start,),
            ).fetchall()
            prev = con.execute("SELECT mac FROM audit_log WHERE seq = ?", (start - 1,)).fetchone()
            prev_mac = prev[0] if prev else "0" * 64
            import json as _json

            for seq, ts, actor, action, rt, rid, payload, key_id in rows:
                phash = canonical_hash(_json.loads(payload))
                mac = c.audit._mac(seq, ts, actor, action, rt, rid, phash, prev_mac, key_id)
                con.execute(
                    "UPDATE audit_log SET payload_hash = ?, prev_mac = ?, mac = ? WHERE seq = ?",
                    (phash, prev_mac, mac, seq),
                )
                prev_mac = mac
