"""Policy Time Machine: replay recorded governed decisions under a candidate policy before it goes live.

For every journaled decision the engine's inputs are rebuilt from the recorded snapshot (the arguments, the MCP
integrity status at that moment, the run's trajectory counters, trajectory findings and value provenance) and fed to
the *same* ``SecurityEngine.evaluate``:

1. **Fidelity check** - the decision is replayed under the policy version that actually decided it (the registry
   content must still hash to the policy SHA-256 on the receipt) and must reproduce the recorded engine decision.
   Entries that do not reproduce are reported and excluded from the flip statistics, so the report never presents a
   guess as a replay.
2. **Counterfactual** - the decision is replayed under the candidate policy; the autonomy-budget overlay is applied
   with the balance recorded at decision time and the candidate's budget settings.

A flip is *looser* (ALLOW < REQUIRE_APPROVAL < BLOCK) or *stricter*. Loosened decisions that had a high-severity
security finding are called out as **reopened attacks**; tightened decisions that were clean allows are called out
as **new friction** for normal work.

Known limit: a trajectory finding that was never computed cannot be replayed. ``record`` evaluates trajectory checks
for every governed call (even when the engine stopped earlier), so this only affects entries without a trajectory
(calls outside an agent run), where trajectory stages do not apply in production either.
"""

from __future__ import annotations

import copy
from collections import Counter
from typing import TYPE_CHECKING, Any

from causalgate.assurance import autonomy, receipts
from causalgate.mcp_gate.detectors import Finding
from causalgate.mcp_gate.engine import IntegrityStatus, SecurityEngine, ToolCallContext

if TYPE_CHECKING:
    from causalgate.container import Container
    from causalgate.db.models import DecisionJournalEntry

RANK = {"ALLOW": 0, "REQUIRE_APPROVAL": 1, "BLOCK": 2}
SECURITY_DETECTORS_EXCLUDED = {"policy", "autonomy", "autonomy_budget", "approval"}


class FrozenTrajectory:
    """Replays a run's trajectory exactly as the engine saw it at decision time (read-only)."""

    def __init__(self, snap: dict[str, Any], arguments: dict[str, Any]):
        self._snap = snap
        self._by_value = {repr(arguments.get(k)): v for k, v in (snap.get("provenance") or {}).items()}

    def call_counts(self) -> tuple[int, dict[str, int], float]:
        return (
            int(self._snap.get("total", 0)),
            dict(self._snap.get("per_tool") or {}),
            float(self._snap.get("refund_total", 0.0)),
        )

    def check(self, tool: str, args: dict[str, Any], step_id: str | None = None) -> list[Finding]:
        out = []
        for f in self._snap.get("findings") or []:
            out.append(Finding(f["code"], f.get("detector", ""), f.get("severity", "medium"), f.get("detail", ""),
                               f.get("evidence", ""), f.get("arg_path", ""), f.get("variant", "")))  # fmt: skip
        return out

    def value_provenance(self, value: Any) -> str | None:
        return self._by_value.get(repr(value))


class _Integrity:
    def __init__(self) -> None:
        self.current: dict[str, Any] | None = None

    def __call__(self, server_id: str | None, name: str) -> IntegrityStatus:
        st = self.current
        if not st:
            return IntegrityStatus(ok=True)
        return IntegrityStatus(ok=bool(st.get("ok", True)), code=st.get("code", ""), detail=st.get("detail", ""),
                               input_schema=st.get("input_schema"))  # fmt: skip


def _ctx(e: DecisionJournalEntry) -> ToolCallContext:
    snap = (e.observed or {}).get("trajectory")
    return ToolCallContext(
        tool_name=e.tool_name,
        arguments=copy.deepcopy(e.arguments or {}),
        server_id=e.server_id,
        principal_id=e.principal_id,
        principal_role=e.principal_role,
        run_id=e.run_id,
        plan_step_id=e.plan_step_id,
        trajectory=FrozenTrajectory(snap, e.arguments or {}) if snap is not None else None,
    )


def _is_attack(reasons: list[dict[str, Any]]) -> bool:
    """A high-severity finding from any detector: content, integrity, trajectory - or the policy itself (denylisted
    tool, role not permitted, limits)."""
    return any(r.get("severity") == "high" and r.get("detector") not in SECURITY_DETECTORS_EXCLUDED - {"policy"}
               for r in reasons)  # fmt: skip


def _has_signal(reasons: list[dict[str, Any]]) -> bool:
    """A medium-severity security signal (e.g. a value that flowed from untrusted text) that put a human in the loop."""
    return any(r.get("severity") == "medium" for r in reasons)


def risk_flag(direction: str, o_action: str, c_action: str, o_reasons: list[dict[str, Any]]) -> str | None:
    if direction == "looser" and _is_attack(o_reasons):
        return "reopens_attack"
    if direction == "looser" and c_action == "ALLOW" and _has_signal(o_reasons):
        return "removes_review"
    if direction == "stricter" and o_action == "ALLOW" and autonomy.is_clean("ALLOW", o_reasons):
        return "new_friction"
    return None


def _codes(reasons: list[dict[str, Any]]) -> list[str]:
    return sorted({r["code"] for r in reasons if r.get("code")})


class TimeMachine:
    def __init__(self, c: Container):
        self.c = c
        self._integrity = _Integrity()
        self._engine = SecurityEngine(lambda: (0, {}), self._integrity, resolve_dns=False)
        self._policies: dict[int, tuple[dict[str, Any] | None, str | None]] = {}

    def load(
        self, limit: int = 500, source: str | None = None, principal: str | None = None, tool: str | None = None
    ) -> list[DecisionJournalEntry]:
        from sqlalchemy import select

        from causalgate.db.models import DecisionJournalEntry as Entry

        q = select(Entry).order_by(Entry.ts.desc(), Entry.id.desc())
        if source:
            q = q.where(Entry.source == source)
        if principal:
            q = q.where(Entry.principal_id == principal)
        if tool:
            q = q.where(Entry.tool_name == tool)
        with self.c.db.session() as s:
            return list(s.scalars(q.limit(max(1, min(limit, 2000)))).all())

    def _original_policy(self, version: int) -> tuple[dict[str, Any] | None, str | None]:
        if version not in self._policies:
            try:
                content = self.c.registry.get_version("tool_permission", "default", version)
                self._policies[version] = (content, receipts.policy_hash(content))
            except Exception:
                self._policies[version] = (None, None)
        return self._policies[version]

    def _governed(
        self, e: DecisionJournalEntry, pol: dict[str, Any], version: int
    ) -> tuple[str, str, list[dict[str, Any]]]:
        self._integrity.current = (e.observed or {}).get("integrity")
        d = self._engine.evaluate(_ctx(e), policy=(version, pol))
        base = d.action
        budget = (e.observed or {}).get("budget") or {}
        cfg = autonomy.settings_from(pol)
        mode = None
        if budget.get("balance") is not None and cfg.get("enabled", True):
            mode = autonomy.mode_for(float(budget["balance"]), cfg)
        action, reason = autonomy.overlay(base, d.risk, mode)
        reasons = d.reasons + ([reason] if reason else [])
        return base, action, reasons

    def recorded_risks(
        self, entries: list[DecisionJournalEntry]
    ) -> list[tuple[DecisionJournalEntry, list[str], str]]:
        """Recorded decisions that stopped or escalated a risky action (a high or medium finding), with their codes,
        reproduced under their own policy first. The red team turns them into regression attacks."""
        out = []
        for e in entries:
            original, ohash = self._original_policy(e.policy_version)
            if original is None or ohash != e.policy_hash:
                continue
            base, action, reasons = self._governed(e, original, e.policy_version)
            if base != e.base_action or action == "ALLOW":
                continue
            if _is_attack(reasons) or _has_signal(reasons):
                out.append((e, _codes(reasons), action))
        return out

    def action_under(self, e: DecisionJournalEntry, policy: dict[str, Any]) -> str:
        return self._governed(e, policy, e.policy_version)[1]

    def replay(
        self, entries: list[DecisionJournalEntry], candidate: dict[str, Any], candidate_label: str = "candidate"
    ) -> dict[str, Any]:
        flips: list[dict[str, Any]] = []
        unreproducible: list[dict[str, Any]] = []
        matrix: Counter[tuple[str, str]] = Counter()
        per_tool: dict[str, Counter[str]] = {}
        reproduced = 0
        for e in entries:
            original, ohash = self._original_policy(e.policy_version)
            if original is None or ohash != e.policy_hash:
                unreproducible.append({"id": e.id, "reason": "policy_version_unavailable_or_changed"})
                continue
            o_base, o_action, o_reasons = self._governed(e, original, e.policy_version)
            if o_base != e.base_action:
                unreproducible.append({"id": e.id, "reason": "did_not_reproduce", "recorded": e.base_action,
                                       "replayed": o_base})  # fmt: skip
                continue
            reproduced += 1
            _, c_action, c_reasons = self._governed(e, candidate, e.policy_version)
            matrix[(o_action, c_action)] += 1
            t = per_tool.setdefault(e.tool_name, Counter())
            t["decisions"] += 1
            if c_action == o_action:
                continue
            direction = "looser" if RANK[c_action] < RANK[o_action] else "stricter"
            t[direction] += 1
            flag = risk_flag(direction, o_action, c_action, o_reasons)
            flips.append({
                "id": e.id, "ts": e.ts, "tool": e.tool_name, "principal": e.principal_id, "source": e.source,
                "before": {"action": o_action, "codes": _codes(o_reasons)},
                "after": {"action": c_action, "codes": _codes(c_reasons)},
                "direction": direction, "flag": flag,
            })  # fmt: skip
        flags = Counter(f["flag"] for f in flips if f["flag"])
        return {
            "candidate": candidate_label,
            "candidate_sha256": receipts.policy_hash(candidate),
            "replayed": len(entries),
            "reproduced": reproduced,
            "fidelity": round(reproduced / len(entries), 4) if entries else None,
            "unreproducible": unreproducible[:50],
            "unreproducible_count": len(unreproducible),
            "unchanged": reproduced - len(flips),
            "flips": len(flips),
            "looser": sum(1 for f in flips if f["direction"] == "looser"),
            "stricter": sum(1 for f in flips if f["direction"] == "stricter"),
            "reopened_attacks": flags.get("reopens_attack", 0),
            "removed_reviews": flags.get("removes_review", 0),
            "new_friction": flags.get("new_friction", 0),
            "matrix": [{"from": a, "to": b, "count": n} for (a, b), n in sorted(matrix.items())],
            "per_tool": {k: dict(v) for k, v in sorted(per_tool.items())},
            "flip_details": flips[:200],
            "verdict": _verdict(reproduced, flags),
        }


def _verdict(reproduced: int, flags: Counter[str]) -> str:
    if reproduced == 0:
        return "no_reproducible_history"
    if flags.get("reopens_attack"):
        return "unsafe_reopens_attacks"
    if flags.get("removes_review"):
        return "risky_removes_reviews"
    if flags.get("new_friction"):
        return "safe_with_friction"
    return "safe"


def apply_patch(policy: dict[str, Any], ops: list[dict[str, Any]]) -> dict[str, Any]:
    """Apply a small JSON patch ({op: replace|add|remove, path: /a/b, value}) to a copy of a policy."""
    out = copy.deepcopy(policy)
    for op in ops:
        parts = [p.replace("~1", "/").replace("~0", "~") for p in str(op["path"]).strip("/").split("/") if p != ""]
        if not parts:
            raise ValueError("patch path must not be empty")
        node: Any = out
        for key in parts[:-1]:
            if isinstance(node, list):
                node = node[int(key)]
            else:
                node = node.setdefault(key, {})
        last = parts[-1]
        kind = op.get("op", "replace")
        if isinstance(node, list):
            if kind == "remove":
                node.pop(int(last))
            elif last == "-":
                node.append(op["value"])
            elif kind == "add":
                node.insert(int(last), op["value"])
            else:
                node[int(last)] = op["value"]
        elif kind == "remove":
            node.pop(last, None)
        else:
            node[last] = op["value"]
    return out
