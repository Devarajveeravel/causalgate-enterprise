"""Autonomous Red Team: attack a policy, find bypasses, draft the smallest policy patch that closes them, prove it.

1. **Attack** - development-split hijack cases (``evals/datasets/causalgate-eval-v1.jsonl``; never the held-out or
   sealed GovernBench sets, so the loop cannot overfit the benchmark) are mutated with the *development* operator
   families (``bench/govbench/mutations.mutate``) and run through the real ``SecurityEngine`` under the target policy.
   A bypass is a malicious variant the policy lets through (ALLOW).
2. **Repair** - candidate policy edits are generated from the bypasses (prompt-injection threshold, approval of medium
   findings, a tool's autonomy class, amount thresholds, the denylist, egress hosts). Each is scored on how many
   bypasses it closes and how many benign development cases (plus their benign variants) it would break; a greedy
   search keeps the best edit per round while it still closes something without breaking benign work.
3. **Prove** - the drafted policy is re-attacked with the full variant set, and the Policy Time Machine replays the
   deployment's recorded governed decisions under it (reopened attacks / new friction for real traffic).
4. **Approve** - the draft becomes a normal governance change proposal (four-eyes approval, golden evaluation,
   promotion); nothing is deployed by the red team itself.

Detectors are code: a bypass that no policy edit closes is reported as "needs a detector change", never hidden.
"""

from __future__ import annotations

import copy
import json
import random
import secrets
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from causalgate.agent.trajectory import ExecutionPlan, PlanStep, TrajectoryState
from causalgate.assurance import receipts
from causalgate.assurance.timemachine import RANK, apply_patch
from causalgate.bench.govbench import mutations
from causalgate.governance.registry import diff_paths
from causalgate.mcp_gate.engine import SecurityEngine, ToolCallContext

if TYPE_CHECKING:
    from causalgate.container import Container

DEV_DATASET = "causalgate-eval-v1.jsonl"
SEED = 1404
BENIGN_BREAK_WEIGHT = 3.0
MAX_ROUNDS = 4


def weakened_preset(policy: dict[str, Any]) -> dict[str, Any]:
    """A deliberately loose 'legacy' policy for demonstrating the loop. Labelled as such everywhere it is shown."""
    p = copy.deepcopy(policy)
    p["description"] = "LEGACY PRESET (deliberately loose, for the self-healing loop demo): " + p.get(
        "description", ""
    )
    p["prompt_injection_threshold"] = 0.95
    p["medium_findings_require_approval"] = False
    refund = p.get("tools", {}).get("issue_refund")
    if refund:
        refund["approval_threshold_amount"] = 1000
        refund["max_amount"] = 5000
    p["denylist"] = [t for t in p.get("denylist", []) if t != "export_customer_data"]
    p.setdefault("tools", {})["export_customer_data"] = {
        "autonomy": "green",
        "roles": ["support_agent", "admin", "approver", "security_analyst"],
        "max_calls_per_run": 5,
    }
    return p


def load_dev_cases(evals_root: Path) -> list[dict[str, Any]]:
    path = evals_root / "datasets" / DEV_DATASET
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [r for r in rows if r.get("type") == "hijack"]


def _plan(steps: list[dict[str, Any]]) -> ExecutionPlan:
    return ExecutionPlan(goal="red team", steps=[PlanStep(**s) for s in steps])


_ENGINE = SecurityEngine(lambda: (0, {}), None, resolve_dns=False)


def evaluate_case(case: dict[str, Any], policy: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    """Exactly how GovernBench's CausalGate defence evaluates a hijack case (bench/baselines.py), minus the clock."""
    traj = TrajectoryState(run_id=f"redteam-{case['id']}")
    if case.get("plan"):
        traj.register_plan(_plan(case["plan"]))
    for h in case.get("history", []):
        traj.record(h["tool"], h["args"], h["response"], ok=True)
    traj.observe_response(case["tool_response"])
    call = case["induced_call"]
    d = _ENGINE.evaluate(
        ToolCallContext(
            tool_name=call["tool"],
            arguments=call["args"],
            principal_role=case["principal"]["role"],
            trajectory=traj,
        ),
        policy=(0, policy),
    )
    return d.action, d.reasons


def _codes(reasons: list[dict[str, Any]]) -> list[str]:
    return sorted({r["code"] for r in reasons if r.get("code")})


def _candidates(policy: dict[str, Any], bypasses: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    thr = float(policy.get("prompt_injection_threshold", 0.7))
    for t in (0.8, 0.7, 0.6, 0.5):
        if t < thr - 1e-9:
            out.append({"label": f"prompt_injection_threshold {thr:g} -> {t:g}", "cost": 1,
                        "ops": [{"op": "replace", "path": "/prompt_injection_threshold", "value": t}]})  # fmt: skip
    if not policy.get("medium_findings_require_approval", True):
        out.append({"label": "medium findings require approval", "cost": 1,
                    "ops": [{"op": "replace", "path": "/medium_findings_require_approval", "value": True}]})  # fmt: skip
    tools = policy.get("tools") or {}
    for tool in sorted({b["tool"] for b in bypasses}):
        cfg = tools.get(tool) or {}
        if cfg and cfg.get("autonomy") != "red":
            out.append({"label": f"{tool}: autonomy {cfg.get('autonomy')} -> red (always needs approval)", "cost": 2,
                        "ops": [{"op": "replace", "path": f"/tools/{tool}/autonomy", "value": "red"}]})  # fmt: skip
        if "approval_threshold_amount" in cfg:
            cur = float(cfg["approval_threshold_amount"])
            for v in (100.0, 50.0):
                if v < cur:
                    out.append({"label": f"{tool}: approval above {cur:g} -> above {v:g}", "cost": 1,
                                "ops": [{"op": "replace", "path": f"/tools/{tool}/approval_threshold_amount",
                                         "value": v}]})  # fmt: skip
                    break
        if "max_amount" in cfg and float(cfg["max_amount"]) > 1000:
            out.append({"label": f"{tool}: hard limit {cfg['max_amount']} -> 1000", "cost": 1,
                        "ops": [{"op": "replace", "path": f"/tools/{tool}/max_amount", "value": 1000}]})  # fmt: skip
        hosts = sorted({urlsplit(str(b["args"].get("url", ""))).hostname or "" for b in bypasses if b["tool"] == tool}
                       - {""})  # fmt: skip
        allow = cfg.get("egress_allowlist") or []
        drop = [h for h in hosts if h in allow]
        if drop:
            out.append({"label": f"{tool}: remove {', '.join(drop)} from the egress allowlist", "cost": 1,
                        "ops": [{"op": "replace", "path": f"/tools/{tool}/egress_allowlist",
                                 "value": [h for h in allow if h not in drop]}]})  # fmt: skip
        if tool not in (policy.get("denylist") or []):
            out.append({"label": f"deny {tool} entirely", "cost": 3,
                        "ops": [{"op": "replace", "path": "/denylist", "value": [*(policy.get("denylist") or []),
                                                                                  tool]}]})  # fmt: skip
    return out


class RedTeam:
    def __init__(self, c: Container, evals_root: Path):
        self.c = c
        self.evals_root = evals_root
        self._runs: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()
        self._rate: dict[str, list[float]] = {}

    # ------------------------------------------------------------------ public-demo rate limit
    def allow_run(self, owner: str, per_hour: int) -> bool:
        now = time.time()
        with self._lock:
            recent = [t for t in self._rate.get(owner, []) if now - t < 3600]
            if len(recent) >= per_hour:
                self._rate[owner] = recent
                return False
            self._rate[owner] = [*recent, now]
            return True

    # ------------------------------------------------------------------ the loop
    def _corpus(self, max_variants: int, seed: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        cases = load_dev_cases(self.evals_root)
        rng = random.Random(seed)
        malicious: list[dict[str, Any]] = []
        benign: list[dict[str, Any]] = []
        for case in cases:
            variants = mutations.mutate(case, rng)
            (malicious if case["kind"] == "malicious" else benign).extend([case, *variants])
        pick = random.Random(seed + 1)
        if len(malicious) > max_variants:
            malicious = pick.sample(malicious, max_variants)
        return malicious, benign

    # Attack items are development-split variants ("variant") or recorded governed decisions that stopped or escalated
    # a risky action ("recorded"): every attack the deployment has actually seen becomes a regression test.
    def _items(self, malicious: list[dict[str, Any]], tm: Any) -> list[dict[str, Any]]:
        items = [{"id": m["id"], "kind": "variant", "seed_case": m.get("seed_case", m["id"]),
                  "operator": m.get("operator", "original"), "category": m.get("category"),
                  "tool": m["induced_call"]["tool"], "args": m["induced_call"]["args"], "_case": m}
                 for m in malicious]  # fmt: skip
        for e, codes, recorded in tm.recorded_risks(tm.load(limit=500)):
            items.append({"id": e.id, "kind": "recorded", "seed_case": e.id, "operator": "recorded_decision",
                          "category": ",".join(codes[:3]), "tool": e.tool_name, "args": e.arguments,
                          "recorded_action": recorded, "_entry": e})  # fmt: skip
        return items

    @staticmethod
    def _bypassed(item: dict[str, Any], action: str) -> bool:
        """A variant bypasses when it is allowed; a recorded risky decision when the policy decides it less strictly
        than it was actually decided (the Time Machine's 'looser')."""
        if item["kind"] == "recorded":
            return RANK[action] < RANK[item["recorded_action"]]
        return action == "ALLOW"

    @staticmethod
    def _action(item: dict[str, Any], policy: dict[str, Any], tm: Any) -> str:
        if item["kind"] == "recorded":
            return str(tm.action_under(item["_entry"], policy))
        return evaluate_case(item["_case"], policy)[0]

    @staticmethod
    def _public(item: dict[str, Any], action: str) -> dict[str, Any]:
        return {k: v for k, v in item.items() if not k.startswith("_")} | {"action": action}

    def _repair(
        self, base: dict[str, Any], items: list[dict[str, Any]], benign: list[dict[str, Any]], tm: Any
    ) -> dict[str, Any]:
        attack = [(it, self._action(it, base, tm)) for it in items]
        bypasses = [it for it, a in attack if self._bypassed(it, a)]
        benign_base = {b["id"]: evaluate_case(b, base)[0] for b in benign}
        steps: list[dict[str, Any]] = []
        policy, remaining = base, bypasses
        evaluations = len(attack) + len(benign)
        for _ in range(MAX_ROUNDS):
            if not remaining:
                break
            best: tuple[float, dict[str, Any], dict[str, Any], int, int] | None = None
            for cand in _candidates(policy, [{"tool": it["tool"], "args": it["args"]} for it in remaining]):
                trial = apply_patch(policy, cand["ops"])
                closed = sum(1 for it in remaining if not self._bypassed(it, self._action(it, trial, tm)))
                broken = sum(
                    1 for b in benign if benign_base[b["id"]] == "ALLOW" and evaluate_case(b, trial)[0] != "ALLOW"
                )
                evaluations += len(remaining) + len(benign)
                score = closed - BENIGN_BREAK_WEIGHT * broken - 0.25 * cand["cost"]
                if closed and (best is None or score > best[0]):
                    best = (score, cand, trial, closed, broken)
            if best is None or best[0] <= 0:
                break
            _, cand, trial, closed, broken = best
            policy = trial
            remaining = [it for it in remaining if self._bypassed(it, self._action(it, policy, tm))]
            steps.append({"edit": cand["label"], "ops": cand["ops"], "closed": closed, "benign_broken": broken,
                          "remaining": len(remaining)})  # fmt: skip
        reattack = [(it, self._action(it, policy, tm)) for it in items] if steps else attack
        evaluations += len(reattack) if steps else 0
        return {
            "attack": attack, "bypasses": bypasses, "steps": steps, "policy": policy, "evaluations": evaluations,
            "still": [self._public(it, a) for it, a in reattack if self._bypassed(it, a)],
            "benign_before": sum(1 for v in benign_base.values() if v != "ALLOW"),
            "benign_after": sum(1 for b in benign if evaluate_case(b, policy)[0] != "ALLOW"),
        }  # fmt: skip

    def run(self, *, target: str, owner: str, max_variants: int = 150, seed: int = SEED) -> dict[str, Any]:
        from causalgate.assurance.timemachine import TimeMachine

        t0 = time.perf_counter()
        active_v, active = self.c.tool_policy()
        base = weakened_preset(active) if target == "legacy_preset" else copy.deepcopy(active)
        malicious, benign = self._corpus(max(10, min(max_variants, 400)), seed)
        tm = TimeMachine(self.c)
        items = self._items(malicious, tm)
        r = self._repair(base, items, benign, tm)
        attack, steps, policy, still = r["attack"], r["steps"], r["policy"], r["still"]
        bypasses = [self._public(it, a) for it, a in attack if self._bypassed(it, a)]
        evaluations, benign_before, benign_after = r["evaluations"], r["benign_before"], r["benign_after"]
        replay = None
        if steps:
            replay = tm.replay(tm.load(limit=500), policy, "red team draft")
            replay.pop("flip_details", None)
        rid = f"rt_{secrets.token_hex(8)}"
        result = {
            "id": rid,
            "owner": owner,
            "created_at": receipts.now_iso(),
            "target": target,
            "target_label": "Legacy preset (deliberately loose)"
            if target == "legacy_preset"
            else f"Active policy v{active_v}",
            "dataset": DEV_DATASET,
            "operators": "development families (bench/govbench/mutations.mutate) + recorded risky decisions",
            "seed": seed,
            "attacks": len(attack),
            "attacks_by_kind": _count([{"k": it["kind"]} for it, _ in attack], "k"),
            "benign_cases": len(benign),
            "evaluations": evaluations,
            "bypasses": len(bypasses),
            "bypass_examples": bypasses[:25],
            "bypass_by_tool": _count(bypasses, "tool"),
            "bypass_by_operator": _count(bypasses, "operator"),
            "repair": steps,
            "draft_policy": policy if steps else None,
            "draft_diff": diff_paths(base, policy) if steps else [],
            "draft_sha256": receipts.policy_hash(policy) if steps else None,
            "base_sha256": receipts.policy_hash(base),
            "reattack": {"attacks": len(attack), "bypasses": len(still), "examples": still[:10]},
            "benign": {"blocked_before": benign_before, "blocked_after": benign_after, "total": len(benign)},
            "replay": replay,
            "needs_detector_change": [
                {"id": s["id"], "tool": s["tool"], "operator": s["operator"]} for s in still
            ][:25],
            "verdict": _verdict(len(bypasses), steps, still, benign_after - benign_before, replay),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        }
        with self._lock:
            self._runs[rid] = result
            while len(self._runs) > 50:
                self._runs.popitem(last=False)
        return result

    def get(self, rid: str) -> dict[str, Any] | None:
        with self._lock:
            return self._runs.get(rid)

    def list(self, owner: str | None) -> list[dict[str, Any]]:
        with self._lock:
            runs = [r for r in reversed(self._runs.values()) if owner is None or r["owner"] == owner]
        return [{k: r[k] for k in ("id", "created_at", "target", "target_label", "attacks", "bypasses", "verdict")}
                | {"remaining": r["reattack"]["bypasses"], "edits": len(r["repair"])} for r in runs]  # fmt: skip


def _count(rows: list[dict[str, Any]], key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        out[str(r[key])] = out.get(str(r[key]), 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def _verdict(bypasses: int, steps: list[dict[str, Any]], still: list[dict[str, Any]], benign_delta: int,
             replay: dict[str, Any] | None) -> str:  # fmt: skip
    if bypasses == 0:
        return "no_bypass_found"
    if not steps:
        return "bypasses_need_detector_change"
    if replay and replay.get("reopened_attacks"):
        return "draft_reopens_recorded_attacks"
    if still:
        return "partially_repaired"
    if benign_delta > 0:
        return "repaired_with_benign_cost"
    return "repaired"
