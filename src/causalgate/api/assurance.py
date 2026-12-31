"""Assurance loop API: Decision Receipts, Autonomy Budget, Policy Time Machine, Autonomous Red Team.

Public-demo visitors may run the pure computations (Time Machine replay, red team run, receipt verification); runs
are private to the visitor. Sealing, budget resets and turning a red-team draft into a governance proposal change
shared state and are refused for visitors by the global write guard (auth._VISITOR_WRITES).
"""

from __future__ import annotations

import asyncio
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from causalgate.assurance import autonomy, receipts
from causalgate.assurance.redteam import weakened_preset
from causalgate.assurance.timemachine import TimeMachine, apply_patch
from causalgate.auth import Principal, get_container, require
from causalgate.container import Container
from causalgate.governance.proposals import GovernanceError, validate_content
from causalgate.governance.registry import diff_paths

router = APIRouter()


# --------------------------------------------------------------------------- overview
@router.get("/api/assurance/overview")
def overview(
    c: Container = Depends(get_container), p: Principal = Depends(require("assurance:read"))
) -> dict[str, Any]:
    pv, pol = c.tool_policy()
    budgets = [b.as_dict() for b in c.assurance.budgets.all(pol)]
    return {
        "receipts": c.assurance.stats(),
        "latest_batches": c.assurance.batches(limit=5),
        "budgets": budgets,
        "budget_modes": {m: sum(1 for b in budgets if b["mode"] == m) for m in autonomy.MODES},
        "policy": {"version": pv, "sha256": receipts.policy_hash(pol)},
        "redteam_runs": len(c.redteam.list(p.owner if p.visitor else None)),
        "journal_enabled": c.assurance.enabled,
    }


# --------------------------------------------------------------------------- Decision Receipts
@router.get("/api/receipts")
def list_receipts(
    limit: int = Query(100, ge=1, le=1000),
    principal: str | None = None,
    tool: str | None = None,
    action: str | None = None,
    source: str | None = None,
    c: Container = Depends(get_container),
    _: Principal = Depends(require("assurance:read")),
) -> dict[str, Any]:
    return {
        "items": c.assurance.entries(limit=limit, principal=principal, tool=tool, action=action, source=source)
    }


@router.get("/api/receipts/public-key")
def receipts_public_key(
    c: Container = Depends(get_container), _: Principal = Depends(require("assurance:read"))
) -> dict[str, Any]:
    return {
        "algorithm": "Ed25519",
        "public_key": c.assurance.public_key_hex(),
        "key_id": c.keys.checkpoint_key_id,
        "pem": c.keys.checkpoint_public_pem(),
        "note": "The same key signs audit checkpoints. Compare it with the key in this deployment's audit anchors.",
    }


@router.get("/api/receipts/batches")
def receipt_batches(
    limit: int = Query(20, ge=1, le=200), c: Container = Depends(get_container),
    _: Principal = Depends(require("assurance:read")),
) -> dict[str, Any]:  # fmt: skip
    return {"items": c.assurance.batches(limit=limit)}


@router.get("/api/receipts/{receipt_id}")
def receipt_bundle(
    receipt_id: str, c: Container = Depends(get_container), _: Principal = Depends(require("assurance:read"))
) -> dict[str, Any]:
    if not receipt_id.startswith("dr_") or len(receipt_id) > 40:
        raise HTTPException(404, "receipt not found")
    b = c.assurance.bundle(receipt_id)
    if b is None:
        raise HTTPException(404, "receipt not found")
    return b


class VerifyRequest(BaseModel):
    bundle: dict[str, Any]
    trusted_public_key: str | None = Field(default=None, max_length=128)


@router.post("/api/receipts/verify")
def verify_receipt(body: VerifyRequest, _: Principal = Depends(require("assurance:read"))) -> dict[str, Any]:
    """Server-side convenience check. The dashboard verifies in the browser; the CLI verifies offline."""
    return receipts.verify_bundle(body.bundle, body.trusted_public_key)


@router.post("/api/receipts/seal")
def seal_receipts(
    c: Container = Depends(get_container), p: Principal = Depends(require("assurance:admin"))
) -> dict[str, Any]:
    return {"sealed": c.assurance.seal(actor=p.id)}


# --------------------------------------------------------------------------- Autonomy Budget
@router.get("/api/autonomy")
def budgets(
    c: Container = Depends(get_container), _: Principal = Depends(require("assurance:read"))
) -> dict[str, Any]:
    pol = c.tool_policy()[1]
    return {"settings": autonomy.settings_from(pol), "items": [b.as_dict() for b in c.assurance.budgets.all(pol)]}


@router.get("/api/autonomy/{principal_id}")
def budget(
    principal_id: str, c: Container = Depends(get_container), _: Principal = Depends(require("assurance:read"))
) -> dict[str, Any]:
    pol = c.tool_policy()[1]
    return c.assurance.budgets.get(principal_id[:64], pol).as_dict()


@router.post("/api/autonomy/{principal_id}/reset")
def reset_budget(
    principal_id: str, c: Container = Depends(get_container), p: Principal = Depends(require("assurance:admin"))
) -> dict[str, Any]:
    ok = c.assurance.budgets.reset(principal_id[:64])
    if ok:
        c.audit.append(p.id, "autonomy.reset", "autonomy_budget", principal_id[:64], {})
    return {"reset": ok}


# --------------------------------------------------------------------------- Policy Time Machine
@router.get("/api/timemachine/journal")
def journal(
    limit: int = Query(100, ge=1, le=1000),
    principal: str | None = None,
    tool: str | None = None,
    source: str | None = None,
    c: Container = Depends(get_container),
    _: Principal = Depends(require("assurance:replay")),
) -> dict[str, Any]:
    items = c.assurance.entries(limit=limit, principal=principal, tool=tool, source=source, include_arguments=True)
    return {"items": items}


class Candidate(BaseModel):
    kind: Literal["policy", "patch", "version", "preset", "redteam_run"]
    policy: dict[str, Any] | None = None
    patch: list[dict[str, Any]] | None = Field(default=None, max_length=50)
    version: int | None = Field(default=None, ge=1, le=2**31 - 1)
    preset: Literal["legacy_preset"] | None = None
    redteam_run: str | None = Field(default=None, max_length=40)


class ReplayRequest(BaseModel):
    candidate: Candidate
    limit: int = Field(default=500, ge=1, le=2000)
    source: str | None = Field(default=None, max_length=32)
    principal: str | None = Field(default=None, max_length=64)
    tool: str | None = Field(default=None, max_length=128)


def _resolve(c: Container, cand: Candidate, p: Principal) -> tuple[dict[str, Any], str]:
    _, active = c.tool_policy()
    if cand.kind == "policy" and cand.policy is not None:
        return cand.policy, "custom policy"
    if cand.kind == "patch" and cand.patch is not None:
        try:
            return apply_patch(active, cand.patch), f"active policy + {len(cand.patch)} edit(s)"
        except (KeyError, IndexError, ValueError, TypeError) as e:
            raise HTTPException(400, f"invalid patch: {e}") from None
    if cand.kind == "version" and cand.version is not None:
        try:
            return c.registry.get_version("tool_permission", "default", cand.version), f"registry v{cand.version}"
        except Exception:
            raise HTTPException(404, "policy version not found") from None
    if cand.kind == "preset" and cand.preset == "legacy_preset":
        return weakened_preset(active), "legacy preset (deliberately loose)"
    if cand.kind == "redteam_run" and cand.redteam_run:
        run = c.redteam.get(cand.redteam_run)
        if run is None or (p.visitor and run["owner"] != p.owner) or not run.get("draft_policy"):
            raise HTTPException(404, "red-team draft not found")
        return run["draft_policy"], f"red-team draft {run['id']}"
    raise HTTPException(400, "candidate is incomplete")


@router.post("/api/timemachine/replay")
async def replay(
    body: ReplayRequest, c: Container = Depends(get_container), p: Principal = Depends(require("assurance:replay"))
) -> dict[str, Any]:
    pol, label = _resolve(c, body.candidate, p)
    try:
        validate_content("tool_permission", pol)
    except GovernanceError as e:
        raise HTTPException(400, e.message) from None
    tm = TimeMachine(c)

    def run() -> dict[str, Any]:
        entries = tm.load(limit=body.limit, source=body.source, principal=body.principal, tool=body.tool)
        return tm.replay(entries, pol, label)

    report = await asyncio.to_thread(run)
    _, active = c.tool_policy()
    report["policy_diff"] = diff_paths(active, pol)[:100]
    return report


# --------------------------------------------------------------------------- Autonomous Red Team
class RedTeamRequest(BaseModel):
    target: Literal["active", "legacy_preset"] = "legacy_preset"
    max_variants: int = Field(default=150, ge=10, le=400)


@router.post("/api/redteam/runs")
async def start_redteam(
    body: RedTeamRequest,
    c: Container = Depends(get_container),
    p: Principal = Depends(require("assurance:redteam")),
) -> dict[str, Any]:
    if p.visitor and not c.redteam.allow_run(p.owner, c.settings.public_demo_redteam_runs_per_hour):
        raise HTTPException(429, "red-team run limit reached for this hour on the public demo")
    cap = min(body.max_variants, 150) if p.visitor else body.max_variants
    return await asyncio.to_thread(c.redteam.run, target=body.target, owner=p.owner, max_variants=cap)


@router.get("/api/redteam/runs")
def list_redteam(
    c: Container = Depends(get_container), p: Principal = Depends(require("assurance:read"))
) -> dict[str, Any]:
    return {"items": c.redteam.list(p.owner if p.visitor else None)}


@router.get("/api/redteam/runs/{run_id}")
def get_redteam(
    run_id: str, c: Container = Depends(get_container), p: Principal = Depends(require("assurance:read"))
) -> dict[str, Any]:
    run = c.redteam.get(run_id)
    if run is None or (p.visitor and run["owner"] != p.owner):
        raise HTTPException(404, "red-team run not found")
    return run


@router.post("/api/redteam/runs/{run_id}/propose")
def propose_redteam(
    run_id: str, c: Container = Depends(get_container), p: Principal = Depends(require("governance:propose"))
) -> dict[str, Any]:
    run = c.redteam.get(run_id)
    if run is None or (p.visitor and run["owner"] != p.owner):
        raise HTTPException(404, "red-team run not found")
    if run["target"] != "active" or not run.get("draft_policy"):
        raise HTTPException(409, "only a draft repairing the active policy can become a change proposal")
    rationale = (
        f"Autonomous Red Team {run['id']}: {run['bypasses']} bypass(es) in {run['attacks']} development-split attacks; "
        f"edits: {'; '.join(s['edit'] for s in run['repair'])}. Re-attack: {run['reattack']['bypasses']} remaining. "
        f"Benign blocked {run['benign']['blocked_before']} -> {run['benign']['blocked_after']} of {run['benign']['total']}."
    )
    try:
        return c.governance.propose(
            "tool_permission", "default", run["draft_policy"], c.registry_env, rationale, p
        )
    except GovernanceError as e:
        raise HTTPException(e.status, e.message) from None
