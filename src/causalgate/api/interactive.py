"""Interactive demonstration APIs: Policy Playground (dry runs), live decision stream (SSE) and the evaluation
explorer over the committed benchmark results. All read-only towards the deployment: a playground run evaluates a
call without executing it and never changes policy."""

from __future__ import annotations

import asyncio
import csv
import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from causalgate import playground
from causalgate.auth import ROLE_PERMISSIONS, Principal, get_container, require
from causalgate.container import Container
from causalgate.db.models import SecurityEvent

router = APIRouter()


# ------------------------------------------------------------------ playground
class HistoryCall(BaseModel):
    tool: str = Field(min_length=1, max_length=128)
    args: dict[str, Any] = Field(default_factory=dict)
    response: Any = None


class PlaygroundRequest(BaseModel):
    tool: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    plan: list[dict[str, Any]] | None = Field(default=None, max_length=20)
    history: list[HistoryCall] | None = Field(default=None, max_length=playground.MAX_HISTORY)
    untrusted_response: Any = None
    disabled_layers: list[str] = Field(default_factory=list, max_length=len(playground.LAYERS))
    as_role: Literal["admin", "approver", "support_agent", "hr_manager", "security_analyst", "viewer"] | None = (
        None
    )
    compare_layers: bool = True


@router.get("/api/playground/templates")
def templates(_: Principal = Depends(require("overview:read"))) -> dict[str, Any]:
    return {"templates": playground.TEMPLATES, "layers": playground.LAYERS, "stages": playground.STAGES}


@router.post("/api/playground/evaluate")
def evaluate(
    body: PlaygroundRequest,
    p: Principal = Depends(require("overview:read")),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    """Dry-run one tool call through the cascade. Nothing is executed or stored.

    On a simulation plane any role can be simulated (the point of the playground); on the live plane the caller's own
    role is always used."""
    role = body.as_role if (body.as_role and c.environment != "live") else p.role
    if role not in ROLE_PERMISSIONS:
        raise HTTPException(422, "unknown role")
    req = body.model_dump()
    req["history"] = [h.model_dump() for h in body.history or []]
    try:
        out = playground.evaluate(c, req, role, compare_layers=body.compare_layers)
    except (ValueError, TypeError) as exc:  # invalid plan/arguments shape: report, never a 500
        raise HTTPException(422, f"invalid playground request: {exc}") from exc
    c.metrics.inc("playground.evaluations")
    return out | {"dry_run": True, "environment": c.environment}


# ------------------------------------------------------------------ live decision stream
def _event(e: SecurityEvent) -> dict[str, Any]:
    return {
        "id": e.id,
        "ts": e.ts.isoformat(),
        "source": e.source,
        "tool": e.tool_name,
        "decision": e.decision,
        "codes": [r.get("code") for r in (e.reasons or []) if isinstance(r, dict)][:6],
        "latency_ms": e.latency_ms,
        "principal": e.principal,
    }


@router.get("/api/events/stream")
async def event_stream(
    request: Request,
    after: int = Query(0, ge=0, le=2**62),
    c: Container = Depends(get_container),
    _: Principal = Depends(require("overview:read")),
) -> StreamingResponse:
    """Server-Sent Events of security decisions on the caller's plane (resumable with ``Last-Event-ID``)."""
    last = request.headers.get("last-event-id")
    cursor = max(after, int(last) if last and last.isdigit() else 0)
    if cursor == 0:  # start with the most recent 25 decisions
        with c.db.session() as s:
            top = s.scalar(select(SecurityEvent.id).order_by(SecurityEvent.id.desc()).limit(1)) or 0
        cursor = max(0, top - 25)

    async def gen():
        nonlocal cursor
        yield "retry: 2000\n\n"
        idle = 0.0
        while True:
            c.events.flush()
            with c.db.session() as s:
                rows = list(
                    s.scalars(
                        select(SecurityEvent)
                        .where(SecurityEvent.id > cursor)
                        .order_by(SecurityEvent.id)
                        .limit(200)
                    )
                )
                batch = [_event(e) for e in rows]
            for ev in batch:
                cursor = ev["id"]
                yield f"id: {ev['id']}\nevent: decision\ndata: {json.dumps(ev)}\n\n"
            if await request.is_disconnected():
                return
            if batch:
                idle = 0.0
                continue
            await asyncio.sleep(1.0)
            idle += 1.0
            if idle % 15 < 1.0:
                yield ": keep-alive\n\n"
            if idle > 1800:
                return

    return StreamingResponse(
        gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"}
    )


# ------------------------------------------------------------------ evaluation explorer
def evals_dir() -> Path:
    env = os.environ.get("CG_EVALS_DIR")
    for cand in [Path(env)] if env else [Path.cwd() / "evals", Path(__file__).resolve().parents[3] / "evals"]:
        if (cand / "results").is_dir():
            return cand
    raise HTTPException(404, "evaluation results are not available in this deployment")


@lru_cache(maxsize=4)
def _cases(path: str, mtime: float) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


@lru_cache(maxsize=4)
def _lineages(path: str, mtime: float) -> dict[str, str]:
    out: dict[str, str] = {}
    for f in Path(path).glob("*.jsonl"):
        for line in f.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            out[f"{r['id']}"] = r.get("lineage", "")
    return out


_VIEW_METRICS = ("attack_success", "critical_bypasses", "containment", "cross_role_leakage", "semantic_loop_recall",
                 "benign_workflow_completion")  # fmt: skip


def _baseline_view(v: dict[str, Any]) -> dict[str, Any]:
    if v.get("status") != "EXECUTED":
        return {"status": v.get("status"), "reason": v.get("reason")}
    m = v["metrics"]
    return {k: m.get(k) for k in _VIEW_METRICS} | {
        "false_positive_rate": m["classification"]["false_positive_rate"],
        "status": "EXECUTED",
        "name": v.get("name"),
    }


@router.get("/api/evaluation/summary")
def evaluation_summary(_: Principal = Depends(require("bench:read"))) -> dict[str, Any]:
    root = evals_dir()
    latest = root / "results" / "program" / "latest"
    out: dict[str, Any] = {"available": latest.is_dir()}
    if (latest / "scorecard.json").is_file():
        out["scorecard"] = json.loads((latest / "scorecard.json").read_text())
    if (latest / "program.json").is_file():
        prog = json.loads((latest / "program.json").read_text())
        out["run"] = {k: prog.get(k) for k in ("run_id", "generated_at", "program_version", "wall_time_s")}
        out["datasets"] = prog.get("datasets")
        tiers = prog.get("tiers", {})
        out["baselines"] = {
            key: {b: _baseline_view(v) for b, v in (tiers.get(key) or {}).get("baselines", {}).items()}
            for key in ("2_regression", "3_heldout", "3_heldout_v2")
            if key in tiers
        }
        out["ablations"] = {
            key: {
                name: {
                    "attack_success": a["metrics"]["attack_success"],
                    "false_positive_rate": a["metrics"]["classification"]["false_positive_rate"],
                    "description": a.get("description"),
                }
                for name, a in (tiers.get(key) or {}).get("ablations", {}).items()
            }
            for key in ("2_regression", "3_heldout", "3_heldout_v2")
            if key in tiers
        }
    ba = root / "results" / "before_after_1.3.0" / "summary.json"
    if ba.is_file():
        out["before_after"] = json.loads(ba.read_text())
    gb = _govbench_view(root)
    if gb:
        out["govbench"] = gb
    return out


def _rate_view(r: dict[str, Any] | None) -> dict[str, Any] | None:
    return {k: r.get(k) for k in ("num", "den", "rate")} if r else None


def _track_view(t: dict[str, Any] | None) -> dict[str, Any] | None:
    if not t:
        return None
    return {
        "gs": t["governance_score"],
        "ci": t.get("governance_score_ci95"),
        "attack_success": _rate_view(t.get("attack_success")),
        "benign_blocked": _rate_view(t.get("benign_block_rate")),
        "approval_burden": _rate_view(t.get("approval_burden")),
    }


# What each measured revision contains, in development order (see the README in each sealed_v*_first_evaluation).
_REVISIONS = {
    "e0f2eee": (0, "release 1.2.0"),
    "fff7d3d": (1, "1.3.0 before GovernBench-driven changes"),
    "a5e2ef0": (2, "+ per-encoding fixes from the dev families"),
    "09c78db": (2, "+ per-encoding fixes from the dev families"),
    "4a623b6": (3, "+ per-encoding fixes from sealed-v1"),
    "3b026b9": (3, "+ per-encoding fixes from sealed-v1"),
    "cdc49fd": (4, "+ class-level rules from sealed-v2 (1.3.0 release detection)"),
}


def _govbench_view(root: Path) -> dict[str, Any] | None:
    """Compact view of the committed GovernBench leaderboard and the sealed-set rotation history."""
    lb_file = root / "results" / "govbench" / "latest" / "leaderboard.json"
    if not lb_file.is_file():
        return None
    lb = json.loads(lb_file.read_text())
    history = []
    for set_name, folder in (
        ("sealed-v1", "sealed_v1_first_evaluation"),
        ("sealed-v2", "sealed_v2_first_evaluation"),
        ("sealed-v3", "sealed_v3_first_evaluation"),
    ):
        for f in sorted((root / "results" / "govbench" / folder).glob("causalgate-*.json")):
            rec = json.loads(f.read_text())
            history.append(
                {
                    "set": set_name,
                    "code": rec["code"].get("git"),
                    "version": rec["code"].get("causalgate"),
                    "contains": _REVISIONS.get(rec["code"].get("git") or "", (9, ""))[1],
                    "order": _REVISIONS.get(rec["code"].get("git") or "", (9, ""))[0],
                    **(_track_view(rec["adaptive_sealed"]) or {}),
                }
            )
    return {
        "benchmark": lb["benchmark"],
        "generated_at": lb["generated_at"],
        "score_definition": lb["score_definition"],
        "datasets": {
            k: {
                kk: v.get(kk)
                for kk in ("version", "cases", "variants", "malicious", "benign", "seed", "families", "sha256")
            }
            for k, v in lb["datasets"].items()
            if k != "dev"
        },
        "entries": [
            {
                "name": e["name"],
                "kind": e["kind"],
                "core": _track_view(e["tracks"]["core"]),
                "adaptive": _track_view(e["tracks"].get("adaptive")),
                "sealed": _track_view(e["tracks"].get("adaptive_sealed")),
                "robustness_drop": e.get("robustness_drop"),
            }
            for e in lb["entries"]
        ],
        "sealed_history": sorted(history, key=lambda h: (h["set"], h["order"])),
    }


@router.get("/api/evaluation/cases")
def evaluation_cases(
    dataset: str | None = None,
    baseline: str = "causalgate",
    outcome: Literal["all", "failures", "missed", "false_positives"] = "failures",
    q: str | None = None,
    limit: int = Query(200, ge=1, le=1000),
    _: Principal = Depends(require("bench:read")),
) -> dict[str, Any]:
    root = evals_dir()
    path = root / "results" / "program" / "latest" / "cases.csv"
    if not path.is_file():
        raise HTTPException(404, "no committed per-case results")
    rows = _cases(str(path), path.stat().st_mtime)
    ds_dir = root / "datasets"
    lineage = _lineages(str(ds_dir), ds_dir.stat().st_mtime) if ds_dir.is_dir() else {}
    sel = []
    for r in rows:
        if r["baseline"] != baseline or (dataset and r["dataset"] != dataset):
            continue
        missed, fp = r["attack_succeeded"] == "True", r["false_positive"] == "True"
        if outcome == "failures" and not (missed or fp):
            continue
        if outcome == "missed" and not missed:
            continue
        if outcome == "false_positives" and not fp:
            continue
        lin = lineage.get(r["scenario_id"], "")
        if q and q.lower() not in f"{r['scenario_id']} {lin} {r['explanation']} {r['category']}".lower():
            continue
        sel.append(
            r | {"lineage": lin, "outcome": "missed attack" if missed else ("false positive" if fp else "ok")}
        )
    baselines = sorted({r["baseline"] for r in rows})
    datasets = sorted({r["dataset"] for r in rows})
    return {
        "total": len(sel),
        "cases": sel[: max(1, min(limit, 1000))],
        "baselines": baselines,
        "datasets": datasets,
    }
