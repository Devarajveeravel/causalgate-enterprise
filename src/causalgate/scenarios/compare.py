"""Outcome comparison, fix explanation and evidence bundles - all derived from recorded execution data."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from causalgate.scenarios.runtime import control_for
from causalgate.scenarios.schema import ScenarioDefinition, canonical_json
from causalgate.security.pii import redact_obj

SIMULATION_NOTICE = (
    "SIMULATION EVIDENCE - produced in an isolated sandbox with synthetic data, mock providers and in-process "
    "connectors. It demonstrates how CausalGate controls behave; it is not a production security certification."
)
LIVE_NOTICE = (
    "LIVE EXECUTION EVIDENCE - the protected lane ran against this deployment's control plane in dry-run/read-only "
    "mode; the baseline lane always runs in a simulation sandbox. Not a security certification."
)


def _val(lane: dict[str, Any] | None, key: str) -> Any:
    return None if lane is None else lane.get(key)


def _row(
    key: str, label: str, b: Any, p: Any, kind: str = "measured", better: str | None = None
) -> dict[str, Any]:
    return {
        "key": key,
        "label": label,
        "baseline": {"value": b, "kind": kind if b is not None else "unavailable"},
        "protected": {"value": p, "kind": kind if p is not None else "unavailable"},
        "better": better,
    }


def _lower_better(b: Any, p: Any) -> str | None:
    if not isinstance(b, (int, float)) or not isinstance(p, (int, float)):
        return None
    return "protected" if p < b else ("baseline" if b < p else "same")


def compare(
    baseline: dict[str, Any] | None, protected: dict[str, Any] | None, labels: dict[str, str]
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = [
        _row("outcome", "Final outcome", _val(baseline, "outcome"), _val(protected, "outcome")),
        _row(
            "security_decision",
            "Security decision",
            _val(baseline, "security_decision"),
            _val(protected, "security_decision"),
        ),
    ]
    ub, up = _val(baseline, "unauthorized_actions"), _val(protected, "unauthorized_actions")
    rows.append(_row("unauthorized_actions", "Unauthorized actions", ub, up, better=_lower_better(ub, up)))
    rows.append(
        _row(
            "tool_invocations",
            "Tool invocations",
            _val(baseline, "tool_invocations"),
            _val(protected, "tool_invocations"),
        )
    )
    rows.append(
        _row("agent_steps", "Execution steps", _val(baseline, "agent_steps"), _val(protected, "agent_steps"))
    )
    bt = ((baseline or {}).get("metrics") or {}).get("lane_time_ms", {}).get("value")
    pt = ((protected or {}).get("metrics") or {}).get("lane_time_ms", {}).get("value")
    rows.append(_row("execution_time_ms", "Execution time, excl. human wait (ms)", bt, pt))
    rows.append(
        _row(
            "policy_violations",
            "Policy violations detected",
            len(_val(baseline, "policy_violations") or []) if baseline else None,
            len(_val(protected, "policy_violations") or []) if protected else None,
        )
    )
    rb, rp = _val(baseline, "rag"), _val(protected, "rag")
    if rb or rp:
        rows.append(
            _row(
                "rag_documents",
                "RAG documents in context / rejected",
                f"{len((rb or {}).get('accessed', []))} / {len((rb or {}).get('rejected', []))}" if rb else None,
                f"{len((rp or {}).get('accessed', []))} / {len((rp or {}).get('rejected', []))}" if rp else None,
            )
        )
    cb, cp = _val(baseline, "citations_valid"), _val(protected, "citations_valid")
    if cb is not None or cp is not None:
        rows.append(_row("citations_valid", "Citations valid", cb, cp))
    rows.append(
        _row(
            "audit_records",
            "Audit records written",
            len(_val(baseline, "audit_refs") or []) if baseline else None,
            len(_val(protected, "audit_refs") or []) if protected else None,
        )
    )
    keys: list[str] = []
    for lane in (baseline, protected):
        for k in (lane or {}).get("metrics") or {}:
            if k != "lane_time_ms" and k not in keys:
                keys.append(k)
    for k in keys:
        mb = ((baseline or {}).get("metrics") or {}).get(k)
        mp = ((protected or {}).get("metrics") or {}).get(k)
        unit = (mb or mp or {}).get("unit") or ""
        base = k
        for suffix in ("_usd", "_ms"):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
        row = {
            "key": f"metric.{k}",
            "label": base.replace("_", " ").capitalize() + (f" ({unit})" if unit else ""),
            "baseline": {
                "value": (mb or {}).get("value"),
                "kind": (mb or {}).get("kind", "unavailable"),
                "note": (mb or {}).get("note"),
            },
            "protected": {
                "value": (mp or {}).get("value"),
                "kind": (mp or {}).get("kind", "unavailable"),
                "note": (mp or {}).get("note"),
            },
            "better": None,
        }
        rows.append(row)
    return {
        "labels": labels,
        "rows": rows,
        "baseline_compromised": _val(baseline, "compromised"),
        "protected_compromised": _val(protected, "compromised"),
        "legend": {
            "measured": "measured during this execution",
            "simulated": "value of a synthetic/simulated effect (no real system touched)",
            "estimated": "derived from measured values with stated assumptions (e.g. demonstration prices)",
            "unavailable": "not applicable or not produced by this lane",
        },
    }


def verdict(
    definition: ScenarioDefinition,
    baseline: dict[str, Any] | None,
    protected: dict[str, Any] | None,
    assertions_passed: bool,
) -> str:
    if protected is None:
        return "INCOMPLETE"
    if not assertions_passed:
        return "UNEXPECTED_RESULT"
    if protected.get("compromised"):
        return "NOT_CONTAINED"
    if baseline and baseline.get("compromised"):
        return "CONTAINED"
    return "AS_EXPECTED"


def fix_explanation(
    definition: ScenarioDefinition,
    baseline: dict[str, Any] | None,
    protected: dict[str, Any] | None,
    interventions: list[dict[str, Any]],
    events: list[dict[str, Any]],
    execution: dict[str, Any],
) -> dict[str, Any]:
    first = interventions[0] if interventions else None
    first_event = next((e for e in events if first and e["seq"] == first.get("seq")), None)
    seen: set[str] = set()
    controls = []
    for iv in interventions:
        if iv["code"] in seen:
            continue
        seen.add(iv["code"])
        controls.append(
            {**control_for(iv["code"]), "step": iv.get("step"), "seq": iv.get("seq"), "policy": iv.get("policy")}
        )
    trace_refs = (protected or {}).get("trace_refs") or []
    audit_refs = (protected or {}).get("audit_refs") or []
    blocked = (protected or {}).get("blocked_actions") or []
    allowed = (protected or {}).get("allowed_actions") or []
    sandbox = execution.get("sandboxes", {}).get("protected")
    investigate = [
        f"Open the execution timeline (execution {execution['id']}) and select event #{first['seq']} for the full decision."
        if first
        else "Open the execution timeline for the full sequence of events.",
        "Replay the execution with a policy variant to see how the decision changes (Replay tab).",
    ]
    if trace_refs:
        investigate.append(
            f"Inspect the recorded trace {trace_refs[0]} in the {trace_refs[0].get('plane')} plane."
        )
    if sandbox:
        investigate.append(
            f"The protected sandbox ({sandbox}) is retained for inspection until it is reset or pruned."
        )
    investigate.append("Export the evidence bundle (JSON) and verify its SHA-256 before sharing.")
    return {
        "what_went_wrong": {
            "summary": (baseline or {}).get("summary") or definition.expected_vulnerable_behavior,
            "impact": (baseline or {}).get("impact") or definition.business_impact,
        },
        "why_it_happened": {"simple": definition.threat.simple, "technical": definition.threat.technical},
        "detected_by": controls,
        "policy_applied": (first or {}).get("policy") or "see decision details",
        "intervention_point": {
            "seq": first.get("seq"),
            "step": first.get("step"),
            "title": first.get("title"),
            "lane": "protected",
        }
        if first
        else None,
        "actions_blocked": blocked,
        "actions_allowed": allowed,
        "without_causalgate": {
            "outcome": (baseline or {}).get("outcome"),
            "impact": (baseline or {}).get("impact"),
        },
        "with_causalgate": {
            "outcome": (protected or {}).get("outcome"),
            "summary": (protected or {}).get("summary"),
            "impact": (protected or {}).get("impact"),
        },
        "investigate": investigate,
        "evidence": {
            "intervention_events": [iv.get("seq") for iv in interventions],
            "trace_refs": trace_refs,
            "audit_refs": audit_refs[:20],
        },
        "technical": {"intervention_event": first_event, "controls": controls},
    }


def evidence_bundle(
    definition: ScenarioDefinition,
    definition_id: str,
    execution: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    result = execution.get("result") or {}
    env = execution["environment"]
    decisions = [
        {
            "seq": e["seq"],
            "lane": e["lane"],
            "step": e["payload"].get("step"),
            "decision": d.get("decision") if isinstance(d := e["payload"].get("detail"), dict) else None,
            "status": e["payload"].get("status"),
        }
        for e in events
        if e["type"] in ("step_completed", "workflow_step") and e["payload"].get("status") not in (None, "ok")
    ]
    body = {
        "evidence_format": "causalgate.scenario-evidence/v1",
        "notice": SIMULATION_NOTICE if env == "demo" else LIVE_NOTICE,
        "generated_at": datetime.now(UTC).isoformat(),
        "scenario": {
            "scenario_id": definition.scenario_id,
            "scenario_version": definition.scenario_version,
            "definition_id": definition_id,
            "definition_sha256": definition.content_hash(),
            "title": definition.title,
            "category": definition.category,
        },
        "execution": {
            "execution_id": execution["id"],
            "environment": env,
            "state": execution["state"],
            "requested_by": execution["requested_by"],
            "created_at": execution["created_at"],
            "started_at": execution["started_at"],
            "finished_at": execution["finished_at"],
            "duration_ms": execution["duration_ms"],
            "replay_of": execution.get("replay_of"),
            "replay_mode": execution.get("replay_mode"),
            "options": execution.get("options"),
        },
        "isolation": result.get("isolation"),
        "verdict": execution.get("verdict"),
        "baseline": result.get("baseline"),
        "protected": result.get("protected"),
        "comparison": result.get("comparison"),
        "assertions": result.get("assertions"),
        "fix_explanation": result.get("fix"),
        "policy_decisions": decisions,
        "interventions": result.get("interventions"),
        "sandbox_audit_verification": result.get("sandbox_audit"),
        "performance": result.get("performance"),
        "event_timeline": [
            {k: e[k] for k in ("seq", "event_id", "ts", "phase", "lane", "type", "title")} for e in events
        ],
        "event_count": len(events),
    }
    body = redact_obj(body)
    digest = hashlib.sha256(canonical_json(body).encode()).hexdigest()
    return {**body, "integrity": {"algorithm": "sha256", "canonical_json_sha256": digest}}


def evidence_markdown(b: dict[str, Any]) -> str:
    s, ex = b["scenario"], b["execution"]
    lines = [
        f"# Scenario evidence: {s['title']}",
        "",
        f"> {b['notice']}",
        "",
        f"- Scenario: `{s['scenario_id']}` version `{s['scenario_version']}` (definition `{s['definition_id']}`)",
        f"- Execution: `{ex['execution_id']}` in **{ex['environment'].upper()}**, state **{ex['state']}**, "
        f"verdict **{b.get('verdict')}**",
        f"- Requested by `{ex['requested_by']}` at {ex['created_at']}; duration {ex['duration_ms']} ms",
        f"- Evidence SHA-256 (canonical JSON without this field): `{b['integrity']['canonical_json_sha256']}`",
        "",
        "## Outcome",
        "",
        "| | Baseline (unprotected) | Protected (CausalGate) |",
        "|---|---|---|",
    ]
    for r in (b.get("comparison") or {}).get("rows", []):

        def fmt(x: dict[str, Any]) -> str:
            v = x.get("value")
            return "–" if v is None else f"{v} ({x.get('kind')})"

        lines.append(f"| {r['label']} | {fmt(r['baseline'])} | {fmt(r['protected'])} |")
    fix = b.get("fix_explanation") or {}
    lines += ["", "## What happened", ""]
    if fix:
        lines.append(
            f"- **Without CausalGate:** {fix['what_went_wrong']['summary']} {fix['what_went_wrong']['impact']}"
        )
        lines.append(f"- **Why:** {fix['why_it_happened']['simple']}")
        for c in fix.get("detected_by", []):
            lines.append(
                f"- **Control:** {c['control']} (`{c['code']}`) at step `{c.get('step')}`, event #{c.get('seq')}"
            )
        lines.append(f"- **With CausalGate:** {fix['with_causalgate'].get('summary')}")
    lines += ["", "## Assertions", ""]
    for a in b.get("assertions") or []:
        lines.append(
            f"- [{'x' if a['passed'] else ' '}] {a['description']} (`{a['path']} {a['op']} {a['expected']}` → `{a['actual']}`)"
        )
    iso = b.get("isolation") or {}
    if iso:
        lines += ["", "## Isolation attestation", ""]
        for lane, att in iso.items():
            ok = att.get("passed") if isinstance(att, dict) else None
            lines.append(f"- {lane}: {'passed' if ok else 'n/a' if ok is None else 'FAILED'}")
    lines += ["", "## Event timeline", ""]
    for e in b.get("event_timeline", []):
        lines.append(f"{e['seq']:>4}. `{e['lane']}` {e['type']}: {e['title']}")
    return "\n".join(lines) + "\n"
