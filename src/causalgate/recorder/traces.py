"""Execution trace recorder: runs, steps and deterministic tool/LLM response cassettes.

Everything persisted here is redacted (PII + secrets). Inputs are identified by a *keyed* HMAC hash so the same
call can be matched during replay without storing raw arguments and without enabling dictionary attacks on
low-entropy values.
"""

from __future__ import annotations

import contextvars
import threading
import uuid
from collections import defaultdict
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select

from causalgate.db.models import Cassette, Run, RunStep
from causalgate.security.canonical import keyed_hash
from causalgate.security.pii import redact_obj

if TYPE_CHECKING:
    from causalgate.container import Container


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


# Optional per-context observer of recorded steps (used by the Scenario Engine to stream real workflow steps).
STEP_LISTENER: contextvars.ContextVar[Any] = contextvars.ContextVar("causalgate_step_listener", default=None)


class TraceRecorder:
    def __init__(self, container: Container):
        self.c = container
        self._seq: dict[str, int] = defaultdict(int)
        self._lock = threading.Lock()

    def input_hash(self, value: Any) -> str:
        return keyed_hash(self.c.keys.audit_hmac_key, value)

    def start_run(
        self,
        workflow: str,
        principal_id: str | None,
        input_payload: dict[str, Any],
        *,
        policy_version: int | None = None,
        prompt_version: int | None = None,
        routing_version: int | None = None,
        connector: str | None = None,
        replay_of: str | None = None,
        replay_mode: str | None = None,
        run_id: str | None = None,
    ) -> str:
        run_id = run_id or f"run_{uuid.uuid4().hex[:16]}"
        with self.c.db.session() as s:
            s.add(
                Run(
                    id=run_id,
                    workflow=workflow,
                    status="running",
                    principal_id=principal_id,
                    input_redacted=redact_obj(input_payload),
                    policy_version=policy_version,
                    prompt_version=prompt_version,
                    routing_version=routing_version,
                    connector=connector,
                    replay_of=replay_of,
                    replay_mode=replay_mode,
                )
            )
        return run_id

    def update_run(self, run_id: str, **fields: Any) -> None:
        for key in ("output", "state"):
            if key in fields:
                fields[key] = redact_obj(fields[key])
        if fields.get("status") in ("completed", "failed", "blocked", "escalated"):
            fields.setdefault("finished_at", datetime.now(UTC))
        with self.c.db.session() as s:
            run = s.get(Run, run_id)
            if run is None:
                raise KeyError(run_id)
            for k, v in fields.items():
                setattr(run, k, v)

    def _next_seq(self, run_id: str) -> int:
        with self._lock:
            if self._seq[run_id] == 0:
                with self.c.db.session() as s:
                    self._seq[run_id] = (
                        s.scalar(select(func.max(RunStep.seq)).where(RunStep.run_id == run_id)) or 0
                    )
            self._seq[run_id] += 1
            return self._seq[run_id]

    def step(
        self,
        run_id: str,
        kind: str,
        name: str,
        *,
        input_payload: Any = None,
        output: Any = None,
        decision: str | None = None,
        reasons: list[dict[str, Any]] | None = None,
        latency_ms: float = 0.0,
        error: str | None = None,
        plan_step_id: str | None = None,
        parent_step_id: str | None = None,
        model_meta: dict[str, Any] | None = None,
        policy_version: int | None = None,
    ) -> str:
        step_id = f"stp_{uuid.uuid4().hex[:12]}"
        seq = self._next_seq(run_id)
        with self.c.db.session() as s:
            s.add(
                RunStep(
                    id=step_id,
                    run_id=run_id,
                    seq=seq,
                    parent_step_id=parent_step_id,
                    kind=kind,
                    name=name,
                    plan_step_id=plan_step_id,
                    input_hash=self.input_hash(input_payload) if input_payload is not None else None,
                    input_redacted=redact_obj(
                        input_payload if isinstance(input_payload, dict) else {"value": input_payload}
                    ),
                    output_redacted=redact_obj(output if isinstance(output, dict) else {"value": output}),
                    decision=decision,
                    reasons=reasons or [],
                    policy_version=policy_version,
                    model_meta=model_meta or {},
                    latency_ms=latency_ms,
                    error=error,
                )
            )
        listener = STEP_LISTENER.get()
        if listener is not None:
            listener(
                {
                    "run_id": run_id,
                    "step_id": step_id,
                    "seq": seq,
                    "kind": kind,
                    "name": name,
                    "plan_step_id": plan_step_id,
                    "decision": decision,
                    "reasons": reasons or [],
                    "latency_ms": round(latency_ms, 3),
                    "error": error,
                    "policy_version": policy_version,
                    "output": redact_obj(output if isinstance(output, dict) else {"value": output}),
                }
            )
        return step_id

    def cassette(
        self,
        run_id: str,
        step_id: str,
        kind: str,
        name: str,
        input_payload: Any,
        response: Any,
        is_error: bool = False,
    ) -> None:
        with self.c.db.session() as s:
            seq = (s.scalar(select(func.max(Cassette.seq)).where(Cassette.run_id == run_id)) or 0) + 1
            s.add(
                Cassette(
                    run_id=run_id,
                    step_id=step_id,
                    seq=seq,
                    kind=kind,
                    name=name,
                    input_hash=self.input_hash(input_payload),
                    response=redact_obj(response),
                    is_error=is_error,
                )
            )

    # ------------------------------------------------------------------ queries
    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self.c.db.session() as s:
            run = s.get(Run, run_id)
            if run is None:
                return None
            steps = s.scalars(select(RunStep).where(RunStep.run_id == run_id).order_by(RunStep.seq)).all()
            n_cassettes = (
                s.scalar(select(func.count()).select_from(Cassette).where(Cassette.run_id == run_id)) or 0
            )
            return {
                **self._run_dict(run),
                "cassette_count": n_cassettes,
                "steps": [
                    {
                        "id": st.id,
                        "seq": st.seq,
                        "parent_step_id": st.parent_step_id,
                        "kind": st.kind,
                        "name": st.name,
                        "plan_step_id": st.plan_step_id,
                        "input_hash": st.input_hash,
                        "input": st.input_redacted,
                        "output": st.output_redacted,
                        "decision": st.decision,
                        "reasons": st.reasons,
                        "policy_version": st.policy_version,
                        "model_meta": st.model_meta,
                        "latency_ms": round(st.latency_ms, 3),
                        "error": st.error,
                        "ts": _iso(st.ts),
                    }
                    for st in steps
                ],
            }

    @staticmethod
    def _run_dict(run: Run) -> dict[str, Any]:
        return {
            "id": run.id,
            "workflow": run.workflow,
            "status": run.status,
            "principal_id": run.principal_id,
            "input": run.input_redacted,
            "output": run.output,
            "plan": run.plan,
            "plan_hash": run.plan_hash,
            "policy_version": run.policy_version,
            "prompt_version": run.prompt_version,
            "routing_version": run.routing_version,
            "connector": run.connector,
            "replay_of": run.replay_of,
            "replay_mode": run.replay_mode,
            "error": run.error,
            "created_at": _iso(run.created_at),
            "finished_at": _iso(run.finished_at),
            "state": run.state,
        }

    def list_runs(
        self, limit: int = 100, status: str | None = None, workflow: str | None = None
    ) -> list[dict[str, Any]]:
        with self.c.db.session() as s:
            q = select(Run).order_by(Run.created_at.desc()).limit(limit)
            if status:
                q = q.where(Run.status == status)
            if workflow:
                q = q.where(Run.workflow == workflow)
            runs = s.scalars(q).all()
            counts = (
                dict(
                    s.execute(
                        select(RunStep.run_id, func.count())
                        .where(RunStep.run_id.in_([r.id for r in runs]))
                        .group_by(RunStep.run_id)
                    ).all()
                )
                if runs
                else {}
            )
            out = []
            for r in runs:
                d = self._run_dict(r)
                d.pop("state", None)
                d["step_count"] = counts.get(r.id, 0)
                out.append(d)
            return out

    def cassettes(self, run_id: str) -> list[dict[str, Any]]:
        with self.c.db.session() as s:
            rows = s.scalars(select(Cassette).where(Cassette.run_id == run_id).order_by(Cassette.seq)).all()
            return [
                {
                    "seq": r.seq,
                    "step_id": r.step_id,
                    "kind": r.kind,
                    "name": r.name,
                    "input_hash": r.input_hash,
                    "response": r.response,
                    "is_error": r.is_error,
                }
                for r in rows
            ]
