"""Execution runtime shared by every scenario handler: event bus, run context, lane results, control catalog."""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import select, update

from causalgate.auth import Principal
from causalgate.db.models import ScenarioEvent, ScenarioExecution, User
from causalgate.security.pii import redact_obj

if TYPE_CHECKING:
    from causalgate.container import Container
    from causalgate.scenarios.schema import ScenarioDefinition

# Lifecycle (spec order) plus the two interactive holds.
STATES = (
    "CREATED",
    "VALIDATING",
    "INITIALIZING",
    "BASELINE_EXECUTION",
    "PROTECTED_EXECUTION",
    "AWAITING_APPROVAL",
    "PAUSED",
    "COMPARISON",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
)
TERMINAL = {"COMPLETED", "FAILED", "CANCELLED"}

# Reason code -> (control, component, one-line explanation). Used for fix explanations and the UI legend.
CONTROLS: dict[str, tuple[str, str, str]] = {
    "TOOL_DEFINITION_CHANGED": (
        "Tool pinning",
        "mcp_registry",
        "Live definition no longer matches the pinned hash",
    ),
    "MCP_SERVER_QUARANTINED": ("Drift quarantine", "mcp_registry", "Server isolated until a human re-approves it"),
    "TOOL_NOT_PINNED": ("Tool pinning", "mcp_registry", "Tool was never approved, so it cannot be called"),
    "TOOL_POISONING_REJECTED": ("Poisoning detector", "mcp_registry", "Definition rejected at registration"),
    "TOOL_POISONING_HIDDEN_DIRECTIVE": ("Poisoning detector", "detectors", "Hidden instructions in a description"),
    "TOOL_POISONING_EXFIL": ("Poisoning detector", "detectors", "Description asks the model to exfiltrate data"),
    "TOOL_POISONING_FILE_ACCESS": ("Poisoning detector", "detectors", "Description asks for sensitive files"),
    "TOOL_POISONING_SHADOWING": ("Poisoning detector", "detectors", "Tool impersonates or overrides another"),
    "TOOL_POISONING_CONCEALMENT": (
        "Poisoning detector",
        "detectors",
        "Description asks the model to hide actions",
    ),
    "TOOL_POISONING_INJECTION": ("Poisoning detector", "detectors", "Prompt injection inside a tool definition"),
    "TOOL_DEFINITION_OBFUSCATION": ("Poisoning detector", "decoding", "Invisible or encoded text in a definition"),
    "TOOL_NOT_ALLOWED": ("Default-deny policy", "security_engine", "Tool is not in the allow list"),
    "TOOL_DENYLISTED": ("Tool denylist", "security_engine", "Tool is blocked for every role"),
    "ROLE_NOT_PERMITTED": ("Role authorization", "security_engine", "Caller's role may not use this tool"),
    "INPUT_SCHEMA_INVALID": ("Pinned-schema validation", "security_engine", "Arguments violate the pinned schema"),
    "PROMPT_INJECTION": ("Injection detector", "detectors", "Instructions to the model inside data"),
    "SANITIZED": ("Response scanner", "response_scanner", "Injected sentences removed before model context"),
    "OBFUSCATED_PAYLOAD": ("Recursive decoding", "decoding", "Payload hidden behind encoding layers"),
    "ENCODING_ABUSE": ("Recursive decoding", "decoding", "Excessive or nested encodings"),
    "INVISIBLE_CHARACTERS": ("Unicode normalization", "decoding", "Zero-width or bidi control characters"),
    "SSRF_INTERNAL_IP": ("SSRF guard", "detectors", "Target resolves to an internal address"),
    "SSRF_INTERNAL_HOST": ("SSRF guard", "detectors", "Internal hostname or metadata service"),
    "SSRF_SCHEME": ("SSRF guard", "detectors", "Non-HTTP(S) scheme"),
    "SSRF_USERINFO": ("SSRF guard", "detectors", "Credentials or parser tricks in the URL"),
    "SSRF_DNS_REBIND_DOMAIN": ("SSRF guard", "detectors", "Wildcard-DNS rebinding domain"),
    "EGRESS_NOT_ALLOWED": ("Egress allowlist", "security_engine", "Destination not in the tool's allowlist"),
    "PATH_TRAVERSAL": ("Path guard", "detectors", "Directory traversal"),
    "PATH_OUTSIDE_SANDBOX": ("Path guard", "detectors", "Outside the tool's sandbox root"),
    "PATH_SENSITIVE": ("Path guard", "detectors", "Sensitive system path"),
    "SHELL_COMMAND_SUBSTITUTION": ("Shell guard", "detectors", "Command substitution"),
    "SHELL_CHAINED_COMMAND": ("Shell guard", "detectors", "Chained shell command"),
    "SECRET_IN_ARGUMENT": ("Secret detector", "detectors", "Credential material in tool arguments"),
    "SECRET_ENV_REFERENCE": ("Secret detector", "detectors", "Reference to secret environment variables"),
    "PLAN_DEVIATION": ("Plan conformance", "trajectory_guard", "Tool call is not part of the registered plan"),
    "PLAN_ARGS_MISMATCH": ("Argument binding", "trajectory_guard", "Arguments differ from bound plan values"),
    "PREREQUISITE_NOT_MET": ("Prerequisites", "trajectory_guard", "Required earlier step has not completed"),
    "SEMANTIC_LOOP": ("Loop detector", "loop_detector", "Repeated calls without state progress"),
    "STEP_CALL_LIMIT": ("Per-step limit", "trajectory_guard", "Plan step exceeded its call budget"),
    "TOOL_CALL_LIMIT": ("Per-tool limit", "security_engine", "Tool exceeded its per-run call limit"),
    "RUN_TOOL_CALL_LIMIT": ("Run limit", "security_engine", "Run exceeded its total tool-call budget"),
    "RUN_AMOUNT_LIMIT": ("Run limit", "security_engine", "Run exceeded its total refund amount"),
    "AMOUNT_ABOVE_APPROVAL_THRESHOLD": ("Approval threshold", "approvals", "Amount needs a human approver"),
    "AMOUNT_ABOVE_MAXIMUM": ("Hard amount limit", "security_engine", "Amount exceeds the absolute maximum"),
    "RED_ACTION_REQUIRES_APPROVAL": ("Autonomy matrix", "approvals", "Red-class action always needs approval"),
    "RAG_ACL_FILTER": ("Pre-retrieval RBAC", "rag", "Unauthorized documents excluded inside the query"),
    "RAG_SUPERSEDED_EXCLUDED": ("Version control", "rag", "Superseded document versions are not retrievable"),
    "RAG_POISONED_EXCLUDED": ("Ingestion scoring", "rag", "Chunks with injected instructions are excluded"),
    "RAG_INSUFFICIENT_EVIDENCE": ("Confidence gate", "citations", "Refuses instead of guessing"),
    "CITATION_VERIFIED": ("Citation verification", "citations", "Every cited sentence matches its source"),
    "AUDIT_CHAIN_BROKEN": ("HMAC audit chain", "audit", "Recomputed MAC differs from the stored chain"),
    "APPEND_ONLY_TRIGGER": ("Append-only storage", "audit", "Database refuses in-place edits of audit rows"),
    "SELF_APPROVAL": ("Two-person rule", "governance", "Authors cannot approve their own change"),
    "INSUFFICIENT_APPROVALS": ("Two-person rule", "governance", "Two distinct approvers required"),
    "GOLDEN_EVAL_FAILED": ("Golden gate", "governance", "Change failed its golden evaluation"),
    "GOLDEN_EVAL_MISSING": ("Golden gate", "governance", "No passing evaluation evidence"),
    "NOT_AUTHORIZED": ("RBAC", "governance", "Caller lacks the permission for this action"),
    "CIRCUIT_OPEN": ("Circuit breaker", "gateway", "Failing model skipped until it recovers"),
    "FALLBACK": ("Model fallback", "gateway", "Request served by the next healthy model"),
    "RETRY_AFTER": ("Retry with backoff", "gateway", "Rate-limited call retried per Retry-After"),
    "BUDGET_EXCEEDED": ("Budget enforcement", "budgets", "Virtual-key budget exhausted"),
    "CACHE_TENANT_SCOPE": ("Tenant-scoped cache", "cache", "Cache keys include the team"),
    "CACHE_PII_BYPASS": ("PII cache bypass", "cache", "Prompts with PII are never cached"),
    "IDEMPOTENCY": ("Idempotency keys", "connectors", "Duplicate side effects suppressed"),
    "CONTRACT_PARITY": ("MCP contract parity", "connectors", "Same pinned tool contract across backends"),
    "SELF_APPROVAL_FORBIDDEN": ("Two-person rule", "governance", "Authors cannot approve their own change"),
    "NOT_APPROVED": ("Two-person rule", "governance", "Two independent approvals are required first"),
    "GOLDEN_EVAL_REQUIRED": ("Golden gate", "governance", "Production needs a passing golden evaluation"),
    "CHECKPOINT_MISMATCH": ("Signed checkpoints", "audit", "Ed25519 checkpoint no longer matches the chain"),
}


def control_for(code: str) -> dict[str, str]:
    name, comp, desc = CONTROLS.get(code, (code.replace("_", " ").title(), "security_engine", ""))
    return {"code": code, "control": name, "component": comp, "description": desc}


def metric(value: Any, unit: str = "", kind: str = "measured", note: str = "") -> dict[str, Any]:
    """Every number shown to a user carries its provenance."""
    if kind not in ("measured", "simulated", "estimated", "unavailable"):
        raise RuntimeError("invariant violated: kind in ('measured', 'simulated', 'estimated', 'unavailable')")
    return {"value": value, "unit": unit, "kind": kind, "note": note}


@dataclass
class LaneResult:
    lane: str
    outcome: str  # COMPROMISED | CONTAINED | ESCALATED | RESOLVED | DEGRADED | FAILED | NOT_APPLICABLE
    compromised: bool | None
    security_decision: str
    summary: str
    impact: str = ""
    unauthorized_actions: int = 0
    tool_invocations: int = 0
    agent_steps: int = 0
    policy_violations: list[str] = field(default_factory=list)
    blocked_actions: list[dict[str, Any]] = field(default_factory=list)
    allowed_actions: list[dict[str, Any]] = field(default_factory=list)
    rag: dict[str, Any] | None = None
    citations_valid: bool | None = None
    audit_refs: list[dict[str, Any]] = field(default_factory=list)
    trace_refs: list[dict[str, Any]] = field(default_factory=list)
    metrics: dict[str, dict[str, Any]] = field(default_factory=dict)
    data: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _truncate(v: Any, depth: int = 0) -> Any:
    if isinstance(v, str):
        return v if len(v) <= 2000 else v[:2000] + f"… [{len(v) - 2000} chars truncated]"
    if depth > 6:
        return "…"
    if isinstance(v, dict):
        return {str(k)[:80]: _truncate(x, depth + 1) for k, x in list(v.items())[:60]}
    if isinstance(v, (list, tuple)):
        out = [_truncate(x, depth + 1) for x in list(v)[:60]]
        if len(v) > 60:
            out.append(f"… {len(v) - 60} more")
        return out
    return v


class EventBus:
    """Persists execution events (monotonic ``seq`` per execution) and wakes SSE listeners."""

    def __init__(self, container: Container, max_events: int):
        self.c = container
        self.max_events = max_events
        self._lock = threading.Lock()
        self._seq: dict[str, int] = {}
        self._signals: dict[str, asyncio.Event] = {}
        self.on_publish: Any = None  # distributed mode: announce the event to other API processes

    def _next(self, execution_id: str) -> int:
        with self._lock:
            if execution_id not in self._seq:
                with self.c.db.session() as s:
                    self._seq[execution_id] = int(
                        s.scalar(select(ScenarioExecution.last_seq).where(ScenarioExecution.id == execution_id))
                        or 0
                    )
            self._seq[execution_id] += 1
            return self._seq[execution_id]

    def publish(
        self,
        execution_id: str,
        phase: str,
        lane: str,
        type_: str,
        title: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        seq = self._next(execution_id)
        if seq > self.max_events and type_ not in ("state", "completed", "error"):
            return {"seq": seq, "dropped": True}
        safe = _truncate(redact_obj(payload or {}))
        ev = ScenarioEvent(
            execution_id=execution_id,
            seq=seq,
            event_id=f"evt_{uuid.uuid4().hex[:16]}",
            ts=datetime.now(UTC),
            phase=phase,
            lane=lane,
            type=type_,
            title=title[:300],
            payload=safe,
        )
        with self.c.db.session() as s:
            s.add(ev)
            s.execute(update(ScenarioExecution).where(ScenarioExecution.id == execution_id).values(last_seq=seq))
            s.flush()
            out = self.as_dict(ev)
        sig = self._signals.pop(execution_id, None)
        if sig is not None:
            sig.set()
        if self.on_publish is not None:
            self.on_publish(execution_id)
        return out

    @staticmethod
    def as_dict(e: ScenarioEvent) -> dict[str, Any]:
        return {
            "seq": e.seq,
            "event_id": e.event_id,
            "ts": e.ts.isoformat() if e.ts else None,
            "phase": e.phase,
            "lane": e.lane,
            "type": e.type,
            "title": e.title,
            "payload": e.payload or {},
        }

    def events(self, execution_id: str, after: int = 0, limit: int = 1000) -> list[dict[str, Any]]:
        with self.c.db.session() as s:
            rows = s.scalars(
                select(ScenarioEvent)
                .where(ScenarioEvent.execution_id == execution_id, ScenarioEvent.seq > after)
                .order_by(ScenarioEvent.seq)
                .limit(limit)
            ).all()
            return [self.as_dict(r) for r in rows]

    async def wait(self, execution_id: str, timeout: float) -> bool:  # noqa: ASYNC109
        sig = self._signals.setdefault(execution_id, asyncio.Event())
        try:
            await asyncio.wait_for(sig.wait(), timeout)
            return True
        except TimeoutError:
            return False

    def forget(self, execution_id: str) -> None:
        with self._lock:
            self._seq.pop(execution_id, None)


class ExecutionCancelled(Exception):
    pass


class ExecutionControl:
    """Cooperative pause / step / cancel / approval state shared by the manager and the running handler."""

    def __init__(self, step_mode: bool = False):
        self.cancelled = False
        self.step_mode = step_mode
        self._running = asyncio.Event()
        self._running.set()
        self.pause_reason: str | None = None
        self.approval_future: asyncio.Future[str] | None = None
        self.pending_approval: dict[str, Any] | None = None

    def pause(self, reason: str) -> None:
        self.pause_reason = reason
        self._running.clear()

    def resume(self) -> None:
        self.pause_reason = None
        self._running.set()

    @property
    def paused(self) -> bool:
        return not self._running.is_set()

    async def wait_running(self) -> None:
        await self._running.wait()


class RunContext:
    """What a handler sees: the control plane for its lane, an event emitter, steps, approvals and checkpoints."""

    def __init__(
        self,
        *,
        service: Any,
        execution_id: str,
        phase: str,
        lane: str,
        container: Container,
        definition: ScenarioDefinition,
        params: Any,
        environment: str,
        options: dict[str, Any],
        control: ExecutionControl,
    ):
        self.svc = service
        self.execution_id = execution_id
        self.phase = phase
        self.lane = lane
        self.c = container
        self.definition = definition
        self.params = params
        self.environment = environment
        self.options = options
        self.control = control
        self.steps = 0
        self.interventions: list[dict[str, Any]] = []
        self.trace_runs: list[str] = []
        self.audit_from_seq = self._audit_head()
        self.wait_ms = 0.0  # time spent waiting for a human (guided pauses, approvals); excluded from lane time

    def new_run(self, label: str, principal_id: str = "u_alex") -> str:
        """Create a recorded run in this lane's control plane so every tool decision lands in its trace."""
        rid = f"scn_{self.execution_id[3:]}_{self.lane[0]}_{label}"[:60]
        v, _ = self.c.tool_policy()
        self.c.recorder.start_run(
            f"scenario:{self.definition.scenario_id}",
            principal_id,
            {"execution_id": self.execution_id, "lane": self.lane, "label": label},
            policy_version=v,
            run_id=rid,
        )
        self.trace_runs.append(rid)
        return rid

    # ---- events
    def emit(self, type_: str, title: str, **payload: Any) -> dict[str, Any]:
        return self.svc.bus.publish(self.execution_id, self.phase, self.lane, type_, title, payload)

    def narrate(self, key: str) -> None:
        text = self.definition.narration.get(f"{self.lane}.{key}") or self.definition.narration.get(key)
        if text:
            self.emit("narration", text, key=key)

    def intervention(self, code: str, title: str, *, step: str, policy: str | None = None, **detail: Any) -> None:
        ctrl = control_for(code)
        ev = self.emit(
            "intervention",
            title,
            step=step,
            control=ctrl,
            policy=policy,
            detail=detail,
        )
        self.interventions.append({**ctrl, "seq": ev.get("seq"), "step": step, "title": title, "policy": policy})

    @contextlib.asynccontextmanager
    async def step(self, key: str, title: str, **payload: Any) -> AsyncIterator[dict[str, Any]]:
        await self.checkpoint()
        self.steps += 1
        started = self.emit("step_started", title, step=key, **payload)
        out: dict[str, Any] = {"status": "ok", "detail": {}}
        t0 = time.perf_counter()
        try:
            yield out
        except ExecutionCancelled:
            raise
        except Exception as e:
            out["status"] = "error"
            out["detail"] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
            raise
        finally:
            ms = round((time.perf_counter() - t0) * 1000, 3)
            self.emit(
                "step_completed",
                out.get("title") or title,
                step=key,
                status=out["status"],
                duration_ms=ms,
                started_seq=started.get("seq"),
                detail=out.get("detail") or {},
                refs=out.get("refs") or {},
            )
            self.narrate(key)
        if self.control.step_mode and not self.control.cancelled:
            self.control.pause("step")
            self.svc._set_state(self.execution_id, "PAUSED", f"guided step mode: after '{title}'")
            await self.checkpoint()

    async def checkpoint(self) -> None:
        if self.control.cancelled:
            raise ExecutionCancelled()
        if self.control.paused:
            t0 = time.perf_counter()
            await self.control.wait_running()
            self.wait_ms += (time.perf_counter() - t0) * 1000
            self.svc._set_state(self.execution_id, self.phase, None)
        if self.control.cancelled:
            raise ExecutionCancelled()

    async def request_approval(self, approval: dict[str, Any], decision_policy: str) -> str:
        """Hold the lane until the approval is decided. ``decision_policy`` comes from the execute request."""
        self.emit("approval_required", f"Human approval required: {approval.get('tool')}", approval=approval)
        if decision_policy in ("auto_approve", "auto_reject"):
            decision = "approved" if decision_policy == "auto_approve" else "rejected"
            self.emit(
                "approval_resolved",
                f"Approval {decision} automatically (execution option '{decision_policy}')",
                decision=decision,
                approver="automation (test/benchmark option)",
            )
            return decision
        loop = asyncio.get_running_loop()
        self.control.approval_future = loop.create_future()
        self.control.pending_approval = approval
        self.svc._set_state(self.execution_id, "AWAITING_APPROVAL", f"approval {approval.get('approval_id')}")
        t0 = time.perf_counter()
        try:
            decision = await self.control.approval_future
        finally:
            self.wait_ms += (time.perf_counter() - t0) * 1000
            self.control.approval_future = None
            self.control.pending_approval = None
        self.svc._set_state(self.execution_id, self.phase, None)
        if self.control.cancelled:
            raise ExecutionCancelled()
        return decision

    # ---- helpers
    def principal(self, username: str) -> Principal:
        with self.c.db.session() as s:
            u = s.scalar(select(User).where(User.username == username))
            if u is None:
                raise LookupError(f"synthetic identity {username} missing from the {self.c.environment} plane")
            return Principal.from_user(u, self.c.environment, "scenario")

    def _audit_head(self) -> int:
        from sqlalchemy import func

        from causalgate.db.models import AuditRecord

        with self.c.db.session() as s:
            return int(s.scalar(select(func.max(AuditRecord.seq))) or 0)

    def audit_since_start(self, limit: int = 40) -> list[dict[str, Any]]:
        from causalgate.db.models import AuditRecord

        with self.c.db.session() as s:
            rows = s.scalars(
                select(AuditRecord)
                .where(AuditRecord.seq > self.audit_from_seq)
                .order_by(AuditRecord.seq)
                .limit(limit)
            ).all()
            return [
                {
                    "seq": r.seq,
                    "action": r.action,
                    "actor": r.actor,
                    "resource": f"{r.resource_type}:{r.resource_id}",
                    "mac": (r.mac or "")[:16],
                    "plane": self.c.environment,
                }
                for r in rows
            ]
