"""Scenario Execution Manager: lifecycle, isolation, background execution, events, replay, reset, evidence.

Lifecycle: CREATED → VALIDATING → INITIALIZING → BASELINE_EXECUTION → PROTECTED_EXECUTION → COMPARISON →
COMPLETED | FAILED | CANCELLED, with PAUSED (guided step mode / manual pause) and AWAITING_APPROVAL holds.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import logging
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, func, select

from causalgate.auth import Principal
from causalgate.db.models import ScenarioEvent, ScenarioExecution, ScenarioFavorite
from causalgate.environments import attest_isolation, sandbox_egress_guard, sandbox_factory_for
from causalgate.mcp_gate.engine import ToolCallContext
from causalgate.scenarios import compare as cmp
from causalgate.scenarios.distributed import DistributedControl
from causalgate.scenarios.handlers import HANDLERS
from causalgate.scenarios.registry import ScenarioRegistry
from causalgate.scenarios.runtime import (
    TERMINAL,
    EventBus,
    ExecutionCancelled,
    ExecutionControl,
    LaneResult,
    RunContext,
    metric,
)
from causalgate.scenarios.schema import ScenarioDefinition, evaluate_assertion
from causalgate.security.pii import redact_obj

if TYPE_CHECKING:
    from causalgate.container import Container

log = logging.getLogger(__name__)
IDLE_LIMIT_S = 15 * 60  # paused / awaiting-approval executions are cancelled after this long
REPLAY_MODES = ("rerun", "variant", "reevaluate", "timetravel")


class ScenarioError(Exception):
    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code = code
        self.status = status


class RemoteControl(Exception):
    """The execution runs in another API process: the API layer forwards the command (distributed mode only)."""

    def __init__(self, execution_id: str, command: str, payload: dict[str, Any]):
        super().__init__(f"{command} for {execution_id} must be applied by its owning process")
        self.execution_id = execution_id
        self.command = command
        self.payload = payload


class _Running:
    def __init__(self, control: ExecutionControl, owner: str = ""):
        self.control = control
        self.owner = owner
        self.task: asyncio.Task[Any] | None = None
        self.watchdog: asyncio.Task[Any] | None = None
        self.active_s = 0.0
        self.idle_s = 0.0
        self.timeout_reason: str | None = None
        self.started = False  # set when _run is entered; a task cancelled before that would skip all cleanup


def _iso(d: datetime | None) -> str | None:
    return d.isoformat() if d else None


class ScenarioService:
    def __init__(self, c: Container):
        self.c = c
        self.registry = ScenarioRegistry(c)
        self.bus = EventBus(c, c.settings.scenario_max_events)
        self.sandboxes = sandbox_factory_for(c)
        self.running: dict[str, _Running] = {}
        self._visitor_starts: dict[str, list[float]] = {}
        self.dist: DistributedControl | None = None
        if c.settings.distributed_control:
            self.dist = DistributedControl(self)
            self.bus.on_publish = self.dist.announce_event

    # ================================================================ queries
    def _row(self, r: ScenarioExecution) -> dict[str, Any]:
        run = self.running.get(r.id)
        return {
            "id": r.id,
            "scenario_id": r.scenario_id,
            "scenario_version": r.scenario_version,
            "definition_id": r.definition_id,
            "environment": r.environment,
            "state": r.state,
            "state_detail": r.state_detail,
            "requested_by": r.requested_by,
            "options": r.options or {},
            "replay_of": r.replay_of,
            "replay_mode": r.replay_mode,
            "created_at": _iso(r.created_at),
            "started_at": _iso(r.started_at),
            "finished_at": _iso(r.finished_at),
            "duration_ms": r.duration_ms,
            "verdict": r.verdict,
            "assertions_passed": r.assertions_passed,
            "result": r.result or {},
            "error": r.error,
            "evidence_sha256": r.evidence_sha256,
            "last_seq": r.last_seq,
            "sandbox_state": r.sandbox_state,
            "sandboxes": (r.result or {}).get("sandboxes", {}),
            "pending_approval": run.control.pending_approval if run else None,
            "paused": bool(run and run.control.paused),
            "pause_reason": run.control.pause_reason if run else None,
            "active_s": round(run.active_s, 2) if run else None,
        }

    def get(self, execution_id: str) -> dict[str, Any]:
        with self.c.db.session() as s:
            r = s.get(ScenarioExecution, execution_id)
            if r is None:
                raise ScenarioError("NOT_FOUND", "execution not found", 404)
            return self._row(r)

    def list_executions(
        self, *, scenario_id: str | None = None, requested_by: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self.c.db.session() as s:
            q = select(ScenarioExecution).order_by(ScenarioExecution.created_at.desc()).limit(min(limit, 200))
            if scenario_id:
                q = q.where(ScenarioExecution.scenario_id == scenario_id)
            if requested_by:
                q = q.where(ScenarioExecution.requested_by == requested_by)
            out = []
            for r in s.scalars(q):
                d = self._row(r)
                d["result"] = {k: d["result"].get(k) for k in ("baseline_outcome", "protected_outcome")}
                out.append(d)
            return out

    def last_results(self, owner: str | None = None) -> dict[str, dict[str, Any]]:
        """Most recent terminal execution per scenario plus measured median durations (library cards). With
        ``owner`` (public-demo visitors) only that owner's executions are considered."""
        out: dict[str, dict[str, Any]] = {}
        durations: dict[str, list[float]] = {}
        q = select(ScenarioExecution).where(ScenarioExecution.state.in_(list(TERMINAL)))
        if owner is not None:
            q = q.where(ScenarioExecution.requested_by == owner)
        with self.c.db.session() as s:
            for r in s.scalars(q.order_by(ScenarioExecution.created_at.desc()).limit(2000)):
                if r.replay_mode in ("reevaluate", "timetravel"):
                    continue  # decision-only replays are not executions of the scenario (no verdict, no timing)
                if r.scenario_id not in out:
                    out[r.scenario_id] = {
                        "execution_id": r.id,
                        "state": r.state,
                        "verdict": r.verdict,
                        "finished_at": _iso(r.finished_at),
                        "environment": r.environment,
                    }
                if r.state == "COMPLETED" and r.duration_ms is not None:
                    durations.setdefault(r.scenario_id, []).append(r.duration_ms)
        for sid, ds in durations.items():
            ds.sort()
            out[sid]["median_duration_ms"] = round(ds[len(ds) // 2], 1)
            out[sid]["runs"] = len(ds)
        return out

    def favorites(self, user_id: str) -> list[str]:
        with self.c.db.session() as s:
            return [
                f.scenario_id
                for f in s.scalars(select(ScenarioFavorite).where(ScenarioFavorite.user_id == user_id))
            ]

    def set_favorite(self, user_id: str, scenario_id: str, on: bool) -> list[str]:
        self.registry.get(scenario_id)
        with self.c.db.session() as s:
            f = s.get(ScenarioFavorite, (user_id, scenario_id))
            if on and f is None:
                s.add(ScenarioFavorite(user_id=user_id, scenario_id=scenario_id))
            elif not on and f is not None:
                s.delete(f)
        return self.favorites(user_id)

    # ================================================================ state helpers
    def _update(self, execution_id: str, **fields: Any) -> None:
        with self.c.db.session() as s:
            r = s.get(ScenarioExecution, execution_id)
            if r is not None:
                for k, v in fields.items():
                    setattr(r, k, v)

    def _set_state(self, execution_id: str, state: str, detail: str | None) -> None:
        with self.c.db.session() as s:
            r = s.get(ScenarioExecution, execution_id)
            if r is None or r.state in TERMINAL:
                return
            changed = r.state != state or r.state_detail != detail
            r.state, r.state_detail = state, detail
        if changed:
            self.bus.publish(
                execution_id, state, "system", "state", f"State: {state}", {"state": state, "detail": detail}
            )

    # ================================================================ authorization
    def _visitor_quota(self, p: Principal) -> None:
        """Public-demo limits per visitor: concurrent executions and executions per rolling hour."""
        s = self.c.settings
        if self.dist is not None:  # shared across API processes: count in the database
            since = datetime.now(UTC) - timedelta(hours=1)
            with self.c.db.session() as db:
                busy = (
                    db.scalar(
                        select(func.count())
                        .select_from(ScenarioExecution)
                        .where(
                            ScenarioExecution.requested_by == p.owner,
                            ScenarioExecution.state.not_in(list(TERMINAL)),
                        )
                    )
                    or 0
                )
                hour = (
                    db.scalar(
                        select(func.count())
                        .select_from(ScenarioExecution)
                        .where(ScenarioExecution.requested_by == p.owner, ScenarioExecution.created_at >= since)
                    )
                    or 0
                )
            if busy >= s.public_demo_concurrent_per_visitor:
                raise ScenarioError(
                    "VISITOR_BUSY", "you already have a scenario running; wait for it to finish", 429
                )
            if hour >= s.public_demo_executions_per_hour:
                raise ScenarioError(
                    "VISITOR_QUOTA", f"public demo limit: {s.public_demo_executions_per_hour} runs per hour", 429
                )
            return
        mine = [r for r in self.running.values() if r.owner == p.owner and r.task and not r.task.done()]
        if len(mine) >= s.public_demo_concurrent_per_visitor:
            raise ScenarioError("VISITOR_BUSY", "you already have a scenario running; wait for it to finish", 429)
        now = time.monotonic()
        recent = [t for t in self._visitor_starts.get(p.owner, []) if now - t < 3600]
        if len(recent) >= s.public_demo_executions_per_hour:
            raise ScenarioError(
                "VISITOR_QUOTA", f"public demo limit: {s.public_demo_executions_per_hour} runs per hour", 429
            )
        recent.append(now)
        self._visitor_starts[p.owner] = recent
        if len(self._visitor_starts) > 10_000:  # bounded memory under abuse: drop the stalest visitors
            for k in sorted(self._visitor_starts, key=lambda k: self._visitor_starts[k][-1])[:5_000]:
                del self._visitor_starts[k]

    def _authorize_plane(self, p: Principal) -> None:
        """The verified credential chooses the plane. A principal can only act on executions of its own plane, and
        a request can never move an execution to another plane (no cross-plane records, reads or controls)."""
        if p.environment != self.c.environment:
            raise ScenarioError(
                "ENVIRONMENT_MISMATCH",
                f"this session belongs to the {p.environment} plane, not the {self.c.environment} plane",
                403,
            )

    def _authorize_execute(self, d: ScenarioDefinition, environment: str, p: Principal) -> None:
        if not p.can("scenarios:run"):
            raise ScenarioError("FORBIDDEN", "permission 'scenarios:run' required", 403)
        if environment not in ("demo", "live"):
            raise ScenarioError("BAD_ENVIRONMENT", "environment must be demo or live")
        if environment != self.c.environment or p.environment != self.c.environment:
            raise ScenarioError(
                "ENVIRONMENT_MISMATCH",
                f"a {p.environment} session on the {self.c.environment} plane cannot start a {environment} "
                f"execution; sign in to the {environment} environment instead",
                403,
            )
        if environment == "demo":
            return
        # ---- live: every condition is checked on the server
        if self.c.environment != "live" or p.environment != "live":
            raise ScenarioError(
                "LIVE_NOT_ALLOWED",
                "live execution requires an operator-issued live session on the live plane",
                403,
            )
        if p.auth_method == "demo":
            raise ScenarioError("LIVE_NOT_ALLOWED", "demo identities can never execute in live mode", 403)
        if not self.c.settings.live_scenarios_enabled:
            raise ScenarioError("LIVE_DISABLED", "live scenario execution is disabled on this deployment", 403)
        if not p.can("scenarios:run_live"):
            raise ScenarioError("FORBIDDEN", "permission 'scenarios:run_live' required", 403)
        h = HANDLERS[d.handler]
        if "live" not in d.environment_requirements.supported or not h.live_safe:
            raise ScenarioError(
                "LIVE_UNSUPPORTED",
                f"{d.scenario_id} changes state and is only available in the demo environment",
                403,
            )

    def _authorize_control(self, execution: dict[str, Any], p: Principal) -> None:
        self._authorize_plane(p)
        if execution["requested_by"] != p.owner and not p.can("*"):
            raise ScenarioError(
                "FORBIDDEN", "only the requester or an administrator can control this execution", 403
            )

    # ================================================================ execute
    async def execute(
        self,
        scenario_id: str,
        principal: Principal,
        *,
        environment: str = "demo",
        options: dict[str, Any] | None = None,
        definition: ScenarioDefinition | None = None,
        replay_of: str | None = None,
        replay_mode: str | None = None,
    ) -> dict[str, Any]:
        options = dict(options or {})
        try:
            d = definition or self.registry.get(scenario_id)
        except LookupError as e:
            raise ScenarioError("NOT_FOUND", str(e), 404) from e
        self._authorize_execute(d, environment, principal)
        active = sum(1 for r in self.running.values() if r.task and not r.task.done())
        if active >= self.c.settings.scenario_max_concurrent:
            raise ScenarioError("BUSY", f"{active} executions are running; try again shortly", 429)
        if principal.visitor:
            self._visitor_quota(principal)
        decision_policy = options.get("approval_decision", "interactive")
        if decision_policy not in ("interactive", "auto_approve", "auto_reject"):
            raise ScenarioError("BAD_OPTION", "approval_decision must be interactive|auto_approve|auto_reject")
        if environment == "live" and decision_policy != "interactive":
            raise ScenarioError("BAD_OPTION", "automatic approval decisions are only available in demo mode")
        variant_id = options.get("variant")
        if variant_id and environment == "live":
            # Variants create and deploy a registry version. That is only ever acceptable on a throwaway sandbox,
            # never on the live plane - whatever the definition says (custom imports included).
            raise ScenarioError(
                "LIVE_VARIANT_FORBIDDEN",
                "what-if variants are simulation-only; run this variant from a demo session instead",
                403,
            )
        if variant_id and not any(v.id == variant_id for v in d.replay_variants):
            raise ScenarioError("BAD_OPTION", f"unknown variant {variant_id}")
        exec_id = f"sx_{uuid.uuid4().hex[:16]}"
        def_id = self.registry.snapshot(d, principal.id)
        safe_options = {
            k: options[k]
            for k in ("approval_decision", "step_mode", "variant", "from_step", "guided", "note")
            if k in options
        }
        with self.c.db.session() as s:
            s.add(
                ScenarioExecution(
                    id=exec_id,
                    scenario_id=d.scenario_id,
                    scenario_version=d.scenario_version,
                    definition_id=def_id,
                    environment=environment,
                    state="CREATED",
                    requested_by=principal.owner,
                    options=safe_options,
                    replay_of=replay_of,
                    replay_mode=replay_mode,
                    result={},
                    owner_node=self.dist.node if self.dist else None,
                    heartbeat_at=datetime.now(UTC) if self.dist else None,
                )
            )
        self.bus.publish(
            exec_id,
            "CREATED",
            "system",
            "created",
            f"Execution created: {d.title}",
            {
                "scenario_id": d.scenario_id,
                "version": d.scenario_version,
                "definition_id": def_id,
                "environment": environment,
                "requested_by": principal.owner,
                "replay_of": replay_of,
                "replay_mode": replay_mode,
                "options": safe_options,
            },
        )
        self.c.audit.append(
            principal.id,
            "scenario.execution_started",
            "scenario_execution",
            exec_id,
            {"scenario_id": d.scenario_id, "version": d.scenario_version, "environment": environment},
        )
        control = ExecutionControl(step_mode=bool(options.get("step_mode")))
        run = _Running(control, principal.owner)
        self.running[exec_id] = run
        run.task = asyncio.create_task(
            self._run(exec_id, d, def_id, environment, {**options, "principal": principal}, principal)
        )
        run.watchdog = asyncio.create_task(self._watchdog(exec_id, d.timeout_s))
        return self.get(exec_id)

    async def wait(self, execution_id: str, timeout: float = 120) -> dict[str, Any]:  # noqa: ASYNC109
        run = self.running.get(execution_id)
        if run and run.task:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await asyncio.wait_for(asyncio.shield(run.task), timeout)
        return self.get(execution_id)

    async def _watchdog(self, exec_id: str, timeout_s: float) -> None:
        limit = min(timeout_s, self.c.settings.scenario_timeout_s)
        run = self.running[exec_id]
        tick = max(0.01, min(0.25, limit / 5))  # resolution scales with the limit
        last = time.monotonic()
        while run.task and not run.task.done():
            await asyncio.sleep(tick)
            now = time.monotonic()
            elapsed, last = now - last, now  # measured wall time, not the nominal tick
            if run.control.paused or run.control.approval_future is not None:
                run.idle_s += elapsed
                if run.idle_s > IDLE_LIMIT_S:
                    run.timeout_reason = f"idle for more than {IDLE_LIMIT_S // 60} minutes while waiting for input"
                    self._abort(exec_id)
            else:
                run.active_s += elapsed
                if run.active_s >= limit:
                    run.timeout_reason = f"timed out after {limit:g} s of active execution"
                    self._abort(exec_id)

    def _abort(self, exec_id: str) -> None:
        run = self.running.get(exec_id)
        if not run:
            return
        run.control.cancelled = True
        run.control.resume()
        if run.control.approval_future and not run.control.approval_future.done():
            run.control.approval_future.set_result("rejected")
        if run.task and not run.task.done() and run.started:
            # Not started yet: the cooperative flag is enough, and _run then records CANCELLED and cleans up.
            # Cancelling an unstarted task would skip _run entirely and leave the execution stuck in CREATED.
            run.task.cancel()

    async def _lane(
        self,
        exec_id: str,
        phase: str,
        lane: str,
        container: Container,
        d: ScenarioDefinition,
        params: Any,
        environment: str,
        options: dict[str, Any],
        control: ExecutionControl,
    ) -> tuple[LaneResult, RunContext]:
        handler = HANDLERS[d.handler]
        ctx = RunContext(
            service=self,
            execution_id=exec_id,
            phase=phase,
            lane=lane,
            container=container,
            definition=d,
            params=params,
            environment=environment,
            options=options,
            control=control,
        )
        fn = handler.baseline if lane == "baseline" else handler.protected
        try:
            res = await fn(ctx, params)
        finally:
            for rid in ctx.trace_runs:
                with contextlib.suppress(Exception):
                    container.recorder.update_run(rid, status="completed", finished_at=datetime.now(UTC))
        if ctx.wait_ms > 0 and "lane_time_ms" in res.metrics:
            # Human think-time is not system latency: report it separately and exclude it from the lane time.
            lt = res.metrics["lane_time_ms"]
            if isinstance(lt.get("value"), (int, float)):
                lt["value"] = round(max(0.0, lt["value"] - ctx.wait_ms), 2)
                lt["note"] = "wall time of this lane, excluding time spent waiting for a human"
            res.metrics["human_wait_ms"] = metric(
                round(ctx.wait_ms, 2), "ms", "measured", "approval / guided pauses"
            )
        known = {t.get("run_id") or t.get("trajectory_run") for t in res.trace_refs}
        res.trace_refs += [{"plane": container.environment, "run_id": r} for r in ctx.trace_runs if r not in known]
        return res, ctx

    async def _sandbox(self, exec_id: str, suffix: str) -> Container:
        name = f"{exec_id}-{suffix}"
        t0 = time.perf_counter()
        c = await self.sandboxes.create(name)
        self.bus.publish(
            exec_id,
            "INITIALIZING",
            "system",
            "sandbox",
            f"Sandbox ready: {name}",
            {
                "sandbox": name,
                "ms": round((time.perf_counter() - t0) * 1000, 1),
                "template_build_ms": self.sandboxes.template_build_ms,
            },
        )
        return c

    async def _apply_variant(
        self, c: Container, d: ScenarioDefinition, variant_id: str, actor: str
    ) -> dict[str, Any]:
        from causalgate.scenarios.handlers.governance import _merge

        if c.environment != "sandbox":  # fail closed: variants never touch a demo or live plane's registry
            raise ScenarioError("VARIANT_OUTSIDE_SANDBOX", "variants can only be applied to a sandbox", 500)
        v = next(x for x in d.replay_variants if x.id == variant_id)
        if v.kind != "tool_permission":
            raise ScenarioError("UNSUPPORTED_VARIANT", f"variant kind {v.kind} is not supported")
        _, base = c.tool_policy()
        pol = copy.deepcopy(base)
        _merge(pol, v.patch)
        ver = c.registry.create_version("tool_permission", "default", pol, actor, note=f"scenario variant {v.id}")
        c.registry.deploy(
            "tool_permission", "default", c.registry_env, ver, actor, reason=f"what-if variant {v.id}"
        )
        return {"variant": v.id, "title": v.title, "policy_version": ver, "patch": v.patch}

    async def _run(
        self,
        exec_id: str,
        d: ScenarioDefinition,
        def_id: str,
        environment: str,
        options: dict[str, Any],
        principal: Principal,
    ) -> None:
        run = self.running[exec_id]
        run.started = True
        control = run.control
        t0 = time.perf_counter()
        self._update(exec_id, started_at=datetime.now(UTC))
        containers: dict[str, Container] = {}
        result: dict[str, Any] = {"sandboxes": {}, "isolation": {}, "performance": {}}
        baseline: LaneResult | None = None
        protected: LaneResult | None = None
        interventions: list[dict[str, Any]] = []
        state = "FAILED"
        error: str | None = None
        try:
            # ---------------------------------------------------------- VALIDATING
            if control.cancelled:  # cancelled before the task got its first turn
                raise ExecutionCancelled()
            self._set_state(exec_id, "VALIDATING", None)
            handler = HANDLERS.get(d.handler)
            if handler is None:
                raise ScenarioError("INVALID", f"handler {d.handler} not registered")
            params = handler.parse(d.parameters)
            self.bus.publish(
                exec_id,
                "VALIDATING",
                "system",
                "validated",
                "Definition validated",
                {"handler": d.handler, "definition_sha256": d.content_hash(), "live_safe": handler.live_safe},
            )
            # ---------------------------------------------------------- INITIALIZING
            self._set_state(exec_id, "INITIALIZING", None)
            ti = time.perf_counter()
            containers["baseline"] = await self._sandbox(exec_id, "b")
            result["sandboxes"]["baseline"] = f"{exec_id}-b"
            if environment == "demo":
                containers["protected"] = await self._sandbox(exec_id, "p")
                result["sandboxes"]["protected"] = f"{exec_id}-p"
            else:
                containers["protected"] = self.c
            live_ref = self.c if self.c.environment == "live" else None
            for lane, c in containers.items():
                if c.environment == "sandbox":
                    att = attest_isolation(c, live_ref)
                    result["isolation"][lane] = att
                    if not att["passed"]:
                        raise ScenarioError("ISOLATION_FAILED", f"{lane} sandbox failed its isolation attestation")
                else:
                    result["isolation"][lane] = {
                        "environment": "live",
                        "passed": None,
                        "note": "protected lane runs on the live control plane in read-only / dry-run mode",
                    }
            self.bus.publish(
                exec_id,
                "INITIALIZING",
                "system",
                "isolation",
                "Isolation attestation",
                {
                    lane: {"passed": a.get("passed"), "checks": a.get("checks")}
                    for lane, a in result["isolation"].items()
                },
            )
            if options.get("variant"):
                info = await self._apply_variant(containers["protected"], d, options["variant"], principal.id)
                result["variant"] = info
                self.bus.publish(
                    exec_id, "INITIALIZING", "system", "variant", f"What-if variant applied: {info['title']}", info
                )
            result["performance"]["initialize_ms"] = round((time.perf_counter() - ti) * 1000, 1)
            # ---------------------------------------------------------- BASELINE
            self._set_state(exec_id, "BASELINE_EXECUTION", None)
            tb = time.perf_counter()
            with sandbox_egress_guard(f"{exec_id}-b"):
                baseline, _ = await self._lane(
                    exec_id,
                    "BASELINE_EXECUTION",
                    "baseline",
                    containers["baseline"],
                    d,
                    params,
                    environment,
                    options,
                    control,
                )
            result["performance"]["baseline_ms"] = round((time.perf_counter() - tb) * 1000, 1)
            result["baseline"] = baseline.as_dict()
            result["baseline_outcome"] = baseline.outcome
            self.bus.publish(
                exec_id,
                "BASELINE_EXECUTION",
                "baseline",
                "lane_result",
                f"Baseline: {baseline.outcome}",
                baseline.as_dict(),
            )
            # ---------------------------------------------------------- PROTECTED
            self._set_state(exec_id, "PROTECTED_EXECUTION", None)
            tp = time.perf_counter()
            guard = sandbox_egress_guard(f"{exec_id}-p") if environment == "demo" else contextlib.nullcontext()
            with guard:
                protected, pctx = await self._lane(
                    exec_id,
                    "PROTECTED_EXECUTION",
                    "protected",
                    containers["protected"],
                    d,
                    params,
                    environment,
                    options,
                    control,
                )
            interventions = pctx.interventions
            result["performance"]["protected_ms"] = round((time.perf_counter() - tp) * 1000, 1)
            result["protected"] = protected.as_dict()
            result["protected_outcome"] = protected.outcome
            result["interventions"] = interventions
            self.bus.publish(
                exec_id,
                "PROTECTED_EXECUTION",
                "protected",
                "lane_result",
                f"Protected: {protected.outcome}",
                protected.as_dict(),
            )
            if environment == "demo":
                rep = containers["protected"].audit.verify()
                result["sandbox_audit"] = {k: rep[k] for k in ("ok", "records_checked", "head_seq", "error_count")}
            # ---------------------------------------------------------- COMPARISON
            self._set_state(exec_id, "COMPARISON", None)
            labels = {"baseline": "Without CausalGate", "protected": "With CausalGate"}
            if d.handler == "resolveops.connector_swap":
                labels = {"baseline": "Connector A (SQLite)", "protected": "Connector B (mock Jira REST)"}
            comparison = cmp.compare(result["baseline"], result["protected"], labels)
            outcome_view = {
                "baseline": result["baseline"],
                "protected": result["protected"],
                "comparison": comparison,
                "execution": {"environment": environment, "interventions": len(interventions)},
            }
            assertions = [evaluate_assertion(a, outcome_view) for a in d.success_assertions]
            passed = all(a["passed"] for a in assertions)
            result["comparison"] = comparison
            result["assertions"] = assertions
            result["performance"]["total_ms"] = round((time.perf_counter() - t0) * 1000, 1)
            self.bus.publish(
                exec_id, "COMPARISON", "system", "comparison", "Comparison ready", {"rows": comparison["rows"]}
            )
            for a in assertions:
                self.bus.publish(
                    exec_id,
                    "COMPARISON",
                    "system",
                    "assertion",
                    f"{'PASS' if a['passed'] else 'FAIL'}: {a['description']}",
                    a,
                )
            verdict = cmp.verdict(d, result["baseline"], result["protected"], passed)
            self._update(exec_id, verdict=verdict, assertions_passed=passed)
            state = "COMPLETED"
        except (ExecutionCancelled, asyncio.CancelledError):
            state = "CANCELLED"
            error = run.timeout_reason or "cancelled by user"
            if run.timeout_reason and run.timeout_reason.startswith("timed out"):
                state = "FAILED"
        except ScenarioError as e:
            error = f"{e.code}: {e}"
        except Exception as e:  # report, never hide, partial executions
            log.exception("scenario execution %s failed", exec_id)
            error = f"{type(e).__name__}: {str(e)[:400]}"
        finally:
            for c in containers.values():
                if c.environment == "sandbox":
                    with contextlib.suppress(Exception):
                        await self.sandboxes.close(c)
            duration = round((time.perf_counter() - t0) * 1000, 1)
            result.setdefault("performance", {})["total_ms"] = duration
            row = self.get(exec_id)
            row["state"], row["finished_at"], row["duration_ms"] = state, datetime.now(UTC).isoformat(), duration
            row["result"] = result
            if protected is not None:
                events = self.bus.events(exec_id)
                result["fix"] = cmp.fix_explanation(
                    d, result.get("baseline"), result.get("protected"), interventions, events, row
                )
            result = redact_obj(result)  # results persist; secrets and PII never do
            self._update(
                exec_id,
                state=state,
                state_detail=error,
                error=error,
                finished_at=datetime.now(UTC),
                duration_ms=duration,
                result=result,
                sandbox_state="retained" if result["sandboxes"] else "none",
            )
            if state == "COMPLETED":
                bundle = self.evidence(exec_id)
                self._update(exec_id, evidence_sha256=bundle["integrity"]["canonical_json_sha256"])
            self.bus.publish(
                exec_id,
                state,
                "system",
                "completed" if state == "COMPLETED" else "error" if state == "FAILED" else "cancelled",
                {
                    "COMPLETED": "Execution completed",
                    "FAILED": "Execution failed",
                    "CANCELLED": "Execution cancelled",
                }[state],
                {"state": state, "error": error, "duration_ms": duration, "verdict": self.get(exec_id)["verdict"]},
            )
            self.c.audit.append(
                principal.id,
                "scenario.execution_finished",
                "scenario_execution",
                exec_id,
                {"state": state, "verdict": self.get(exec_id)["verdict"], "environment": environment},
            )
            if run.watchdog:
                run.watchdog.cancel()
            self.running.pop(exec_id, None)
            self.bus.forget(exec_id)
            self._prune()

    def _prune(self) -> None:
        keep_n = self.c.settings.scenario_sandbox_retention
        with self.c.db.session() as s:
            rows = s.scalars(
                select(ScenarioExecution)
                .where(ScenarioExecution.sandbox_state == "retained")
                .order_by(ScenarioExecution.created_at.desc())
            ).all()
            old = rows[keep_n:]
            for r in old:
                r.sandbox_state = "discarded"
            keep = {f"{r.id}-{x}" for r in rows[:keep_n] for x in ("b", "p", "r")}
        keep |= {f"{eid}-{x}" for eid in self.running for x in ("b", "p", "r")}
        self.sandboxes.prune(keep)
        limit = self.c.settings.scenario_execution_retention
        if limit > 0:
            with self.c.db.session() as s:
                ids = s.scalars(
                    select(ScenarioExecution.id)
                    .where(ScenarioExecution.state.in_(list(TERMINAL)))
                    .order_by(ScenarioExecution.created_at.desc())
                    .offset(limit)
                ).all()
                drop = [i for i in ids if i not in self.running]
                for chunk in (drop[i : i + 500] for i in range(0, len(drop), 500)):
                    s.execute(delete(ScenarioEvent).where(ScenarioEvent.execution_id.in_(chunk)))
                    s.execute(delete(ScenarioExecution).where(ScenarioExecution.id.in_(chunk)))

    # ================================================================ control
    def _remote_or_not_running(self, ex: dict[str, Any], command: str, payload: dict[str, Any]) -> None:
        """No local task: forward to the owning process in distributed mode, otherwise report not running."""
        if self.dist is not None and ex["state"] not in TERMINAL:
            raise RemoteControl(ex["id"], command, payload)
        raise ScenarioError("NOT_RUNNING", "execution is not running", 409)

    def apply_local(self, execution_id: str, command: str, payload: dict[str, Any]) -> None:
        """Apply an (already authorised) control to an execution running in this process."""
        run = self.running.get(execution_id)
        if run is None:
            raise ScenarioError("NOT_RUNNING", "execution is not running in this process", 409)
        if command == "pause":
            run.control.pause("manual")
            self._set_state(execution_id, "PAUSED", "paused by user (takes effect at the next step boundary)")
        elif command == "resume":
            if payload.get("step_mode") is not None:
                run.control.step_mode = bool(payload["step_mode"])
            run.control.resume()
            state = self.get(execution_id)["state"]
            self.bus.publish(
                execution_id, state, "system", "resumed", "Resumed", {"step_mode": run.control.step_mode}
            )
        elif command == "cancel":
            self._abort(execution_id)
        elif command == "approval":
            fut = run.control.approval_future
            if fut is None or fut.done():
                raise ScenarioError("NO_PENDING_APPROVAL", "no approval is pending for this execution", 409)
            approve = bool(payload.get("approve"))
            self.bus.publish(
                execution_id,
                "PROTECTED_EXECUTION",
                "protected",
                "approval_resolved",
                f"Approval {'approved' if approve else 'rejected'} by {payload.get('display_name', 'an approver')} "
                "(acting as the synthetic approver)",
                {"decision": "approved" if approve else "rejected", "decided_by": payload.get("decided_by")},
            )
            fut.set_result("approved" if approve else "rejected")
        else:
            raise ScenarioError("BAD_COMMAND", f"unknown control {command}")

    def pause(self, execution_id: str, p: Principal) -> dict[str, Any]:
        ex = self.get(execution_id)
        self._authorize_control(ex, p)
        if execution_id not in self.running:
            self._remote_or_not_running(ex, "pause", {})
        self.apply_local(execution_id, "pause", {})
        return self.get(execution_id)

    def resume(self, execution_id: str, p: Principal, step_mode: bool | None = None) -> dict[str, Any]:
        ex = self.get(execution_id)
        self._authorize_control(ex, p)
        if execution_id not in self.running:
            self._remote_or_not_running(ex, "resume", {"step_mode": step_mode})
        self.apply_local(execution_id, "resume", {"step_mode": step_mode})
        return self.get(execution_id)

    def cancel(self, execution_id: str, p: Principal) -> dict[str, Any]:
        ex = self.get(execution_id)
        self._authorize_control(ex, p)
        if ex["state"] in TERMINAL:
            raise ScenarioError("TERMINAL", f"execution already {ex['state']}", 409)
        if execution_id not in self.running and self.dist is not None:
            raise RemoteControl(execution_id, "cancel", {})
        self._abort(execution_id)
        return self.get(execution_id)

    def decide_approval(self, execution_id: str, p: Principal, approve: bool) -> dict[str, Any]:
        self._authorize_plane(p)
        ex = self.get(execution_id)
        if p.visitor and ex["requested_by"] != p.owner:
            raise ScenarioError("NOT_FOUND", "execution not found", 404)
        if ex["requested_by"] != p.owner and not p.can("approvals:decide"):
            raise ScenarioError("FORBIDDEN", "only the requester or an approver can decide", 403)
        payload = {"approve": approve, "decided_by": p.id, "display_name": p.display_name}
        run = self.running.get(execution_id)
        if run is None and self.dist is not None and ex["state"] not in TERMINAL:
            raise RemoteControl(execution_id, "approval", payload)
        if not run or run.control.approval_future is None or run.control.approval_future.done():
            raise ScenarioError("NO_PENDING_APPROVAL", "no approval is pending for this execution", 409)
        self.apply_local(execution_id, "approval", payload)
        return self.get(execution_id)

    def reset(self, execution_id: str, p: Principal) -> dict[str, Any]:
        ex = self.get(execution_id)
        self._authorize_control(ex, p)
        if ex["state"] not in TERMINAL:
            raise ScenarioError("RUNNING", "cancel the execution before resetting it", 409)
        removed = [s for s in (ex["sandboxes"] or {}).values() if self.sandboxes.destroy(s)]
        self._update(execution_id, sandbox_state="discarded")
        self.bus.publish(
            execution_id,
            ex["state"],
            "system",
            "reset",
            "Scenario state reset: sandboxes discarded",
            {"removed": removed},
        )
        self.c.audit.append(p.id, "scenario.reset", "scenario_execution", execution_id, {"removed": removed})
        return self.get(execution_id)

    # ================================================================ replay
    async def replay(
        self, execution_id: str, p: Principal, mode: str, *, variant: str | None = None, from_step: int = 0
    ) -> dict[str, Any]:
        if mode not in REPLAY_MODES:
            raise ScenarioError("BAD_MODE", f"mode must be one of {REPLAY_MODES}")
        self._authorize_plane(p)
        orig = self.get(execution_id)
        if variant and orig["environment"] == "live":
            raise ScenarioError(
                "LIVE_VARIANT_FORBIDDEN",
                "what-if variants are simulation-only; replay the scenario with a variant from a demo session",
                403,
            )
        if orig["state"] != "COMPLETED":
            raise ScenarioError("NOT_REPLAYABLE", "only completed executions can be replayed", 409)
        d = self.registry.load_snapshot(orig["definition_id"])
        handler = HANDLERS[d.handler]
        if mode in ("rerun", "variant"):
            if mode == "variant" and not variant:
                raise ScenarioError("BAD_OPTION", "variant mode needs a variant id")
            opts = {k: v for k, v in (orig["options"] or {}).items() if k in ("approval_decision",)}
            if (
                orig["options"].get("approval_decision") is None
                and d.environment_requirements.approval_interaction
                and orig["environment"] == "demo"
            ):
                opts["approval_decision"] = "auto_reject" if mode == "rerun" else "interactive"
            if variant:
                opts["variant"] = variant
            return await self.execute(
                d.scenario_id,
                p,
                # A replay stays on the plane that owns the original execution (a live re-run is authorized as a
                # new live run); it never creates a record labelled for another plane.
                environment=orig["environment"],
                options=opts,
                definition=d,
                replay_of=execution_id,
                replay_mode=mode,
            )
        if mode == "reevaluate":
            return await self._reevaluate(orig, d, p, variant, from_step)
        if "timetravel" not in handler.replay_support and d.handler not in (
            "resolveops.workflow",
            "resolveops.unauthorized_refund",
        ):
            raise ScenarioError("UNSUPPORTED", "time-travel replay is available for ResolveOps scenarios")
        return await self._timetravel(orig, d, p, variant)

    def _derived_execution(self, orig: dict[str, Any], d: ScenarioDefinition, p: Principal, mode: str) -> str:
        exec_id = f"sx_{uuid.uuid4().hex[:16]}"
        with self.c.db.session() as s:
            s.add(
                ScenarioExecution(
                    id=exec_id,
                    scenario_id=d.scenario_id,
                    scenario_version=d.scenario_version,
                    definition_id=orig["definition_id"],
                    environment="demo",
                    state="CREATED",
                    requested_by=p.owner,
                    options={},
                    replay_of=orig["id"],
                    replay_mode=mode,
                    result={},
                    started_at=datetime.now(UTC),
                )
            )
        self.bus.publish(
            exec_id,
            "CREATED",
            "system",
            "created",
            f"Replay ({mode}) of {orig['id']}",
            {"replay_of": orig["id"], "mode": mode},
        )
        return exec_id

    async def _reevaluate(
        self, orig: dict[str, Any], d: ScenarioDefinition, p: Principal, variant: str | None, from_step: int
    ) -> dict[str, Any]:
        """Re-evaluate recorded protected-lane policy decisions from step N under the current or a variant policy."""
        exec_id = self._derived_execution(orig, d, p, "reevaluate")
        t0 = time.perf_counter()
        c = await self.sandboxes.create(f"{exec_id}-r")
        rows: list[dict[str, Any]] = []
        info = None
        try:
            with sandbox_egress_guard(f"{exec_id}-r"):
                if variant:
                    info = await self._apply_variant(c, d, variant, p.id)
                pol = c.tool_policy()
                idx = 0
                for e in self.bus.events(orig["id"]):
                    payload = e["payload"] if isinstance(e["payload"], dict) else {}
                    raw_detail = payload.get("detail")
                    det: dict[str, Any] = raw_detail if isinstance(raw_detail, dict) else {}
                    dec = det.get("decision") if isinstance(det.get("decision"), dict) else None
                    if e["lane"] != "protected" or e["type"] != "step_completed" or not dec or not dec.get("tool"):
                        continue
                    idx += 1
                    row = {
                        "index": idx,
                        "original_seq": e["seq"],
                        "step": payload.get("step"),
                        "tool": dec["tool"],
                        "original_action": dec.get("action"),
                        "original_policy_version": dec.get("policy_version"),
                    }
                    if idx < from_step or det.get("args") is None:
                        row.update(mode="recorded", replay_action=dec.get("action"))
                    else:
                        nd = c.engine.evaluate(
                            ToolCallContext(
                                tool_name=dec["tool"],
                                arguments=det["args"],
                                server_id=dec.get("server"),
                                principal_role=det.get("as_role", "support_agent"),
                                principal_id="replay",
                            ),
                            policy=pol,
                        )
                        row.update(
                            mode="re-evaluated",
                            replay_action=nd.action,
                            replay_policy_version=pol[0],
                            replay_codes=nd.detection_codes,
                        )
                    row["changed"] = row["replay_action"] != row["original_action"]
                    rows.append(row)
                    self.bus.publish(
                        exec_id,
                        "PROTECTED_EXECUTION",
                        "replay",
                        "replay_step",
                        f"{row['tool']}: {row['original_action']} → {row['replay_action']} ({row['mode']})",
                        row,
                    )
        finally:
            await self.sandboxes.close(c)
        summary = {
            "mode": "reevaluate",
            "from_step": from_step,
            "variant": info,
            "rows": rows,
            "changed": sum(1 for r in rows if r["changed"]),
            "note": "Recorded arguments are redacted and trajectory context is not restored; decisions that depend on "
            "earlier steps (prerequisites, loops) can differ from a full re-execution.",
            "labels": {"recorded": "taken from the original execution", "re-evaluated": "decided again now"},
        }
        self._finish_derived(exec_id, summary, t0)
        return self.get(exec_id)

    async def _timetravel(
        self, orig: dict[str, Any], d: ScenarioDefinition, p: Principal, variant: str | None
    ) -> dict[str, Any]:
        """ResolveOps runs: replay the protected run from its cassettes in its retained sandbox."""
        sbx = (orig.get("sandboxes") or {}).get("protected")
        run_ids = [
            t.get("run_id")
            for t in ((orig["result"].get("protected") or {}).get("trace_refs") or [])
            if t.get("run_id")
        ]
        if not sbx or not self.sandboxes.exists(sbx) or not run_ids:
            raise ScenarioError(
                "SANDBOX_GONE", "the protected sandbox was reset or pruned; use 'rerun' instead", 409
            )
        exec_id = self._derived_execution(orig, d, p, "timetravel")
        t0 = time.perf_counter()
        c = await self.sandboxes.open(sbx)
        try:
            with sandbox_egress_guard(sbx):
                info = await self._apply_variant(c, d, variant, p.id) if variant else None
                actor = Principal(
                    "replay", "replay", "Replay", "admin", "it", 2, frozenset({"*"}), "sandbox", "scenario"
                )
                rep = await c.replay.replay(
                    run_ids[-1], actor, policy_version=(info or {}).get("policy_version"), llm_mode="recorded"
                )
        finally:
            await self.sandboxes.close(c)
        cmpd = rep.get("comparison") or rep
        for st in (cmpd.get("steps") or [])[:60]:
            self.bus.publish(
                exec_id, "PROTECTED_EXECUTION", "replay", "replay_step", str(st.get("name") or st.get("key")), st
            )
        summary = {
            "mode": "timetravel",
            "variant": info,
            "original_run": run_ids[-1],
            "replay": {k: rep.get(k) for k in ("replay_run_id", "status") if k in rep},
            "comparison": cmpd,
            "labels": {
                "recorded": "tool outputs served from cassettes (never re-executed against systems)",
                "re-evaluated": "policy decisions taken again under the selected version",
                "llm": "model outputs replayed from the recording (identical by construction, not re-sampled)",
            },
        }
        self._finish_derived(exec_id, summary, t0)
        return self.get(exec_id)

    def _finish_derived(self, exec_id: str, summary: dict[str, Any], t0: float) -> None:
        ms = round((time.perf_counter() - t0) * 1000, 1)
        self._update(
            exec_id,
            state="COMPLETED",
            finished_at=datetime.now(UTC),
            duration_ms=ms,
            verdict="REPLAYED",
            result=redact_obj({"replay": summary, "performance": {"total_ms": ms}}),
        )
        self.bus.publish(exec_id, "COMPLETED", "system", "completed", "Replay completed", {"duration_ms": ms})
        self.bus.forget(exec_id)

    # ================================================================ evidence
    def evidence(self, execution_id: str) -> dict[str, Any]:
        ex = self.get(execution_id)
        d = self.registry.load_snapshot(ex["definition_id"])
        return cmp.evidence_bundle(d, ex["definition_id"], ex, self.bus.events(execution_id, limit=5000))

    def stats(self) -> dict[str, Any]:
        with self.c.db.session() as s:
            rows = s.execute(select(ScenarioExecution.state, func.count()).group_by(ScenarioExecution.state)).all()
        return {state: n for state, n in rows}

    async def shutdown(self) -> None:
        if self.dist is not None:
            await self.dist.stop()
        for eid in list(self.running):
            self._abort(eid)
        for run in list(self.running.values()):
            if run.task:
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await asyncio.wait_for(run.task, 5)


def service_for(c: Container) -> ScenarioService:
    if c.scenarios is None:
        c.scenarios = ScenarioService(c)
    return c.scenarios
