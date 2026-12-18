"""Multi-process scenario control (``CG_DISTRIBUTED_CONTROL=true``).

A scenario execution runs inside the API process that started it (its asyncio task, pause/step state and pending
approval live there). With several API processes behind a load balancer, a control request (pause, resume, cancel,
approve) or an SSE subscription can reach a different process. This module makes that work:

* **commands** - a process that receives a control for an execution it does not own writes a ``scenario_controls``
  row and notifies the others; the owner applies it at once (Redis pub/sub) or within 0.5 s (database polling
  fallback), marks it processed, and the caller sees the result. All events of an execution are still published by
  its owner, so per-execution sequence numbers stay single-writer;
* **events** - every published event is announced on Redis so SSE streams in other processes wake immediately
  (polling fallback: at most 1 s late);
* **liveness** - owners heartbeat their running executions every 5 s; a command for an execution whose owner has
  been silent for 30 s marks it FAILED ("owner process lost") instead of waiting forever;
* **quotas** - public-demo visitor limits are counted in the shared database, not per process.

Requirements (checked at startup): every enabled plane on PostgreSQL (``CG_DATABASE_URL``, ``CG_DEMO_DATABASE_URL``)
and the same keys in every process. Redis (``CG_CONTROL_REDIS_URL`` or ``CG_REDIS_URL``) is recommended, not
required. MCP Streamable-HTTP sessions are per process: route them with session affinity (docs/DEPLOYMENT.md).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import os
import secrets
import socket
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import select, update

from causalgate.db.models import ScenarioControl, ScenarioExecution

if TYPE_CHECKING:
    from causalgate.scenarios.service import ScenarioService

log = logging.getLogger(__name__)
NODE_ID = f"{socket.gethostname()[:32]}-{os.getpid()}-{secrets.token_hex(2)}"
HEARTBEAT_S = 5.0
OWNER_LOST_S = 30.0
FORWARD_WAIT_S = 3.0


class DistributedControl:
    def __init__(self, svc: ScenarioService):
        self.svc = svc
        c = svc.c
        self.node = NODE_ID
        ns = hashlib.sha256(c.settings.resolved_database_url.encode()).hexdigest()[:10]
        self.channel_events = f"cg:{ns}:{c.environment}:events"
        self.channel_controls = f"cg:{ns}:{c.environment}:controls"
        self.redis_url = c.settings.control_redis_url or c.settings.redis_url
        self._pub: Any = None
        self._tasks: list[asyncio.Task[Any]] = []
        self._wake = asyncio.Event()
        self.applied = 0
        self.redis_ok = False

    # ------------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        if self.redis_url:
            try:
                import redis

                self._pub = redis.Redis.from_url(self.redis_url, socket_timeout=1.0, socket_connect_timeout=1.0)
                self._pub.ping()
                self.redis_ok = True
                self._tasks.append(asyncio.create_task(self._subscribe()))
            except Exception:  # degrade to database polling, never fail closed on a notification channel
                log.warning("distributed control: Redis unavailable, using database polling", exc_info=True)
                self._pub = None
        self._tasks.append(asyncio.create_task(self._consume_loop()))
        self._tasks.append(asyncio.create_task(self._heartbeat_loop()))

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await t
        self._tasks.clear()

    def status(self) -> dict[str, Any]:
        return {"node": self.node, "redis": self.redis_ok, "commands_applied": self.applied}

    # ------------------------------------------------------------------ notification
    def _publish(self, channel: str, message: str) -> None:
        if self._pub is None:
            return
        try:
            self._pub.publish(channel, message)
        except Exception:  # pragma: no cover - polling fallback still delivers
            log.debug("redis publish failed", exc_info=True)

    def announce_event(self, execution_id: str) -> None:
        self._publish(self.channel_events, execution_id)

    @property
    def poll_interval(self) -> float:
        return 15.0 if self.redis_ok else 1.0

    async def _subscribe(self) -> None:
        import redis.asyncio as aredis

        while True:
            try:
                client = aredis.Redis.from_url(str(self.redis_url))
                pubsub = client.pubsub()
                await pubsub.subscribe(self.channel_events, self.channel_controls)
                async for msg in pubsub.listen():
                    if msg.get("type") != "message":
                        continue
                    channel = msg["channel"].decode() if isinstance(msg["channel"], bytes) else msg["channel"]
                    data = msg["data"].decode() if isinstance(msg["data"], bytes) else str(msg["data"])
                    if channel == self.channel_controls:
                        self._wake.set()
                    else:
                        sig = self.svc.bus._signals.pop(data, None)
                        if sig is not None:
                            sig.set()
            except asyncio.CancelledError:
                raise
            except Exception:
                self.redis_ok = False
                log.warning("redis subscription lost; retrying in 2 s (database polling meanwhile)", exc_info=True)
                await asyncio.sleep(2.0)
                self.redis_ok = self._pub is not None

    # ------------------------------------------------------------------ commands
    async def forward(
        self, execution_id: str, command: str, payload: dict[str, Any], issued_by: str
    ) -> dict[str, Any]:
        """Queue a control for the owning process and wait briefly for it to be applied."""
        with self.svc.c.db.session() as s:
            row = ScenarioControl(execution_id=execution_id, command=command, payload=payload, issued_by=issued_by)
            s.add(row)
            s.flush()
            cid = row.id
        self._publish(self.channel_controls, execution_id)
        deadline = asyncio.get_running_loop().time() + FORWARD_WAIT_S
        while asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.05)
            with self.svc.c.db.session() as s:
                done = s.scalar(select(ScenarioControl.processed_at).where(ScenarioControl.id == cid))
            if done is not None:
                return {"applied": True, "by_node": "owner", "command_id": cid}
        with self.svc.c.db.session() as s:
            ex = s.get(ScenarioExecution, execution_id)
            hb = ex.heartbeat_at if ex is not None else None
        if hb is None or datetime.now(UTC) - hb > timedelta(seconds=OWNER_LOST_S):
            self._mark_lost(execution_id, cid)
            return {"applied": False, "owner_lost": True, "command_id": cid}
        return {"applied": False, "queued": True, "command_id": cid}

    def _mark_lost(self, execution_id: str, command_id: int) -> None:
        from causalgate.scenarios.service import TERMINAL

        now = datetime.now(UTC)
        with self.svc.c.db.session() as s:
            ex = s.get(ScenarioExecution, execution_id)
            if ex is not None and ex.state not in TERMINAL:
                ex.state, ex.error, ex.finished_at = "FAILED", "owning API process lost (no heartbeat)", now
            s.execute(update(ScenarioControl).where(ScenarioControl.id == command_id).values(processed_at=now))
        self.svc.bus.publish(execution_id, "FAILED", "system", "state", "State: FAILED",
                             {"state": "FAILED", "detail": "owning API process lost (no heartbeat)"})  # fmt: skip

    async def _consume_loop(self) -> None:
        while True:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), 0.5)
            self._wake.clear()
            try:
                self.consume_once()
            except Exception:  # pragma: no cover
                log.exception("distributed control: applying commands failed")

    def consume_once(self) -> int:
        local = list(self.svc.running)
        if not local:
            return 0
        with self.svc.c.db.session() as s:
            rows = list(
                s.scalars(
                    select(ScenarioControl)
                    .where(ScenarioControl.processed_at.is_(None), ScenarioControl.execution_id.in_(local))
                    .order_by(ScenarioControl.id)
                )
            )
            cmds = [(r.id, r.execution_id, r.command, dict(r.payload or {})) for r in rows]
        n = 0
        for cid, eid, command, payload in cmds:
            try:
                self.svc.apply_local(eid, command, payload)
            except Exception as exc:  # a stale command (e.g. approval already decided) is recorded, not retried
                log.info("control %s for %s not applicable: %s", command, eid, exc)
            with self.svc.c.db.session() as s:
                s.execute(
                    update(ScenarioControl).where(ScenarioControl.id == cid).values(processed_at=datetime.now(UTC))
                )
            n += 1
        self.applied += n
        return n

    async def _heartbeat_loop(self) -> None:
        while True:
            try:
                ids = list(self.svc.running)
                if ids:
                    with self.svc.c.db.session() as s:
                        s.execute(
                            update(ScenarioExecution)
                            .where(ScenarioExecution.id.in_(ids))
                            .values(heartbeat_at=datetime.now(UTC), owner_node=self.node)
                        )
            except Exception:  # pragma: no cover
                log.exception("distributed control: heartbeat failed")
            await asyncio.sleep(HEARTBEAT_S)
