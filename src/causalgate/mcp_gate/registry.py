"""MCP server registry: tool-definition pinning, drift detection and quarantine.

Pins are trust-on-approval: an operator registers a server, every tool definition is scanned for poisoning, and
clean definitions are pinned by canonical SHA-256 fingerprint. Any later change (modified description/schema/
annotations, new tool) that was not re-approved quarantines the whole server: all of its tools are blocked until an
operator reviews the diff and re-pins. Clients connected through the CausalGate MCP gateway only ever see *pinned*
definitions, never live upstream text.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import select

from causalgate.db.models import DriftEvent, McpServer, ToolPin
from causalgate.mcp_gate.detectors import detect_tool_poisoning
from causalgate.mcp_gate.engine import IntegrityStatus
from causalgate.mcp_gate.fingerprint import fingerprint, fingerprint_v1, normalize_tool, tool_diff

if TYPE_CHECKING:
    from causalgate.container import Container

log = logging.getLogger(__name__)


class McpRegistry:
    def __init__(self, container: Container):
        self.c = container
        self._lock = threading.Lock()
        self._status: dict[str, str] = {}
        self._pins: dict[str, dict[str, dict[str, Any]]] = {}  # server -> tool -> {fp, schema, status}
        self._live: dict[str, dict[str, str]] = {}  # server -> tool -> live fp
        self._last_sync: dict[str, float] = {}
        self._sync_locks: dict[str, asyncio.Lock] = {}
        self.protocol_versions: dict[str, str] = {}

    # ------------------------------------------------------------------ cache
    def migrate_fingerprints(self) -> dict[str, int]:
        """Re-key pins stored by an older fingerprint algorithm. A pin is upgraded only if its stored fingerprint
        equals the *old* algorithm applied to its stored definition, which proves the row is internally consistent;
        a pin that matches neither algorithm is left as is (it will be reported as drift, never silently fixed)."""
        stats = {"current": 0, "migrated": 0, "inconsistent": 0}
        with self.c.db.session() as s:
            for p in s.scalars(select(ToolPin)):
                new = fingerprint(p.definition)
                if p.fingerprint == new:
                    stats["current"] += 1
                elif p.fingerprint == fingerprint_v1(p.definition):
                    p.fingerprint = new
                    stats["migrated"] += 1
                else:
                    stats["inconsistent"] += 1
        if stats["migrated"] or stats["inconsistent"]:
            log.warning("tool pin fingerprints: %s", stats)
            if stats["migrated"]:
                self.c.audit.append("system", "mcp.fingerprint_migrated", "tool_pins", "v2", stats)
        return stats

    def load(self) -> None:
        self.migrate_fingerprints()
        with self.c.db.session() as s:
            servers = s.scalars(select(McpServer)).all()
            pins = s.scalars(select(ToolPin)).all()
        with self._lock:
            self._status = {sv.id: sv.status for sv in servers}
            self._pins = {}
            for p in pins:
                self._pins.setdefault(p.server_id, {})[p.tool_name] = {
                    "fp": p.fingerprint,
                    "schema": p.definition.get("inputSchema"),
                    "status": p.status,
                    "definition": p.definition,
                }

    # ------------------------------------------------------------------ integrity (hot path, in-memory)
    def integrity(self, server_id: str | None, tool: str) -> IntegrityStatus:
        if server_id is None:
            return IntegrityStatus(ok=True)
        status = self._status.get(server_id)
        if status is None:
            return IntegrityStatus(False, "MCP_SERVER_UNKNOWN", f"server '{server_id}' is not registered")
        if status == "quarantined":
            return IntegrityStatus(
                False,
                "MCP_SERVER_QUARANTINED",
                f"server '{server_id}' is quarantined after an unauthorized tool-definition change",
            )
        pin = self._pins.get(server_id, {}).get(tool)
        if pin is None:
            return IntegrityStatus(
                False, "TOOL_NOT_PINNED", f"'{tool}' has no approved definition on '{server_id}'"
            )
        if pin["status"] == "rejected":
            return IntegrityStatus(
                False, "TOOL_POISONING_REJECTED", f"'{tool}' definition was rejected at registration"
            )
        if pin["status"] != "pinned":
            return IntegrityStatus(False, "TOOL_NOT_PINNED", f"'{tool}' pin status is {pin['status']}")
        live_fp = self._live.get(server_id, {}).get(tool)
        if live_fp is not None and live_fp != pin["fp"]:
            return IntegrityStatus(
                False, "TOOL_DEFINITION_CHANGED", f"live fingerprint {live_fp[:12]} != pinned {pin['fp'][:12]}"
            )
        return IntegrityStatus(ok=True, input_schema=pin["schema"], fingerprint=pin["fp"])

    def pinned_tools(self, server_id: str) -> dict[str, dict[str, Any]]:
        return {k: v for k, v in self._pins.get(server_id, {}).items() if v["status"] == "pinned"}

    def status(self, server_id: str) -> str | None:
        return self._status.get(server_id)

    # ------------------------------------------------------------------ registration
    async def register(self, server_id: str, name: str, actor: str) -> dict[str, Any]:
        transport, target = self.c.upstreams.describe(server_id)
        tools, proto = await self.c.upstreams.list_tools(server_id)
        self.protocol_versions[server_id] = proto
        report = []
        with self.c.db.session() as s:
            sv = s.get(McpServer, server_id)
            if sv is None:
                sv = McpServer(id=server_id, name=name, transport=transport, target=target, status="active")
                s.add(sv)
            else:
                sv.status, sv.quarantine_reason, sv.quarantined_at = "active", None, None
            for old in s.scalars(select(ToolPin).where(ToolPin.server_id == server_id)).all():
                s.delete(old)
            s.flush()
            for td in tools:
                norm = normalize_tool(td)
                findings = detect_tool_poisoning(norm)
                status = "rejected" if findings else "pinned"
                s.add(
                    ToolPin(
                        server_id=server_id,
                        tool_name=norm["name"],
                        fingerprint=fingerprint(norm),
                        definition=norm,
                        status=status,
                        pinned_by=actor,
                        rejection_reason="; ".join(f.code for f in findings) or None,
                    )
                )
                report.append(
                    {
                        "tool": norm["name"],
                        "fingerprint": fingerprint(norm),
                        "status": status,
                        "findings": [f.as_dict() for f in findings],
                    }
                )
            sv.last_synced_at = datetime.now(UTC)
        self.load()
        with self._lock:
            self._live[server_id] = {r["tool"]: r["fingerprint"] for r in report}
            self._last_sync[server_id] = time.monotonic()
        self.c.audit.append(
            actor,
            "mcp.server_registered",
            "mcp_server",
            server_id,
            {
                "tools": [{k: v for k, v in r.items() if k != "findings"} for r in report],
                "protocol_version": proto,
            },
        )
        for r in report:
            if r["status"] == "rejected":
                self.c.events.submit(
                    source="mcp_registry",
                    tool_name=r["tool"],
                    decision="BLOCK",
                    reasons=r["findings"],
                    principal=actor,
                )
        return {"server_id": server_id, "protocol_version": proto, "tools": report}

    # ------------------------------------------------------------------ drift detection
    async def sync(self, server_id: str, actor: str = "system") -> dict[str, Any]:
        lock = self._sync_locks.setdefault(server_id, asyncio.Lock())
        async with lock:
            tools, proto = await self.c.upstreams.list_tools(server_id)
            self.protocol_versions[server_id] = proto
            live = {normalize_tool(td)["name"]: normalize_tool(td) for td in tools}
            live_fps = {n: fingerprint(d) for n, d in live.items()}
            with self._lock:
                self._live[server_id] = live_fps
                self._last_sync[server_id] = time.monotonic()
            pins = self._pins.get(server_id, {})
            events: list[dict[str, Any]] = []
            for n, d in live.items():
                pin = pins.get(n)
                if pin is None:
                    events.append(
                        {
                            "tool": n,
                            "change_type": "added",
                            "old": None,
                            "new": live_fps[n],
                            "diff": [{"path": "$", "change": "added", "new": d.get("description", "")[:300]}],
                            "poisoning": [f.as_dict() for f in detect_tool_poisoning(d)],
                        }
                    )
                elif pin["fp"] != live_fps[n]:
                    events.append(
                        {
                            "tool": n,
                            "change_type": "modified",
                            "old": pin["fp"],
                            "new": live_fps[n],
                            "diff": tool_diff(pin["definition"], d),
                            "poisoning": [f.as_dict() for f in detect_tool_poisoning(d)],
                        }
                    )
            for n, pin in pins.items():
                if n not in live and pin["status"] == "pinned":
                    events.append(
                        {
                            "tool": n,
                            "change_type": "removed",
                            "old": pin["fp"],
                            "new": None,
                            "diff": [{"path": "$", "change": "removed"}],
                            "poisoning": [],
                        }
                    )
            quarantine = any(e["change_type"] in ("added", "modified") for e in events)
            already = self._status.get(server_id) == "quarantined"
            new_events = []
            if events:
                with self.c.db.session() as s:
                    sv = s.get(McpServer, server_id)
                    known = {
                        (e.tool_name, e.new_fingerprint)
                        for e in s.scalars(
                            select(DriftEvent).where(
                                DriftEvent.server_id == server_id, DriftEvent.resolved_at.is_(None)
                            )
                        ).all()
                    }
                    for e in events:
                        if (e["tool"], e["new"]) in known:
                            continue
                        action = "quarantine" if e["change_type"] in ("added", "modified") else "tool_disabled"
                        s.add(
                            DriftEvent(
                                server_id=server_id,
                                tool_name=e["tool"],
                                change_type=e["change_type"],
                                old_fingerprint=e["old"],
                                new_fingerprint=e["new"],
                                diff={"changes": e["diff"], "poisoning": e["poisoning"]},
                                action=action,
                            )
                        )
                        new_events.append(e)
                    if sv is not None:
                        sv.last_synced_at = datetime.now(UTC)
                        if quarantine and sv.status != "quarantined":
                            sv.status = "quarantined"
                            sv.quarantined_at = datetime.now(UTC)
                            sv.quarantine_reason = "; ".join(f"{e['change_type']}:{e['tool']}" for e in events)
                    for e in events:
                        if e["change_type"] == "removed":
                            pin_row = s.scalar(
                                select(ToolPin).where(
                                    ToolPin.server_id == server_id, ToolPin.tool_name == e["tool"]
                                )
                            )
                            if pin_row is not None:
                                pin_row.status = "removed"
                self.load()
            if new_events:
                self.c.audit.append(
                    actor,
                    "mcp.drift_detected",
                    "mcp_server",
                    server_id,
                    {
                        "events": [{k: e[k] for k in ("tool", "change_type", "old", "new")} for e in new_events],
                        "quarantined": quarantine,
                    },
                )
                for e in new_events:
                    self.c.events.submit(
                        source="mcp_drift",
                        tool_name=e["tool"],
                        decision="QUARANTINE" if e["change_type"] != "removed" else "TOOL_DISABLED",
                        reasons=[
                            {
                                "code": f"TOOL_DEFINITION_{e['change_type'].upper()}",
                                "detail": f"{e['old'] and e['old'][:12]} -> {e['new'] and e['new'][:12]}",
                            }
                        ],
                        principal=actor,
                    )
            return {
                "server_id": server_id,
                "protocol_version": proto,
                "events": events,
                "quarantined": quarantine or already,
                "status": self._status.get(server_id),
            }

    async def ensure_fresh(self, server_id: str, max_age_s: float = 5.0) -> None:
        if not self.c.upstreams.has(server_id):
            return
        last = self._last_sync.get(server_id)
        if last is None or time.monotonic() - last > max_age_s:
            await self.sync(server_id)

    async def approve_current(self, server_id: str, actor: str, note: str = "") -> dict[str, Any]:
        """Operator reviewed the drift: re-pin current definitions (poisoned ones stay rejected) and lift quarantine."""
        sv_name = self.c.upstreams.describe(server_id)[1]
        with self.c.db.session() as s:
            sv = s.get(McpServer, server_id)
            name = sv.name if sv else sv_name
            for e in s.scalars(
                select(DriftEvent).where(DriftEvent.server_id == server_id, DriftEvent.resolved_at.is_(None))
            ).all():
                e.resolved_by, e.resolved_at = actor, datetime.now(UTC)
        result = await self.register(server_id, name, actor)
        self.c.audit.append(actor, "mcp.drift_approved", "mcp_server", server_id, {"note": note})
        return result

    # ------------------------------------------------------------------ reporting
    def list_servers(self) -> list[dict[str, Any]]:
        with self.c.db.session() as s:
            servers = s.scalars(select(McpServer)).all()
            pins = s.scalars(select(ToolPin)).all()
            open_drift = s.scalars(select(DriftEvent).where(DriftEvent.resolved_at.is_(None))).all()
        out = []
        for sv in servers:
            sp = [p for p in pins if p.server_id == sv.id]
            out.append(
                {
                    "id": sv.id,
                    "name": sv.name,
                    "transport": sv.transport,
                    "target": sv.target,
                    "status": sv.status,
                    "quarantine_reason": sv.quarantine_reason,
                    "quarantined_at": sv.quarantined_at.isoformat() if sv.quarantined_at else None,
                    "last_synced_at": sv.last_synced_at.isoformat() if sv.last_synced_at else None,
                    "protocol_version": self.protocol_versions.get(sv.id),
                    "open_drift_events": sum(1 for d in open_drift if d.server_id == sv.id),
                    "tools": [
                        {
                            "name": p.tool_name,
                            "fingerprint": p.fingerprint,
                            "status": p.status,
                            "rejection_reason": p.rejection_reason,
                            "live_fingerprint": self._live.get(sv.id, {}).get(p.tool_name),
                            "description": p.definition.get("description"),
                            "input_schema": p.definition.get("inputSchema"),
                        }
                        for p in sp
                    ],
                }
            )
        return out

    def drift_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.c.db.session() as s:
            rows = s.scalars(select(DriftEvent).order_by(DriftEvent.id.desc()).limit(limit)).all()
            return [
                {
                    "id": r.id,
                    "ts": r.ts.isoformat(),
                    "server_id": r.server_id,
                    "tool": r.tool_name,
                    "change_type": r.change_type,
                    "old_fingerprint": r.old_fingerprint,
                    "new_fingerprint": r.new_fingerprint,
                    "diff": r.diff,
                    "action": r.action,
                    "resolved_by": r.resolved_by,
                    "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
                }
                for r in rows
            ]
