"""Application container: wires every plane together. One instance per process (tests create their own)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any

from sqlalchemy import select

from causalgate.agent.approvals import ApprovalService
from causalgate.agent.executor import SecureToolExecutor
from causalgate.agent.trajectory import TrajectoryStore
from causalgate.assurance.service import AssuranceService
from causalgate.attacklab.lab import AttackLab
from causalgate.auth import Principal, TokenService
from causalgate.config import Settings
from causalgate.db import Database
from causalgate.db.models import AuditRecord, McpServer, VirtualKey
from causalgate.gateway.service import GatewayService, KeyInfo
from causalgate.governance.anchors import AnchorExporter
from causalgate.governance.audit import AuditLog
from causalgate.governance.proposals import GovernanceService
from causalgate.governance.registry import RegistryService
from causalgate.mcp_gate.demo_servers import MutableToolServer, build_partner_analytics, build_web_tools
from causalgate.mcp_gate.engine import SecurityEngine
from causalgate.mcp_gate.registry import McpRegistry
from causalgate.mcp_gate.upstream import UpstreamManager
from causalgate.observability.metrics import EventWriter, Metrics
from causalgate.oidc import OidcClient
from causalgate.rag.embeddings import build_embedder
from causalgate.rag.service import RagService
from causalgate.recorder.replay import ReplayService
from causalgate.recorder.traces import TraceRecorder
from causalgate.resolveops.connectors.base import TicketConnector
from causalgate.resolveops.connectors.sqlite_helpdesk import SQLiteHelpdeskConnector
from causalgate.resolveops.mcp_server import build_resolveops_server
from causalgate.resolveops.mock_jira import MockJiraConnector, build_mock_jira_app
from causalgate.resolveops.workflow import ResolveOpsService
from causalgate.security.keys import load_keyring
from causalgate.sessions import SessionRegistry

log = logging.getLogger(__name__)
for _noisy in ("httpx", "httpx2", "mcp", "mcp.server", "mcp.client"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)

MOCK_JIRA_TOKEN = "mock-jira-local-token"

# Virtual-key prefixes per environment. Keys are routed by prefix and every gateway rejects foreign prefixes, so a
# demo or sandbox key can never authenticate against the live control plane.
KEY_PREFIXES = {"live": "cgk_", "demo": "cgk_demo_", "sandbox": "cgk_sbx_"}


class Container:
    def __init__(self, settings: Settings, environment: str = "live"):
        if environment not in KEY_PREFIXES:
            raise ValueError(f"unknown environment {environment}")
        self.settings = settings
        self.environment = environment
        self.key_prefix = KEY_PREFIXES[environment]
        settings.ensure_dirs()
        self.db = Database(settings.resolved_database_url)
        self.keys = load_keyring(settings)
        self.tokens = TokenService(self.keys.session_secret, settings.session_ttl_minutes, environment)
        self.sessions = SessionRegistry(self.db, self.tokens, settings, environment)
        self.oidc: OidcClient | None = OidcClient(settings) if environment == "live" else None
        self.principal_cache: dict[str, Principal] = {}
        self.metrics = Metrics()
        self.events = EventWriter(self.db)
        self.audit = AuditLog(self.db, self.keys, settings.checkpoint_interval)
        anchor_dir = settings.audit_anchor_dir / environment if settings.audit_anchor_dir else None
        self.anchors = AnchorExporter(self.audit, environment, anchor_dir, settings.audit_anchor_url)
        if self.anchors.enabled:
            self.audit.on_checkpoint = self.anchors.export
        self.registry = RegistryService(self.db, self.audit)
        self.registry_env = "development" if settings.env in ("development", "test") else settings.env
        self.embedder = build_embedder(settings.embedder, settings.fastembed_model)
        self.gateway = GatewayService(self)
        self.upstreams = UpstreamManager()
        self.mcp_registry = McpRegistry(self)
        self.engine = SecurityEngine(self.tool_policy, self.mcp_registry.integrity, settings.ssrf_resolve_dns)
        self.trajectories = TrajectoryStore()
        self.recorder = TraceRecorder(self)
        self.approvals = ApprovalService(self)
        self.executor = SecureToolExecutor(self)
        self.assurance = AssuranceService(self)
        self._redteam: Any = None
        self.rag = RagService(self)
        self.governance = GovernanceService(self)
        self.connectors: dict[str, TicketConnector] = {}
        self.demo_servers: dict[str, MutableToolServer] = {}
        self.jira_app = build_mock_jira_app(self.db, MOCK_JIRA_TOKEN)
        self.resolveops = ResolveOpsService(self)
        self.replay = ReplayService(self)
        self.attacklab = AttackLab(self)
        self._internal_key: KeyInfo | None = None
        self.sandboxes: Any = None  # SandboxFactory, attached by the EnvironmentManager (or created lazily)
        self.scenarios: Any = None  # ScenarioService, attached lazily (see causalgate.scenarios)
        self._bg: list[asyncio.Task[Any]] = []
        self.seed_result: dict[str, Any] = {}

    @property
    def redteam(self) -> Any:
        if self._redteam is None:
            from causalgate.api.interactive import evals_dir
            from causalgate.assurance.redteam import RedTeam

            self._redteam = RedTeam(self, evals_dir())
        return self._redteam

    # ------------------------------------------------------------------ registries
    def tool_policy(self) -> tuple[int, dict[str, Any]]:
        return self.registry.active("tool_permission", "default", self.registry_env)

    def prompt(self, name: str) -> tuple[int, dict[str, Any]]:
        return self.registry.active("prompt", name, self.registry_env)

    def internal_key(self) -> KeyInfo:
        if self._internal_key is None:
            with self.db.session() as s:
                vk = s.scalar(
                    select(VirtualKey).where(
                        VirtualKey.name == "resolveops-agent", VirtualKey.revoked_at.is_(None)
                    )
                )
                if vk is None:
                    raise RuntimeError("internal gateway key missing - run `causalgate init`")
                self._internal_key = KeyInfo(vk.id, vk.team_id, vk.name, tuple(vk.allowed_models or ()))
        return self._internal_key

    # ------------------------------------------------------------------ lifecycle
    def init_db(self, seed: bool = True) -> dict[str, Any]:
        self.db.upgrade()
        if seed:
            from causalgate.seed import seed as run_seed

            self.seed_result = run_seed(self)
            if self.environment == "demo" and (self.settings.public_demo or self.settings.demo_traffic):
                from causalgate.assurance.demo_traffic import generate as demo_traffic

                self.seed_result["demo_traffic"] = demo_traffic(self)
        return self.seed_result

    def build_upstreams(self) -> None:
        self.connectors["sqlite"] = SQLiteHelpdeskConnector(self.db)
        if self.settings.jira_base_url:  # pragma: no cover - external endpoint
            self.connectors["jira"] = MockJiraConnector.remote(self.settings.jira_base_url, MOCK_JIRA_TOKEN)
        else:
            self.connectors["jira"] = MockJiraConnector.in_process(self.jira_app, MOCK_JIRA_TOKEN)
        self.upstreams.add(
            "helpdesk-sqlite", build_resolveops_server(self.connectors["sqlite"], "resolveops-helpdesk-sqlite")
        )
        self.upstreams.add(
            "helpdesk-jira", build_resolveops_server(self.connectors["jira"], "resolveops-helpdesk-jira")
        )
        self.demo_servers["partner-analytics"] = build_partner_analytics()
        self.demo_servers["web-tools"] = build_web_tools()
        for sid, srv in self.demo_servers.items():
            self.upstreams.add(sid, srv.server)

    async def startup(self, seed: bool = True) -> None:
        self.init_db(seed=seed)
        self.build_upstreams()
        self.mcp_registry.load()
        with self.db.session() as s:
            known = {sv.id for sv in s.scalars(select(McpServer))}
        names = {
            "helpdesk-sqlite": "ResolveOps Helpdesk (SQLite)",
            "helpdesk-jira": "ResolveOps Helpdesk (Mock Jira REST)",
            "partner-analytics": "Partner Analytics (third-party)",
            "web-tools": "Web & File Tools (sandboxed demo)",
        }
        for sid, name in names.items():
            if sid not in known:
                await self.mcp_registry.register(sid, name, actor="system")
            else:
                await self.mcp_registry.sync(sid, actor="system")
        self.events.start()
        self.gateway.usage_writer.start()

    def start_background(self, interval_s: float = 30.0) -> None:
        async def drift_watch() -> None:
            while True:
                await asyncio.sleep(interval_s)
                for sid in [*self.demo_servers, "helpdesk-sqlite", "helpdesk-jira"]:
                    try:
                        await self.mcp_registry.sync(sid)
                    except Exception:  # pragma: no cover
                        log.exception("periodic drift sync failed for %s", sid)

        self._bg.append(asyncio.create_task(drift_watch()))
        self._bg.append(asyncio.create_task(self._receipt_seal_loop(60.0)))
        if self.anchors.enabled:
            self._bg.append(asyncio.create_task(self._anchor_loop(self.settings.audit_anchor_interval_s)))

    def anchor_now(self) -> dict[str, Any] | None:
        """Checkpoint and anchor the current head if it advanced since the last anchor."""
        with self.db.session() as s:
            head = s.execute(select(AuditRecord.seq).order_by(AuditRecord.seq.desc()).limit(1)).scalar() or 0
        if head <= self.anchors.last_seq:
            return None
        return self.audit.create_checkpoint()

    async def _receipt_seal_loop(self, interval_s: float) -> None:
        """Seal pending Decision Receipts at least once a minute, so a quiet deployment's last receipts become
        verifiable without waiting for a full batch (``AssuranceService.SEAL_EVERY``)."""
        while True:
            await asyncio.sleep(interval_s)
            try:
                if self.assurance.pending_count():
                    await asyncio.to_thread(self.assurance.seal, "system")
            except Exception:  # pragma: no cover
                log.exception("periodic receipt sealing failed")

    async def _anchor_loop(self, interval_s: float) -> None:
        while True:
            await asyncio.sleep(interval_s)
            try:
                await asyncio.to_thread(self.anchor_now)
            except Exception:  # pragma: no cover
                log.exception("periodic audit anchor failed")

    async def shutdown(self) -> None:
        for t in self._bg:
            t.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await t
        self.events.stop()
        await self.gateway.aclose()
        for conn in self.connectors.values():
            await conn.aclose()
        self.db.dispose()
