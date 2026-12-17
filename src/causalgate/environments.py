"""Two controlled environments in one product: DEMO (simulation) and LIVE (this deployment's control plane).

* **Live** is the deployment's own control plane: the configured database, providers and MCP upstreams. Sessions
  are operator-issued (CLI today, SSO later); demo identities are rejected cryptographically and by claim checks.
* **Demo** is a separate, persistent *demo workspace* control plane with its own database, its own keys and only
  in-process mock providers and connectors. Demo identities (the identity picker) exist only here.
* **Sandboxes** are per-execution throwaway control planes cloned from a seeded template. The Scenario Engine runs
  every simulated baseline and protected execution in its own sandbox.

All three are instances of the same :class:`~causalgate.container.Container`, so security, policy, governance and
audit logic is identical; only adapters, data and credentials differ. The environment of a request is derived on
the server from the verified credential (session-token claims or virtual-key prefix). A client-supplied header is
only consulted for unauthenticated, non-sensitive endpoints.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import logging
import shutil
import socket
import sqlite3
import time
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

from causalgate.auth import TokenService
from causalgate.config import Settings

if TYPE_CHECKING:
    from fastapi import Request
    from starlette.types import ASGIApp, Receive, Scope, Send

    from causalgate.container import Container

log = logging.getLogger(__name__)

ENVIRONMENTS = ("demo", "live")
TEMPLATE_VERSION = "sandbox-template-v1"


# ------------------------------------------------------------------------------------------------ egress guard
class EgressBlocked(ConnectionError):
    """Raised when simulation code tries to open a network connection to anything but loopback/UNIX sockets."""


_sandbox_ctx: contextvars.ContextVar[str | None] = contextvars.ContextVar("causalgate_sandbox", default=None)
_guard_installed = False
_ALLOWED_HOSTS = {"127.0.0.1", "::1", "localhost"}


def _check_address(address: Any) -> None:
    label = _sandbox_ctx.get()
    if label is None:
        return
    host = address[0] if isinstance(address, tuple) and address else address
    if isinstance(host, (bytes, str)) and (isinstance(host, bytes) or "/" in str(host)):
        return  # UNIX domain socket path
    if str(host) in _ALLOWED_HOSTS:
        return
    raise EgressBlocked(f"network egress to {host!r} blocked inside simulation sandbox {label}")


def install_egress_guard() -> None:
    """Wrap socket connects and DNS lookups once per process; the wrapper is a no-op outside sandbox contexts."""
    global _guard_installed
    if _guard_installed:
        return
    orig_connect = socket.socket.connect
    orig_connect_ex = socket.socket.connect_ex
    orig_getaddrinfo = socket.getaddrinfo

    def connect(self: socket.socket, address: Any) -> None:
        if self.family != getattr(socket, "AF_UNIX", -1):
            _check_address(address)
        return orig_connect(self, address)

    def connect_ex(self: socket.socket, address: Any) -> int:
        if self.family != getattr(socket, "AF_UNIX", -1):
            _check_address(address)
        return orig_connect_ex(self, address)

    def getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        _check_address((host,))
        return orig_getaddrinfo(host, *args, **kwargs)

    socket.socket.connect = connect  # type: ignore[method-assign,assignment]
    socket.socket.connect_ex = connect_ex  # type: ignore[method-assign,assignment]
    socket.getaddrinfo = getaddrinfo
    _guard_installed = True


@contextlib.contextmanager
def sandbox_egress_guard(label: str) -> Iterator[None]:
    """Everything awaited inside this block (and tasks it spawns) cannot reach the network."""
    install_egress_guard()
    token = _sandbox_ctx.set(label)
    try:
        yield
    finally:
        _sandbox_ctx.reset(token)


# ------------------------------------------------------------------------------------------------ settings
def simulation_settings(base: Settings, data_dir: Path) -> Settings:
    """Settings for a demo workspace or sandbox: every credential, provider and external endpoint is forced off.

    Values are passed explicitly (init arguments take precedence over ``CG_*`` variables and ``.env``), so live
    credentials configured in the environment can never leak into a simulation."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        env="development",
        data_dir=data_dir,
        database_url="",
        demo_mode=True,
        session_ttl_minutes=base.session_ttl_minutes,
        session_secret=None,
        audit_hmac_key=None,
        audit_hmac_key_file=None,
        checkpoint_private_key_file=None,
        checkpoint_interval=base.checkpoint_interval,
        cors_origins=base.cors_origins,
        mcp_allowed_origins=base.mcp_allowed_origins,
        mcp_allowed_hosts=base.mcp_allowed_hosts,
        mcp_protocol_versions=base.mcp_protocol_versions,
        mock_latency_ms=0,
        ollama_enabled=False,
        openai_compat_enabled=False,
        openai_compat_api_key=None,
        redis_url=None,
        semantic_cache_enabled=False,
        embedder="hash",
        rag_confidence_threshold=base.rag_confidence_threshold,
        rag_top_k=base.rag_top_k,
        ssrf_resolve_dns=False,
        ticket_backend=base.ticket_backend,
        jira_base_url=None,
        log_level=base.log_level,
        scenario_timeout_s=base.scenario_timeout_s,
        scenario_max_concurrent=base.scenario_max_concurrent,
        scenario_sandbox_retention=base.scenario_sandbox_retention,
        scenario_max_events=base.scenario_max_events,
        scenario_execution_retention=base.scenario_execution_retention or 500,
        live_scenarios_enabled=False,  # a simulation plane never runs live scenarios
    )


def _fingerprint(secret: bytes) -> str:
    return hashlib.sha256(secret).hexdigest()[:16]


def attest_isolation(c: Container, live: Container | None = None) -> dict[str, Any]:
    """Evidence that a simulation control plane cannot touch live systems. Every check reads real state."""
    s = c.settings
    providers = sorted(c.gateway.providers.keys())
    checks: list[dict[str, Any]] = [
        {
            "check": "database",
            "passed": c.db.is_sqlite and str(s.data_dir.resolve()) in c.settings.resolved_database_url,
            "detail": "private SQLite file inside the simulation directory",
        },
        {
            "check": "model_providers",
            "passed": providers == ["mock"] and not s.ollama_enabled and not s.openai_compat_enabled,
            "detail": f"providers available: {providers}; Ollama and OpenAI-compatible disabled",
        },
        {
            "check": "ticket_connectors",
            "passed": s.jira_base_url is None,
            "detail": "SQLite helpdesk and mock Jira served in-process (no network transport)",
        },
        {
            "check": "cache_backend",
            "passed": s.redis_url is None,
            "detail": "in-memory cache only; no shared Redis",
        },
        {
            "check": "dns_resolution",
            "passed": not s.ssrf_resolve_dns,
            "detail": "SSRF checks are lexical; no DNS lookups from policy evaluation",
        },
        {
            "check": "environment_label",
            "passed": c.environment in ("demo", "sandbox"),
            "detail": f"container environment = {c.environment}; virtual keys use prefix {c.key_prefix}",
        },
    ]
    if live is not None:
        distinct = (
            c.keys.session_secret != live.keys.session_secret
            and c.keys.audit_hmac_key != live.keys.audit_hmac_key
            and c.keys.checkpoint_key_id != live.keys.checkpoint_key_id
        )
        checks.append(
            {
                "check": "credentials",
                "passed": distinct,
                "detail": "session, audit-HMAC and checkpoint keys are simulation-only and differ from live keys",
            }
        )
        checks.append(
            {
                "check": "separate_database",
                "passed": c.settings.resolved_database_url != live.settings.resolved_database_url,
                "detail": "simulation database differs from the live database",
            }
        )
    return {
        "environment": c.environment,
        "passed": all(ch["passed"] for ch in checks),
        "checks": checks,
        "key_fingerprints": {
            "session": _fingerprint(c.keys.session_secret),
            "audit_hmac": _fingerprint(c.keys.audit_hmac_key),
        },
    }


# ------------------------------------------------------------------------------------------------ sandboxes
class SandboxFactory:
    """Creates isolated per-execution control planes cloned from a seeded template (fast and reproducible)."""

    def __init__(self, base: Settings, root: Path):
        self.base = base
        self.root = root
        self.template_dir = root / "template"
        self._lock = asyncio.Lock()
        self._template_ready = False
        self.template_build_ms: float | None = None

    def _marker(self) -> str:
        from causalgate import __version__

        return f"{TEMPLATE_VERSION}|{__version__}"

    async def ensure_template(self) -> None:
        async with self._lock:
            if self._template_ready:
                return
            marker = self.template_dir / "TEMPLATE"
            if marker.exists() and marker.read_text() == self._marker():
                self._template_ready = True
                return
            from causalgate.container import Container

            t0 = time.perf_counter()
            shutil.rmtree(self.template_dir, ignore_errors=True)
            c = Container(simulation_settings(self.base, self.template_dir), environment="sandbox")
            with sandbox_egress_guard("template"):
                await c.startup(seed=True)
            await c.shutdown()
            db = self.template_dir / "causalgate.db"
            con = sqlite3.connect(db)
            try:
                con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                con.close()
            marker.write_text(self._marker())
            self.template_build_ms = round((time.perf_counter() - t0) * 1000, 1)
            self._template_ready = True
            log.info("simulation sandbox template built in %.0f ms", self.template_build_ms)

    def path(self, name: str) -> Path:
        safe = "".join(ch for ch in name if ch.isalnum() or ch in "-_")
        if not safe or safe == "template":
            raise ValueError("invalid sandbox name")
        return self.root / safe

    async def create(self, name: str) -> Container:
        """Clone the template and start a sandbox control plane (caller must ``close``)."""

        await self.ensure_template()
        target = self.path(name)
        shutil.rmtree(target, ignore_errors=True)
        shutil.copytree(self.template_dir, target, ignore=shutil.ignore_patterns("TEMPLATE", "*-wal", "*-shm"))
        return await self.open(name, _fresh_dir=target)

    async def open(self, name: str, _fresh_dir: Path | None = None) -> Container:
        from causalgate.container import Container

        target = _fresh_dir or self.path(name)
        if not (target / "causalgate.db").exists():
            raise FileNotFoundError(f"sandbox {name} no longer exists")
        c = Container(simulation_settings(self.base, target), environment="sandbox")
        with sandbox_egress_guard(name):
            await c.startup(seed=False)
        return c

    @staticmethod
    async def close(c: Container) -> None:
        await c.shutdown()

    def destroy(self, name: str) -> bool:
        target = self.path(name)
        existed = target.exists()
        shutil.rmtree(target, ignore_errors=True)
        return existed

    def exists(self, name: str) -> bool:
        return (self.path(name) / "causalgate.db").exists()

    def prune(self, keep: set[str]) -> int:
        removed = 0
        if not self.root.exists():
            return 0
        for d in self.root.iterdir():
            if d.is_dir() and d.name != "template" and d.name not in keep:
                shutil.rmtree(d, ignore_errors=True)
                removed += 1
        return removed


def sandbox_factory_for(c: Container) -> SandboxFactory:
    if c.sandboxes is None:
        root = (c.settings.data_dir / "sim") if c.environment != "sandbox" else c.settings.data_dir.parent
        c.sandboxes = SandboxFactory(c.settings, root)
    return c.sandboxes


# ------------------------------------------------------------------------------------------------ manager
class EnvironmentManager:
    """Owns the enabled control planes and resolves each request to one of them from verified credentials.

    A disabled plane is never constructed: no database engine, no keys loaded or generated, no migrations, no seed
    data, no provider or connector objects, no MCP app, no background task and therefore no outbound connection.
    ``self.live`` / ``self.demo`` are ``None`` when the respective plane is disabled.
    """

    def __init__(self, settings: Settings):
        from causalgate.container import Container

        self.settings = settings
        demo_enabled = (
            settings.demo_mode if settings.demo_environment_enabled is None else settings.demo_environment_enabled
        )
        if not demo_enabled and not settings.live_environment_enabled:
            raise ValueError(
                "at least one environment must be enabled (CG_DEMO_ENVIRONMENT_ENABLED / CG_LIVE_ENVIRONMENT_ENABLED)"
            )
        self.live: Container | None = (
            Container(settings, environment="live") if settings.live_environment_enabled else None
        )
        self.demo: Container | None = None
        if demo_enabled:
            self.demo = Container(
                simulation_settings(settings, settings.data_dir / "environments" / "demo"),
                environment="demo",
            )
        self.sandboxes = SandboxFactory(settings, settings.data_dir / "sim")
        for c in self.containers():
            c.sandboxes = self.sandboxes
        self.mcp_apps: dict[str, ASGIApp] = {}
        self.mcp_servers: dict[str, Any] = {}
        self._started: list[Container] = []

    # ---- wiring
    def containers(self) -> list[Container]:
        """The enabled planes - the single source of truth for startup, MCP apps, background tasks and shutdown."""
        return [c for c in (self.live, self.demo) if c is not None]

    @property
    def primary(self) -> Container:
        """The plane used for deployment-wide concerns (request metrics): live when enabled, otherwise demo."""
        c = self.live or self.demo
        assert c is not None  # guaranteed by the constructor
        return c

    def get(self, env: str) -> Container:
        if env == "demo":
            if self.demo is None:
                raise LookupError("the demo environment is disabled on this deployment")
            return self.demo
        if env == "live":
            if self.live is None:
                raise LookupError("the live environment is disabled on this deployment")
            return self.live
        raise LookupError(f"unknown environment {env}")

    @property
    def default_environment(self) -> str:
        return "demo" if self.demo is not None else "live"  # at least one is enabled (checked in __init__)

    def build_mcp(self) -> None:
        from causalgate.mcp_gate.proxy import build_gateway_asgi

        for c in self.containers():
            app, server = build_gateway_asgi(c)
            self.mcp_apps[c.environment] = app
            self.mcp_servers[c.environment] = server

    # ---- resolution
    def env_for_credential(self, raw: str | None) -> str | None:
        from causalgate.container import KEY_PREFIXES

        if not raw:
            return None
        if raw.startswith(TokenService.PREFIX + "."):
            return TokenService.peek_environment(raw) or "live"
        if raw.startswith(KEY_PREFIXES["sandbox"]):
            return "live"  # sandbox keys are not routable; the live gateway rejects the foreign prefix
        if raw.startswith(KEY_PREFIXES["demo"]):
            return "demo"
        return "live"

    def enabled(self, env: str) -> bool:
        if env == "demo":
            return self.demo is not None
        return env == "live" and self.live is not None

    def for_request(self, request: Request) -> Container:
        from fastapi import HTTPException

        from causalgate.auth import bearer_token

        env = self.env_for_credential(bearer_token(request))
        if env is not None and not self.enabled(env):
            # A credential for a disabled environment is refused outright - never re-routed to another plane.
            raise HTTPException(403, f"the {env} environment is disabled on this deployment")
        if env is None:
            hinted = request.headers.get("x-causalgate-environment", "").lower()
            env = hinted if hinted in ENVIRONMENTS and self.enabled(hinted) else self.default_environment
        c = self.get(env)
        request.state.environment = c.environment
        return c

    # ---- lifecycle
    async def startup(self, background: bool) -> None:
        for c in self.containers():
            await c.startup(seed=True)
            self._started.append(c)
            if background:
                c.start_background(self.settings.mcp_drift_interval_s)

    async def shutdown(self) -> None:
        while self._started:  # only planes that actually started, newest first
            await self._started.pop().shutdown()

    def describe(self) -> dict[str, Any]:
        live = self.live
        envs: list[dict[str, Any]] = []
        if self.demo is not None:
            envs.append(
                {
                    "name": "demo",
                    "enabled": True,
                    "label": "Demo · simulation",
                    "description": "Separate demo workspace with synthetic users, documents, tickets and tools. "
                    "Mock model provider and in-process MCP servers. Scenario runs use throwaway sandboxes.",
                    "data": "synthetic",
                    "identities": "demo identity picker",
                    "providers": ["mock"],
                    "external_calls": "none (egress guard active in sandboxes)",
                    "side_effects": "simulated only",
                }
            )
        if live is None:
            envs.append(
                {
                    "name": "live",
                    "enabled": False,
                    "label": "Live · this deployment",
                    "description": "Disabled on this deployment: the live control plane is not constructed, so it "
                    "has no database, keys, providers, connectors or MCP upstreams. Live credentials are refused.",
                }
            )
        else:
            providers = ["mock"]
            if live.settings.ollama_enabled:
                providers.append("ollama")
            if live.settings.openai_compat_enabled:
                providers.append("openai_compatible")
            envs.append(
                {
                    "name": "live",
                    "enabled": True,
                    "label": "Live · this deployment",
                    "description": "The deployment's real control plane: configured database, providers and MCP "
                    "upstreams. Real audit events and approvals. Requires an operator-issued live session.",
                    "data": "seeded synthetic data" if self.settings.demo_mode else "deployment data",
                    "identities": "operator-issued sessions only (demo identities rejected)",
                    "providers": providers,
                    "database": "sqlite" if live.db.is_sqlite else "postgresql",
                    "mcp_upstreams": sorted(live.upstreams._targets) if live.upstreams._targets else [],
                    "deployment_env": self.settings.env,
                    "side_effects": "real (approvals and autonomy matrix enforced)",
                }
            )
        return {"default": self.default_environment, "environments": envs}


class EnvironmentMcpDispatcher:
    """Routes ``/mcp`` traffic to the MCP gateway of the environment that issued the caller's credential."""

    def __init__(self, manager: EnvironmentManager):
        self.m = manager

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        env = "live"
        if scope["type"] == "http":
            headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
            auth = headers.get("authorization", "")
            raw = auth[7:].strip() if auth.lower().startswith("bearer ") else None
            env = self.m.env_for_credential(raw) or self.m.default_environment
        if not self.m.enabled(env) or env not in self.m.mcp_apps:
            if scope["type"] != "http":
                return
            body = b'{"detail":"this environment is disabled on this deployment"}'
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        await self.m.mcp_apps[env](scope, receive, send)
