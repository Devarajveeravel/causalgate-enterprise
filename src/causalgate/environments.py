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
import dataclasses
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
    """Raised when simulation code tries to use the network (any TCP/UDP/UNIX connect or send, or DNS)."""


@dataclasses.dataclass(frozen=True)
class EgressPolicy:
    """What a sandbox may reach: nothing, unless an exact endpoint is allowlisted.

    ``allow`` holds exact ``(ip, port)`` pairs (resolved before the guard is entered) and ``allow_names`` the host
    strings that may be passed to ``getaddrinfo`` for those endpoints. ``allow_unix`` holds exact UNIX socket paths.
    Loopback is *not* implicitly allowed: a process that serves the live API on loopback must not be reachable.
    """

    label: str
    allow: frozenset[tuple[str, int]] = frozenset()
    allow_names: frozenset[tuple[str, int]] = frozenset()
    allow_unix: frozenset[str] = frozenset()


_sandbox_ctx: contextvars.ContextVar[EgressPolicy | None] = contextvars.ContextVar(
    "causalgate_sandbox", default=None
)
_guard_installed = False
_ORIG: dict[str, Any] = {}


def _deny(policy: EgressPolicy, what: str) -> None:
    raise EgressBlocked(f"network egress ({what}) blocked inside simulation sandbox {policy.label}")


def _check(policy: EgressPolicy, family: int, address: Any, op: str) -> None:
    if family == getattr(socket, "AF_UNIX", -1):
        path = address.decode(errors="replace") if isinstance(address, (bytes, bytearray)) else str(address)
        if path not in policy.allow_unix:
            _deny(policy, f"{op} unix:{path}")
        return
    if family in (socket.AF_INET, socket.AF_INET6) and isinstance(address, tuple) and len(address) >= 2:
        host = address[0]
        host = host.decode(errors="replace") if isinstance(host, (bytes, bytearray)) else str(host)
        try:
            port = int(address[1])
        except (TypeError, ValueError):
            _deny(policy, f"{op} {host!r}")
        if (host, port) not in policy.allow:
            _deny(policy, f"{op} {host}:{port}")
        return
    _deny(policy, f"{op} family={family}")  # raw, netlink, packet ... never needed by a scenario


def install_egress_guard() -> None:
    """Wrap the Python socket layer once per process. Outside a sandbox context every wrapper is a pass-through.

    Covered entry points: ``socket.connect``/``connect_ex`` (TCP, connected UDP, UNIX), ``sendto`` and ``sendmsg``
    (unconnected UDP), ``getaddrinfo``/``gethostbyname``/``gethostbyname_ex``/``gethostbyaddr``/``getnameinfo``
    (DNS). This is defence in depth, not an OS boundary: native extensions, subprocesses and threads that do not
    inherit the context (``threading.Thread``, ``loop.run_in_executor``) are not covered. Scenario handlers are
    registered, code-free and start none of these; deployments that need a hard boundary add OS/network policy
    (container network, Kubernetes NetworkPolicy) - see docs/THREAT_MODEL.md.
    """
    global _guard_installed
    if _guard_installed:
        return
    sock_cls = socket.socket
    _ORIG.update(
        connect=sock_cls.connect,
        connect_ex=sock_cls.connect_ex,
        sendto=sock_cls.sendto,
        sendmsg=getattr(sock_cls, "sendmsg", None),
        getaddrinfo=socket.getaddrinfo,
        gethostbyname=socket.gethostbyname,
        gethostbyname_ex=socket.gethostbyname_ex,
        gethostbyaddr=socket.gethostbyaddr,
        getnameinfo=socket.getnameinfo,
    )

    def connect(self: socket.socket, address: Any) -> None:
        policy = _sandbox_ctx.get()
        if policy is not None:
            _check(policy, self.family, address, "connect")
        return _ORIG["connect"](self, address)

    def connect_ex(self: socket.socket, address: Any) -> int:
        policy = _sandbox_ctx.get()
        if policy is not None:
            _check(policy, self.family, address, "connect")
        return int(_ORIG["connect_ex"](self, address))

    def sendto(self: socket.socket, data: Any, *args: Any) -> int:
        policy = _sandbox_ctx.get()
        if policy is not None:
            _check(policy, self.family, args[-1] if args else None, "sendto")
        return int(_ORIG["sendto"](self, data, *args))

    def sendmsg(self: socket.socket, buffers: Any, *args: Any, **kwargs: Any) -> int:
        policy = _sandbox_ctx.get()
        if policy is not None:
            address = kwargs.get("address", args[2] if len(args) >= 3 else None)
            if address is not None:
                _check(policy, self.family, address, "sendmsg")
            elif self.type == socket.SOCK_DGRAM:
                try:  # a connected datagram socket was already checked at connect(); unconnected has no peer
                    self.getpeername()
                except OSError:
                    _deny(policy, "sendmsg without peer")
        return int(_ORIG["sendmsg"](self, buffers, *args, **kwargs))

    def getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        policy = _sandbox_ctx.get()
        if policy is not None:
            name = host.decode(errors="replace") if isinstance(host, (bytes, bytearray)) else str(host)
            try:
                p = int(port) if port is not None else -1
            except (TypeError, ValueError):
                p = -1
            if (name, p) not in policy.allow_names:
                _deny(policy, f"dns {name}")
        return _ORIG["getaddrinfo"](host, port, *args, **kwargs)

    def _dns_only(name: str) -> Any:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            policy = _sandbox_ctx.get()
            if policy is not None:
                _deny(policy, f"dns {name}")
            return _ORIG[name](*args, **kwargs)

        return wrapper

    sock_cls.connect = connect  # type: ignore[method-assign,assignment]
    sock_cls.connect_ex = connect_ex  # type: ignore[method-assign,assignment]
    sock_cls.sendto = sendto  # type: ignore[method-assign,assignment]
    if _ORIG["sendmsg"] is not None:
        sock_cls.sendmsg = sendmsg  # type: ignore[method-assign,assignment]
    socket.getaddrinfo = getaddrinfo
    socket.gethostbyname = _dns_only("gethostbyname")
    socket.gethostbyname_ex = _dns_only("gethostbyname_ex")
    socket.gethostbyaddr = _dns_only("gethostbyaddr")
    socket.getnameinfo = _dns_only("getnameinfo")
    _guard_installed = True


def egress_allowlist(urls: list[str]) -> tuple[frozenset[tuple[str, int]], frozenset[tuple[str, int]]]:
    """Resolve exact allowlisted endpoints (``http://host:port``) *outside* any sandbox context."""
    from urllib.parse import urlsplit

    ips: set[tuple[str, int]] = set()
    names: set[tuple[str, int]] = set()
    lookup = _ORIG.get("getaddrinfo", socket.getaddrinfo)
    for url in urls:
        u = urlsplit(url)
        if not u.hostname:
            continue
        port = u.port or (443 if u.scheme == "https" else 80)
        names.add((u.hostname, port))
        for info in lookup(u.hostname, port, type=socket.SOCK_STREAM):
            ips.add((str(info[4][0]), port))
    return frozenset(ips), frozenset(names)


@contextlib.contextmanager
def sandbox_egress_guard(
    label: str,
    *,
    allow_urls: list[str] | None = None,
    allow_unix: frozenset[str] = frozenset(),
) -> Iterator[None]:
    """Everything awaited inside this block (and asyncio tasks it spawns) is refused network access, except the
    exact allowlisted endpoints (empty by default)."""
    install_egress_guard()
    allow, names = egress_allowlist(allow_urls or [])
    token = _sandbox_ctx.set(EgressPolicy(label, allow, names, frozenset(allow_unix)))
    try:
        yield
    finally:
        _sandbox_ctx.reset(token)


def probe_egress(label: str) -> list[dict[str, Any]]:
    """Actively try each blocked path inside a guard context. No packet leaves the host: the guard refuses the
    call before the system call is made; a probe that is *not* refused is reported as a failure."""
    results: list[dict[str, Any]] = []

    def attempt(name: str, fn: Any) -> None:
        try:
            fn()
        except EgressBlocked:
            results.append({"probe": name, "blocked": True})
            return
        except OSError as e:  # reached the OS: the guard did not stop it
            results.append({"probe": name, "blocked": False, "detail": type(e).__name__})
            return
        results.append({"probe": name, "blocked": False})

    with sandbox_egress_guard(f"probe-{label}"):
        attempt("dns", lambda: socket.getaddrinfo("example.com", 443))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t:
            attempt("tcp_remote", lambda: t.connect(("203.0.113.10", 443)))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t:
            attempt("tcp_loopback", lambda: t.connect(("127.0.0.1", 8000)))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            attempt("udp_sendto", lambda: u.sendto(b"x", ("127.0.0.1", 53)))
        if hasattr(socket, "AF_UNIX"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as x:
                attempt("unix_socket", lambda: x.connect("/var/run/postgresql/.s.PGSQL.5432"))
    return results


# ------------------------------------------------------------------------------------------------ settings
def simulation_settings(base: Settings, data_dir: Path, database_url: str = "") -> Settings:
    """Settings for a demo workspace or sandbox: every credential, provider and external endpoint is forced off.

    Values are passed explicitly (init arguments take precedence over ``CG_*`` variables and ``.env``), so live
    credentials configured in the environment can never leak into a simulation. ``database_url`` is set only for the
    shared demo workspace (``CG_DEMO_DATABASE_URL``); throwaway sandboxes always get their own SQLite file."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        env="development",
        data_dir=data_dir,
        database_url=database_url,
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
        public_demo=base.public_demo,
        public_demo_executions_per_hour=base.public_demo_executions_per_hour,
        public_demo_benchmark_runs_per_hour=base.public_demo_benchmark_runs_per_hour,
        public_demo_concurrent_per_visitor=base.public_demo_concurrent_per_visitor,
        public_demo_redteam_runs_per_hour=base.public_demo_redteam_runs_per_hour,
        decision_journal=base.decision_journal,
        decision_journal_max=base.decision_journal_max,
        demo_traffic=base.demo_traffic,
        max_request_bytes=base.max_request_bytes,
        # Simulation planes always anchor into their own workspace, so the demo shows external anchoring end to end.
        audit_anchor_dir=data_dir / "anchors",
        audit_anchor_interval_s=base.audit_anchor_interval_s,
        revocation_refresh_seconds=base.revocation_refresh_seconds,
        distributed_control=base.distributed_control,
        control_redis_url=base.control_redis_url or base.redis_url,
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
            "check": "policy_dns_lookups",
            "passed": not s.ssrf_resolve_dns,
            "detail": "setting: SSRF checks are lexical, policy evaluation performs no DNS lookups",
        },
        {
            "check": "environment_label",
            "passed": c.environment in ("demo", "sandbox"),
            "detail": f"container environment = {c.environment}; virtual keys use prefix {c.key_prefix}",
        },
    ]
    probes = probe_egress(c.environment)
    checks.append(
        {
            "check": "network_egress_guard",
            "passed": all(pr["blocked"] for pr in probes),
            "detail": "probed: "
            + ", ".join(f"{pr['probe']} {'refused' if pr['blocked'] else 'NOT refused'}" for pr in probes)
            + ". Python socket-layer guard (defence in depth, not an OS boundary)",
            "probes": probes,
        }
    )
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
        if settings.public_demo and (settings.live_environment_enabled or not demo_enabled):
            raise ValueError(
                "CG_PUBLIC_DEMO=true needs the demo environment on and CG_LIVE_ENVIRONMENT_ENABLED=false "
                "(a public deployment must not expose a live plane)"
            )
        if any((settings.oidc_issuer, settings.oidc_client_id, settings.oidc_redirect_uri)):
            from causalgate.oidc import OidcClient

            problems = OidcClient(settings).config_problems()
            if problems:  # fail closed: a half-configured or plain-http SSO must not start
                raise ValueError("invalid OIDC configuration: " + "; ".join(problems))
        if settings.distributed_control:
            problems = []
            if settings.live_environment_enabled and not settings.resolved_database_url.startswith("postgresql"):
                problems.append("CG_DATABASE_URL must be PostgreSQL")
            if demo_enabled and not (settings.demo_database_url or "").startswith("postgresql"):
                problems.append("CG_DEMO_DATABASE_URL must be PostgreSQL (or disable the demo environment)")
            if problems:
                raise ValueError("CG_DISTRIBUTED_CONTROL=true: " + "; ".join(problems))
        if settings.approvals_require_mfa and not settings.oidc_issuer:
            raise ValueError(
                "CG_APPROVALS_REQUIRE_MFA=true needs OIDC single sign-on (MFA is asserted by the IdP)"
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
                simulation_settings(
                    settings, settings.data_dir / "environments" / "demo", settings.demo_database_url or ""
                ),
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
        if c is None:
            raise RuntimeError("invariant violated: c is None")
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
            if self.m.settings.public_demo and env == "demo":
                env = (
                    "_refused"  # MCP clients are not part of the public demo; tool calls could change shared state
                )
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
