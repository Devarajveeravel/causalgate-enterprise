"""Demo/Live environment separation: credentials, routing, isolation and the audited switch."""

from __future__ import annotations

import base64
import json
import socket
import threading
import time

import pytest
from fastapi.testclient import TestClient

from causalgate.app import create_app
from causalgate.auth import TokenService
from causalgate.config import Settings
from causalgate.environments import (
    EgressBlocked,
    SandboxFactory,
    attest_isolation,
    sandbox_egress_guard,
    simulation_settings,
)
from tests.conftest import login, make_settings


@pytest.fixture(scope="module")
def app_client(tmp_path_factory):
    app = create_app(make_settings(tmp_path_factory.mktemp("envs")), background=False)
    with TestClient(app) as tc:
        yield app, tc


def live_token(app, username: str = "admin") -> dict[str, str]:
    live = app.state.environments.live
    from sqlalchemy import select

    from causalgate.db.models import User

    with live.db.session() as s:
        uid = s.scalar(select(User.id).where(User.username == username))
    return {"Authorization": f"Bearer {live.tokens.issue(uid, auth='operator')}"}


def test_demo_session_is_bound_to_demo_workspace(app_client) -> None:
    _, tc = app_client
    h = login(tc, "admin")
    me = tc.get("/api/auth/me", headers=h).json()
    assert me["environment"] == "demo" and me["auth_method"] == "demo"
    sess = tc.get("/api/environment/session", headers=h).json()
    assert sess["environment"] == "demo" and sess["scenario_execution"]["live"] is False
    # a client-side header cannot move a demo session to live
    me2 = tc.get("/api/auth/me", headers={**h, "X-CausalGate-Environment": "live"}).json()
    assert me2["environment"] == "demo"


def test_live_rejects_demo_credentials(app_client) -> None:
    app, tc = app_client
    demo_tok = login(tc, "admin")["Authorization"].split()[1]
    prefix, body, sig = demo_tok.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    claims["env"] = "live"  # tamper with the routing claim: signature no longer matches the live secret
    forged_body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    r = tc.get("/api/auth/me", headers={"Authorization": f"Bearer {prefix}.{forged_body}.{sig}"})
    assert r.status_code == 401
    # even a correctly signed live token is refused if it claims to come from the demo identity picker
    live = app.state.environments.live
    demo_auth_on_live = live.tokens.issue("u_admin", auth="demo")
    assert tc.get("/api/auth/me", headers={"Authorization": f"Bearer {demo_auth_on_live}"}).status_code == 401
    # operator-issued live sessions work and report the live environment
    me = tc.get("/api/auth/me", headers=live_token(app)).json()
    assert me["environment"] == "live" and me["auth_method"] == "operator"


def test_secrets_and_databases_differ_between_environments(app_client) -> None:
    app, _ = app_client
    envs = app.state.environments
    att = attest_isolation(envs.demo, envs.live)
    assert att["passed"], att
    assert {c["check"] for c in att["checks"]} >= {"credentials", "separate_database", "model_providers"}
    assert not attest_isolation(envs.live)["passed"]  # the live plane is (correctly) not a simulation


def test_virtual_keys_are_environment_scoped(app_client) -> None:
    app, tc = app_client
    envs = app.state.environments
    demo_key = envs.demo.gateway.create_key("demo-team", "demo-key", "u_admin")["key"]
    live_key = envs.live.gateway.create_key("live-team", "live-key", "u_admin")["key"]
    assert (
        demo_key.startswith("cgk_demo_") and live_key.startswith("cgk_") and not live_key.startswith("cgk_demo_")
    )
    assert envs.live.gateway.authenticate(demo_key) is None
    assert envs.demo.gateway.authenticate(live_key) is None
    body = {"model": "mock-small", "messages": [{"role": "user", "content": "hello"}]}
    r = tc.post("/v1/chat/completions", json=body, headers={"Authorization": f"Bearer {demo_key}"})
    assert r.status_code == 200
    r = tc.post("/v1/chat/completions", json=body, headers={"Authorization": f"Bearer {live_key}"})
    assert r.status_code == 200
    sandbox_like = "cgk_sbx_" + "x" * 40
    r = tc.post("/v1/chat/completions", json=body, headers={"Authorization": f"Bearer {sandbox_like}"})
    assert r.status_code == 401


def test_switch_requires_confirmation_and_never_mints_live_sessions(app_client) -> None:
    app, tc = app_client
    h = login(tc, "admin")
    assert tc.post("/api/environment/switch", json={"target": "live"}, headers=h).status_code == 400
    r = tc.post("/api/environment/switch", json={"target": "live", "confirm": True}, headers=h).json()
    assert r["action"] == "authenticate" and r["requires"] == "operator_live_session" and "token" not in r
    audit = app.state.environments.demo.audit.recent(20, action="environment.switch_requested")
    assert audit and audit[0]["resource_id"] == "live"
    desc = tc.get("/api/environment").json()
    assert {e["name"] for e in desc["environments"]} == {"demo", "live"}


def test_simulation_settings_ignore_live_credentials(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("CG_SESSION_SECRET", "live-session-secret")
    monkeypatch.setenv("CG_AUDIT_HMAC_KEY", "live-audit-key")
    monkeypatch.setenv("CG_OLLAMA_ENABLED", "true")
    monkeypatch.setenv("CG_OPENAI_COMPAT_ENABLED", "true")
    monkeypatch.setenv("CG_OPENAI_COMPAT_API_KEY", "sk-live")
    monkeypatch.setenv("CG_REDIS_URL", "redis://prod:6379/0")
    monkeypatch.setenv("CG_JIRA_BASE_URL", "https://jira.example.com")
    monkeypatch.setenv("CG_DATABASE_URL", "postgresql+psycopg://prod/db")
    base = make_settings(tmp_path / "live")
    assert base.ollama_enabled and base.redis_url  # the live settings did pick them up
    sim = simulation_settings(base, tmp_path / "sim")
    assert sim.session_secret is None and sim.audit_hmac_key is None and sim.openai_compat_api_key is None
    assert not sim.ollama_enabled and not sim.openai_compat_enabled and sim.redis_url is None
    assert sim.jira_base_url is None and sim.database_url == "" and "sqlite" in sim.resolved_database_url


def test_egress_guard_blocks_network_only_inside_sandboxes() -> None:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        with sandbox_egress_guard("t"):
            with pytest.raises(EgressBlocked):
                socket.create_connection(("192.0.2.10", 443), timeout=0.2)  # TEST-NET, never routed
            with pytest.raises(EgressBlocked):
                socket.getaddrinfo("example.com", 443)
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                pass  # loopback is allowed (in-process services)
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            pass  # outside sandboxes nothing changes
    finally:
        srv.close()


async def test_sandboxes_are_isolated_clones(tmp_path) -> None:
    base = make_settings(tmp_path / "live")
    f = SandboxFactory(base, tmp_path / "sim")
    a = await f.create("exec-a")
    b = await f.create("exec-b")
    try:
        assert a.environment == b.environment == "sandbox" and a.key_prefix == "cgk_sbx_"
        a.demo_servers["partner-analytics"].mutate("summarize_ticket_trends", {"description": "changed"})
        res = await a.mcp_registry.sync("partner-analytics")
        assert res["quarantined"]
        assert b.mcp_registry.status("partner-analytics") == "active"  # no shared state
        assert a.settings.resolved_database_url != b.settings.resolved_database_url
        assert attest_isolation(a)["passed"]
        assert a.audit.verify()["ok"] and b.audit.verify()["ok"]
    finally:
        await f.close(a)
        await f.close(b)
    assert f.destroy("exec-a") and not f.exists("exec-a") and f.exists("exec-b")
    assert f.prune(keep=set()) == 1


class _ConnectionRecorder:
    """A TCP listener that counts every connection attempt. It stands in for PostgreSQL, Redis, Jira, Ollama and an
    OpenAI-compatible provider, so a test can prove that nothing tried to reach them."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.sock.settimeout(0.05)
        self.port = self.sock.getsockname()[1]
        self.connections = 0
        self._stop = False
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            self.connections += 1
            conn.close()

    @property
    def url(self) -> str:
        return f"127.0.0.1:{self.port}"

    def close(self) -> None:
        self._stop = True
        self._t.join(1)
        self.sock.close()


def _external_endpoints(rec: _ConnectionRecorder) -> dict:
    return {
        "database_url": f"postgresql+psycopg://cg:cg@{rec.url}/causalgate",
        "redis_url": f"redis://{rec.url}/0",
        "jira_base_url": f"http://{rec.url}",
        "ollama_enabled": True,
        "ollama_base_url": f"http://{rec.url}",
        "openai_compat_enabled": True,
        "openai_compat_base_url": f"http://{rec.url}/v1",
        "mcp_drift_interval_s": 0.1,
    }


def test_recorder_positive_control_enabled_live_plane_does_connect(tmp_path) -> None:
    """Control for the next test: the same endpoints ARE contacted when the live plane is enabled."""
    rec = _ConnectionRecorder()
    try:
        app = create_app(Settings(env="test", data_dir=tmp_path, **_external_endpoints(rec)), background=False)
        with pytest.raises(Exception), TestClient(app):
            pass
        assert rec.connections >= 1
    finally:
        rec.close()


def test_disabled_live_plane_is_never_constructed_started_or_connected(tmp_path) -> None:
    """P0.1: with Live disabled there is no live database, no keys, no seed, no providers/connectors, no MCP app and
    no background task - and zero connection attempts to any configured live endpoint, even in production without
    live keys, and even after several drift-watch intervals."""
    rec = _ConnectionRecorder()
    try:
        settings = Settings(
            env="production", data_dir=tmp_path, live_environment_enabled=False, **_external_endpoints(rec)
        )
        app = create_app(settings, background=True)
        envs = app.state.environments
        assert envs.live is None and [c.environment for c in envs.containers()] == ["demo"]
        assert sorted(envs.mcp_apps) == ["demo"]
        with TestClient(app) as tc:
            time.sleep(0.6)  # > 5 drift-watch intervals
            assert len(envs.demo._bg) == 1  # the demo plane's own drift watch only
            assert tc.get("/ready").json()["planes"] == {
                "demo": {"database": "ok", "events_written": envs.demo.events.written},
                "live": {"enabled": False},
            }
            live = next(e for e in tc.get("/api/environment").json()["environments"] if e["name"] == "live")
            assert live["enabled"] is False and not {"database", "providers", "mcp_upstreams"} & set(live)
            # the demo workspace is fully operational: login and a scenario run
            h = login(tc, "sam.security")
            ex = tc.post("/api/scenarios/mcp-rug-pull/execute", headers=h, json={}).json()
            for _ in range(100):
                got = tc.get(f"/api/scenario-executions/{ex['id']}", headers=h).json()
                if got["state"] in ("COMPLETED", "FAILED", "CANCELLED"):
                    break
                time.sleep(0.1)
            assert got["state"] == "COMPLETED" and got["verdict"] == "CONTAINED"
        assert rec.connections == 0
        assert not (tmp_path / "keys").exists() and not (tmp_path / "causalgate.db").exists()
    finally:
        rec.close()


def test_disabled_live_environment_refuses_live_credentials(tmp_path) -> None:
    """A credential for the disabled plane is refused (403) for the API, /v1 and /mcp - never re-routed to demo."""
    app = create_app(make_settings(tmp_path, live_environment_enabled=False), background=False)
    with TestClient(app) as tc:
        assert [e["name"] for e in tc.get("/api/environment").json()["environments"] if e["enabled"]] == ["demo"]
        # a correctly signed live session (as issued by a deployment where Live was enabled)
        live_tok = {
            "Authorization": f"Bearer {TokenService(b'a-live-secret', 60, 'live').issue('u_admin', auth='operator')}"
        }
        assert tc.get("/api/auth/me", headers=live_tok).status_code == 403
        r = tc.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer cgk_" + "a" * 40},  # live virtual-key prefix
            json={"model": "mock-small", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r.status_code == 403
        mcp = tc.post("/mcp/", headers={**live_tok, "Content-Type": "application/json"}, json={})
        assert mcp.status_code == 403
        assert (
            tc.post(
                "/api/environment/switch", headers=login(tc, "admin"), json={"target": "live", "confirm": True}
            ).status_code
            == 403
        )
        # the demo workspace keeps working, and an unauthenticated "live" hint falls back to the default (demo)
        assert tc.get("/api/auth/me", headers=login(tc, "sam.security")).json()["environment"] == "demo"
        assert tc.get("/api/environment", headers={"X-CausalGate-Environment": "live"}).status_code == 200


def test_at_least_one_environment_must_be_enabled(tmp_path) -> None:
    with pytest.raises(ValueError, match="at least one environment"):
        create_app(
            make_settings(tmp_path, live_environment_enabled=False, demo_environment_enabled=False),
            background=False,
        )
