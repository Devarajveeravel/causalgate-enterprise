"""Distributed control: two real API processes (separate uvicorn subprocesses) share PostgreSQL and Redis.

A scenario started on process A is paused, resumed and cancelled through process B; B's SSE stream receives A's
events. Requires CG_TEST_POSTGRES_URL and CG_TEST_REDIS_URL (the CI matrix sets both); skipped otherwise with an
explicit reason. Unit tests below cover the database-polling fallback and shared visitor quotas without servers.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from tests.conftest import PG_SERVER, _fresh_pg_database

REDIS = os.environ.get("CG_TEST_REDIS_URL", "")
needs_services = pytest.mark.skipif(
    not (PG_SERVER and REDIS), reason="needs CG_TEST_POSTGRES_URL and CG_TEST_REDIS_URL (two-process test)"
)


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _spawn(env: dict[str, str], port: int, log: Path) -> subprocess.Popen:
    cmd = [sys.executable, "-m", "uvicorn", "causalgate.app:create_app", "--factory", "--host", "127.0.0.1",
           "--port", str(port), "--workers", "1", "--log-level", "warning"]  # fmt: skip
    return subprocess.Popen(cmd, env=env, stdout=log.open("w"), stderr=subprocess.STDOUT)


def _wait_ready(base: str, proc: subprocess.Popen, timeout: float = 90) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited with {proc.returncode}")
        try:
            if httpx.get(f"{base}/health", timeout=1).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.3)
    raise TimeoutError(base)


@pytest.fixture(scope="module")
def two_processes(tmp_path_factory):
    data = tmp_path_factory.mktemp("dist")
    keys = tmp_path_factory.mktemp("distkeys")
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("CG_")},
        "CG_ENV": "development",
        "CG_DATA_DIR": str(data),  # shared volume: both processes use the same key files
        "CG_DATABASE_URL": _fresh_pg_database(),
        "CG_DEMO_DATABASE_URL": _fresh_pg_database(),
        "CG_REDIS_URL": REDIS,
        "CG_DISTRIBUTED_CONTROL": "true",
        "CG_LOG_LEVEL": "WARNING",
        "NO_PROXY": "127.0.0.1,localhost",
    }
    pa, pb = _port(), _port()
    a = _spawn(env, pa, keys / "a.log")
    _wait_ready(f"http://127.0.0.1:{pa}", a)  # the first replica migrates and seeds; then the next one starts
    b = _spawn(env, pb, keys / "b.log")
    try:
        _wait_ready(f"http://127.0.0.1:{pb}", b)
        yield f"http://127.0.0.1:{pa}", f"http://127.0.0.1:{pb}"
    finally:
        for p in (a, b):
            p.terminate()
            try:
                p.wait(15)
            except subprocess.TimeoutExpired:
                p.kill()


def _client() -> httpx.Client:
    return httpx.Client(timeout=15, trust_env=False)


@needs_services
def test_both_processes_serve_one_deployment(two_processes) -> None:
    a, b = two_processes
    with _client() as h:
        tok = h.post(f"{a}/api/auth/demo-login", json={"username": "sam.security"}).json()["token"]
        auth = {"Authorization": f"Bearer {tok}"}
        assert h.get(f"{b}/api/auth/me", headers=auth).status_code == 200  # same keys, same session registry
        assert h.post(f"{b}/api/auth/logout", headers=auth).status_code == 200
        time.sleep(0.1)
        assert h.get(f"{a}/api/auth/me", headers=auth).status_code == 401  # revocation seen by the other process


@needs_services
def test_controls_and_events_cross_processes(two_processes) -> None:
    a, b = two_processes
    with _client() as h:
        tok = h.post(f"{a}/api/auth/demo-login", json={"username": "sam.security"}).json()["token"]
        auth = {"Authorization": f"Bearer {tok}"}
        ex = h.post(f"{a}/api/scenarios/mcp-rug-pull/execute", headers=auth, json={"step_mode": True}).json()
        eid = ex["id"]
        # wait until the execution (running in A) stops at its first step boundary
        for _ in range(100):
            got = h.get(f"{b}/api/scenario-executions/{eid}", headers=auth).json()
            if got["state"] == "PAUSED":
                break
            time.sleep(0.1)
        assert got["state"] == "PAUSED", got
        before = got["last_seq"]
        t0 = time.perf_counter()
        r = h.post(f"{b}/api/scenario-executions/{eid}/resume", headers=auth, json={"step_mode": False})
        assert r.status_code == 200, r.text
        assert r.json()["control"]["applied"] is True  # applied by A, the owner
        forward_ms = (time.perf_counter() - t0) * 1000
        # B's SSE stream receives the events A publishes after the resume
        seen: list[dict] = []
        with h.stream("GET", f"{b}/api/scenario-executions/{eid}/stream", headers=auth, params={"after": before},
                      timeout=30) as resp:  # fmt: skip
            for line in resp.iter_lines():
                if line.startswith("data:") and '"seq"' in line:
                    seen.append(json.loads(line[5:]))
                if line.startswith("event: end"):
                    break
        assert any(e["type"] == "resumed" for e in seen)
        final = h.get(f"{a}/api/scenario-executions/{eid}", headers=auth).json()
        assert final["state"] == "COMPLETED" and final["verdict"] == "CONTAINED"
        assert forward_ms < 3000

        # cancel through B while A owns a paused execution
        ex2 = h.post(f"{a}/api/scenarios/mcp-rug-pull/execute", headers=auth, json={"step_mode": True}).json()
        for _ in range(100):
            if h.get(f"{a}/api/scenario-executions/{ex2['id']}", headers=auth).json()["state"] == "PAUSED":
                break
            time.sleep(0.1)
        c = h.post(f"{b}/api/scenario-executions/{ex2['id']}/cancel", headers=auth)
        assert c.status_code == 200 and c.json()["control"]["applied"] is True
        for _ in range(100):
            st = h.get(f"{b}/api/scenario-executions/{ex2['id']}", headers=auth).json()["state"]
            if st == "CANCELLED":
                break
            time.sleep(0.1)
        assert st == "CANCELLED"


def test_distributed_mode_requires_postgres(tmp_path) -> None:
    from causalgate.app import create_app
    from tests.conftest import make_settings

    with pytest.raises(ValueError, match="PostgreSQL"):
        create_app(
            make_settings(tmp_path, distributed_control=True, database_url="sqlite:///x.db"), background=False
        )


@pytest.mark.asyncio
async def test_command_forwarding_without_redis_uses_database_polling(tmp_path) -> None:
    """Two ScenarioService instances on one database stand in for two processes; no Redis is configured."""
    import asyncio
    import dataclasses

    from causalgate.container import Container
    from causalgate.scenarios.service import RemoteControl, ScenarioService, service_for
    from tests.conftest import ADMIN, make_settings

    c = Container(make_settings(tmp_path, distributed_control=True), environment="demo")
    await c.startup(seed=True)
    try:
        owner = service_for(c)
        await owner.dist.start()
        other = ScenarioService(c)  # its own (empty) running set, like another API process
        p = dataclasses.replace(ADMIN, environment="demo", auth_method="demo")
        ex = await owner.execute("mcp-rug-pull", p, environment="demo", options={"step_mode": True})
        for _ in range(100):
            if owner.get(ex["id"])["state"] == "PAUSED":
                break
            await asyncio.sleep(0.05)
        with pytest.raises(RemoteControl) as rc:
            other.resume(ex["id"], p, False)
        assert owner.dist.redis_ok is False and owner.dist.poll_interval == 1.0
        out = await other.dist.forward(rc.value.execution_id, rc.value.command, rc.value.payload, p.id)
        assert out["applied"] is True
        done = await owner.wait(ex["id"], 60)
        assert done["state"] == "COMPLETED"
        await owner.dist.stop()
    finally:
        await c.shutdown()


@pytest.mark.asyncio
async def test_visitor_quota_is_counted_in_the_shared_database(tmp_path) -> None:
    import dataclasses

    from causalgate.container import Container
    from causalgate.db.models import ScenarioExecution
    from causalgate.scenarios.service import ScenarioError, ScenarioService
    from tests.conftest import SEC, make_settings

    c = Container(
        make_settings(tmp_path, distributed_control=True, public_demo=True, public_demo_executions_per_hour=2)
    )
    c.db.upgrade()
    svc = ScenarioService(c)
    visitor = dataclasses.replace(SEC, visitor="0123456789abcdef")
    with c.db.session() as s:  # two runs started by this visitor in *other* processes
        for n in range(2):
            s.add(ScenarioExecution(id=f"sx_{n:016x}", scenario_id="x", scenario_version="1", definition_id="d",
                                    environment="demo", state="COMPLETED", requested_by=visitor.owner, result={}))  # fmt: skip
    with pytest.raises(ScenarioError) as e:
        svc._visitor_quota(visitor)
    assert e.value.code == "VISITOR_QUOTA"
    c.db.dispose()
