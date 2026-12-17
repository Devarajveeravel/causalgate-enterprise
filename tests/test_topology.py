"""Supported topology: exactly one serving API process per deployment (P1.2).

Scenario controls (pause, resume, cancel, approval) and live event notification live in the memory of the API
process. A second process could not control executions owned by the first, so it must refuse to start instead of
silently serving a split brain.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time

import pytest
from fastapi.testclient import TestClient

from causalgate.app import create_app
from causalgate.lease import ProcessLease, SingleProcessViolation
from tests.conftest import PG_SERVER, make_settings


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_second_app_on_the_same_data_dir_refuses_to_start(tmp_path) -> None:
    a = create_app(make_settings(tmp_path), background=False)
    with TestClient(a):
        assert ProcessLease.is_held(make_settings(tmp_path))
        b = create_app(make_settings(tmp_path), background=False)
        with pytest.raises(SingleProcessViolation, match="exactly one API process"), TestClient(b):
            pass
    assert not ProcessLease.is_held(make_settings(tmp_path))  # released on shutdown
    with TestClient(create_app(make_settings(tmp_path), background=False)) as tc:  # and can be taken again
        assert tc.get("/health").status_code == 200


@pytest.mark.skipif(not PG_SERVER, reason="needs CG_TEST_POSTGRES_URL (replicas sharing one PostgreSQL database)")
def test_second_replica_on_the_same_postgres_database_refuses_to_start(tmp_path) -> None:
    first = make_settings(tmp_path / "a")
    second = make_settings(tmp_path / "b", database_url=first.database_url)  # other volume, same database
    with TestClient(create_app(first, background=False)):
        with (
            pytest.raises(SingleProcessViolation, match="PostgreSQL"),
            TestClient(create_app(second, background=False)),
        ):
            pass


def test_two_uvicorn_processes_second_is_rejected(tmp_path) -> None:
    """Real processes, as a second worker/container would be: the second exits with a clear error and the first
    keeps serving every request (no split brain)."""
    env = {**os.environ, "CG_DATA_DIR": str(tmp_path), "CG_ENV": "test", "CG_LOG_LEVEL": "WARNING"}
    env.pop("CG_TEST_POSTGRES_URL", None)
    p1_port, p2_port = _free_port(), _free_port()
    cmd = [sys.executable, "-m", "uvicorn", "causalgate.app:app_factory", "--factory", "--host", "127.0.0.1"]
    p1 = subprocess.Popen(
        [*cmd, "--port", str(p1_port)], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    try:
        import httpx

        for _ in range(150):
            try:
                if httpx.get(f"http://127.0.0.1:{p1_port}/health", timeout=0.5).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise AssertionError("first process did not start")
        p2 = subprocess.run([*cmd, "--port", str(p2_port)], env=env, capture_output=True, text=True, timeout=60)
        assert p2.returncode != 0
        assert "another CausalGate API process already serves" in (p2.stdout + p2.stderr)
        assert httpx.get(f"http://127.0.0.1:{p1_port}/ready", timeout=2).status_code == 200
    finally:
        p1.terminate()
        p1.wait(10)
