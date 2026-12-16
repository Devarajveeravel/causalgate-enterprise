"""Shared fixtures. A session-wide container keeps the suite fast; tests that need isolation build their own."""

from __future__ import annotations

import os
import socket
import threading
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest
import pytest_asyncio
import uvicorn
from fastapi.testclient import TestClient

from causalgate.app import create_app
from causalgate.auth import ROLE_PERMISSIONS, Principal
from causalgate.config import Settings
from causalgate.container import Container

# Optional: run the whole suite against a real PostgreSQL server (pgvector, tsvector/GIN, plpgsql triggers).
# Set CG_TEST_POSTGRES_URL to a server URL, e.g. postgresql+psycopg://postgres:pw@127.0.0.1:5432 - every settings
# object then gets its own freshly created database. Demo workspaces and scenario sandboxes stay SQLite by design.
PG_SERVER = os.environ.get("CG_TEST_POSTGRES_URL", "").rstrip("/")


def _fresh_pg_database() -> str:
    import psycopg

    name = f"cg_test_{uuid.uuid4().hex[:12]}"
    dsn = PG_SERVER.replace("postgresql+psycopg://", "postgresql://")
    with psycopg.connect(f"{dsn}/postgres", autocommit=True) as con:
        con.execute(f'CREATE DATABASE "{name}"')
    return f"{PG_SERVER}/{name}"


def make_settings(tmp: Path, **kw) -> Settings:
    if PG_SERVER and "database_url" not in kw:
        kw["database_url"] = _fresh_pg_database()
    return Settings(env="test", data_dir=tmp, **kw)


def principal(role: str, dept: str, clearance: int, uid: str | None = None) -> Principal:
    return Principal(
        uid or f"t_{role}", f"t_{role}", f"Test {role}", role, dept, clearance, frozenset(ROLE_PERMISSIONS[role])
    )


AGENT = principal("support_agent", "support", 1, "u_alex")
APPROVER = principal("approver", "support", 2, "u_priya")
APPROVER2 = principal("approver", "finance", 2, "u_marcus")
HR = principal("hr_manager", "hr", 3, "u_hana")
SEC = principal("security_analyst", "security", 3, "u_sam")
VIEWER = principal("viewer", "sales", 0, "u_victor")
ADMIN = principal("admin", "it", 2, "u_admin")


@pytest_asyncio.fixture(scope="session")
async def container(tmp_path_factory) -> AsyncIterator[Container]:
    c = Container(make_settings(tmp_path_factory.mktemp("cg")))
    await c.startup(seed=True)
    yield c
    await c.shutdown()


@pytest_asyncio.fixture
async def fresh_container(tmp_path) -> AsyncIterator[Container]:
    c = Container(make_settings(tmp_path))
    await c.startup(seed=True)
    yield c
    await c.shutdown()


@pytest.fixture(scope="module")
def client(tmp_path_factory) -> Iterator[TestClient]:
    app = create_app(make_settings(tmp_path_factory.mktemp("api")), background=False)
    with TestClient(app) as tc:
        yield tc


def login(client: TestClient, username: str) -> dict[str, str]:
    tok = client.post("/api/auth/demo-login", json={"username": username}).json()["token"]
    return {"Authorization": f"Bearer {tok}"}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def live_server(tmp_path_factory) -> Iterator[tuple[str, Container]]:
    """A real uvicorn server on a free port (exercises the actual Streamable HTTP transport)."""
    port = _free_port()
    app = create_app(make_settings(tmp_path_factory.mktemp("live")), background=False)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    # Tests sign in with demo identities, which only exist in the demo workspace control plane.
    yield f"http://127.0.0.1:{port}", app.state.environments.demo
    server.should_exit = True
    th.join(timeout=10)
