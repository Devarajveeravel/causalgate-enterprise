"""Operator workflows: demo reset and database backup/restore (with audit-chain verification after restore)."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from causalgate.app import create_app
from causalgate.config import get_settings
from tests.conftest import PG_SERVER, login, make_settings


@pytest.fixture
def cli_env(tmp_path, monkeypatch):
    monkeypatch.setenv("CG_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CG_ENV", "test")
    monkeypatch.delenv("CG_DATABASE_URL", raising=False)
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


def _activity(tmp_path) -> None:
    """Some real state: a ResolveOps refund (audit events, helpdesk rows) on both planes."""
    with TestClient(create_app(make_settings(tmp_path, database_url=""), background=False)) as tc:
        h = login(tc, "alex.agent")
        r = tc.post(
            "/api/resolveops/run", json={"message": "Headphones from ORD-5001 arrived damaged."}, headers=h
        )
        assert r.status_code == 200


def test_demo_reset_refuses_while_serving_and_reseeds_after(cli_env) -> None:
    from causalgate.cli import app

    runner = CliRunner()
    with TestClient(create_app(make_settings(cli_env, database_url=""), background=False)):
        r = runner.invoke(app, ["demo", "reset", "--yes"])
        assert r.exit_code == 2 and "stop it first" in r.output
    assert (cli_env / "environments" / "demo").exists()
    r = runner.invoke(app, ["demo", "reset", "--yes"])
    assert r.exit_code == 0 and not (cli_env / "environments" / "demo").exists()
    assert (cli_env / "causalgate.db").exists()  # live data untouched
    with TestClient(create_app(make_settings(cli_env, database_url=""), background=False)) as tc:
        assert tc.get("/api/auth/me", headers=login(tc, "sam.security")).status_code == 200  # reseeded


def test_sqlite_backup_restores_into_a_clean_deployment_with_a_valid_audit_chain(
    cli_env, tmp_path_factory, monkeypatch
) -> None:
    from causalgate.cli import app

    _activity(cli_env)
    archive = tmp_path_factory.mktemp("bk") / "cg.tar.gz"
    runner = CliRunner()
    r = runner.invoke(app, ["db", "backup", "--out", str(archive), "--include-generated-keys"])
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["planes"] == ["live", "demo"]
    assert oct(archive.stat().st_mode & 0o777) == "0o600"

    target = tmp_path_factory.mktemp("restore")
    monkeypatch.setenv("CG_DATA_DIR", str(target))
    get_settings.cache_clear()
    r = runner.invoke(app, ["db", "restore", str(archive), "--yes"])
    assert r.exit_code == 0, r.output
    out = json.loads(r.output.strip().splitlines()[-1])
    assert out["restored"] and out["audit_ok"] and out["records_checked"] > 0
    with TestClient(create_app(make_settings(target, database_url=""), background=False)) as tc:
        h = login(tc, "alex.agent")
        runs = tc.get("/api/runs", headers=h).json()
        assert any(x["status"] == "completed" for x in runs)


def test_restore_rejects_a_tampered_archive(cli_env, tmp_path_factory) -> None:
    import tarfile

    from causalgate.cli import app

    _activity(cli_env)
    archive = tmp_path_factory.mktemp("bk") / "cg.tar.gz"
    runner = CliRunner()
    assert runner.invoke(app, ["db", "backup", "--out", str(archive)]).exit_code == 0
    work = tmp_path_factory.mktemp("x")
    with tarfile.open(archive) as t:
        t.extractall(work, filter="data")
    (work / "live.sqlite").write_bytes((work / "live.sqlite").read_bytes()[:-10] + b"0" * 10)
    bad = work / "bad.tar.gz"
    with tarfile.open(bad, "w:gz") as t:
        for f in ("BACKUP_MANIFEST.json", "live.sqlite", "demo.sqlite"):
            t.add(work / f, arcname=f)
    r = runner.invoke(app, ["db", "restore", str(bad), "--yes"])
    assert r.exit_code == 3 and "checksum mismatch" in r.output


@pytest.mark.skipif(not PG_SERVER, reason="needs CG_TEST_POSTGRES_URL and pg_dump/pg_restore")
def test_postgres_backup_restores_into_an_empty_database(tmp_path, tmp_path_factory, monkeypatch) -> None:
    from causalgate.cli import app
    from tests.conftest import _fresh_pg_database

    src = make_settings(tmp_path / "src")
    with TestClient(create_app(src, background=False)) as tc:
        assert (
            tc.post(
                "/api/resolveops/run",
                json={"message": "Headphones from ORD-5001 arrived damaged."},
                headers=login(tc, "alex.agent"),
            ).status_code
            == 200
        )
    archive = tmp_path_factory.mktemp("bk") / "pg.tar.gz"
    runner = CliRunner()
    for k, v in {
        "CG_DATA_DIR": str(tmp_path / "src"),
        "CG_ENV": "test",
        "CG_DATABASE_URL": src.database_url,
    }.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    assert runner.invoke(app, ["db", "backup", "--out", str(archive), "--include-generated-keys"]).exit_code == 0
    empty = _fresh_pg_database()
    monkeypatch.setenv("CG_DATA_DIR", str(tmp_path / "dst"))
    monkeypatch.setenv("CG_DATABASE_URL", empty)
    get_settings.cache_clear()
    r = runner.invoke(app, ["db", "restore", str(archive), "--yes"])
    get_settings.cache_clear()
    assert r.exit_code == 0, r.output
    assert json.loads(r.output.strip().splitlines()[-1])["audit_ok"] is True
