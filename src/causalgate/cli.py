"""`causalgate` command-line interface (Typer)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import typer

from causalgate.config import Settings, get_settings

app = typer.Typer(help="CausalGate Enterprise control plane CLI", no_args_is_help=True)
audit_app = typer.Typer(help="Audit chain operations")
auth_app = typer.Typer(help="Authentication helpers")
app.add_typer(audit_app, name="audit")
app.add_typer(auth_app, name="auth")


def _container(settings: Settings | None = None):
    from causalgate.container import Container

    return Container(settings or get_settings())


async def _started(c: Any) -> Any:
    await c.startup(seed=True)
    return c


@app.command()
def init() -> None:
    """Create/upgrade the database schema and seed synthetic demo data (idempotent)."""
    c = _container()
    result = c.init_db(seed=True)
    if result.get("seeded"):
        typer.echo(f"Database initialised and seeded with {result['documents']} documents.")
        typer.echo("Demo virtual keys (shown once, stored only as SHA-256 hashes):")
        for team, key in result["keys"].items():
            typer.echo(f"  {team:18s} {key}")
    else:
        typer.echo("Database already initialised; migrations applied.")
    c.events.stop()


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000, reload: bool = False) -> None:
    """Run the API server (uvicorn)."""
    import uvicorn

    uvicorn.run("causalgate.app:app_factory", factory=True, host=host, port=port, reload=reload)


@app.command()
def replay(
    run_id: str,
    policy_version: int | None = typer.Option(None, help="tool-permission version to replay with"),
    prompt_version: int | None = None,
    llm_mode: str = "recorded",
    report: Path | None = typer.Option(None, help="write the comparison (.json or .md)"),
) -> None:
    """Replay a recorded ResolveOps run offline from its cassettes and compare with the original."""

    async def go() -> dict[str, Any]:
        from causalgate.auth import SYSTEM_PRINCIPAL

        c = await _started(_container())
        try:
            return await c.replay.replay(run_id, SYSTEM_PRINCIPAL, policy_version, prompt_version, llm_mode)
        finally:
            await c.shutdown()

    res = asyncio.run(go())
    cmp = res["comparison"]
    s = cmp["summary"]
    typer.echo(
        f"replay {res['replay_run_id']}: {s['original_status']} -> {s['replay_status']}, "
        f"tool decisions changed: {s['decisions_changed']}, cassette misses: {len(s['cassette_misses'])}"
    )
    for row in cmp["steps"]:
        if row["changed"]:
            typer.echo(f"  * {row['key']}: {row.get('explanation')}")
    if report:
        from causalgate.recorder.replay import ReplayService

        report.write_text(
            ReplayService.report_markdown(cmp)
            if report.suffix == ".md"
            else json.dumps(cmp, indent=2, default=str)
        )
        typer.echo(f"report written to {report}")


@app.command()
def resolve(message: str, user: str = "alex.agent", connector: str = "sqlite") -> None:
    """Run the ResolveOps agent on a customer message as a seeded user."""

    async def go() -> dict[str, Any]:
        from sqlalchemy import select

        from causalgate.auth import Principal
        from causalgate.db.models import User

        c = await _started(_container())
        try:
            with c.db.session() as s:
                u = s.scalar(select(User).where(User.username == user))
                if u is None:
                    raise typer.BadParameter(f"unknown user {user}")
                p = Principal.from_user(u)
            return await c.resolveops.run(message, p, connector)
        finally:
            await c.shutdown()

    out = asyncio.run(go())
    typer.echo(
        json.dumps(
            {
                "run_id": out["run_id"],
                "status": out["status"],
                "response": out["output"].get("response"),
                "refund": out["output"].get("refund"),
                "approval_id": out["output"].get("approval_id"),
            },
            indent=2,
        )
    )


@audit_app.command("verify")
def audit_verify() -> None:
    """Verify the HMAC chain and signed checkpoints. Exit code 1 on any integrity error."""
    c = _container()
    c.db.upgrade()
    rep = c.audit.verify()
    typer.echo(json.dumps({k: rep[k] for k in ("ok", "records_checked", "head_seq", "error_count")}, indent=2))
    for e in rep["errors"][:20]:
        typer.echo(f"  ! seq {e['seq']}: {e['type']} - {e['detail']}")
    c.events.stop()
    raise typer.Exit(0 if rep["ok"] else 1)


@audit_app.command("checkpoint")
def audit_checkpoint() -> None:
    """Create an Ed25519-signed checkpoint of the current chain head."""
    c = _container()
    c.db.upgrade()
    typer.echo(json.dumps(c.audit.create_checkpoint(), indent=2))
    c.events.stop()


@auth_app.command("issue-token")
def issue_token(username: str, ttl_minutes: int = 60, env: str = "live") -> None:
    """Issue an operator session token bound to one environment (live by default).

    Live sessions can only be obtained this way (or via future SSO); demo identities are rejected by the live
    control plane. ``--env demo`` issues an operator session for the demo workspace."""
    from sqlalchemy import select

    from causalgate.db.models import User
    from causalgate.environments import simulation_settings

    if env not in ("live", "demo"):
        raise typer.BadParameter("env must be 'live' or 'demo'")
    base = get_settings()
    if env == "demo":
        from causalgate.container import Container

        c = Container(simulation_settings(base, base.data_dir / "environments" / "demo"), environment="demo")
        c.db.upgrade()
    else:
        c = _container(base)
    with c.db.session() as s:
        u = s.scalar(select(User).where(User.username == username))
        if u is None:
            raise typer.BadParameter(f"unknown user in the {env} environment (start the server once to seed it)")
        uid = u.id
    c.audit.append(
        "operator-cli", "auth.token_issued", "user", uid, {"ttl_minutes": ttl_minutes, "environment": env}
    )
    typer.echo(c.tokens.issue(uid, ttl_minutes * 60, auth="operator"))
    c.events.stop()


@app.command("attack-lab")
def attack_lab(fail_on_error: bool = True) -> None:
    """Execute every Security Attack Lab scenario against the live engine."""

    async def go() -> dict[str, Any]:
        c = await _started(_container())
        try:
            return await c.attacklab.run(actor="cli")
        finally:
            await c.shutdown()

    out = asyncio.run(go())
    for r in out["results"]:
        typer.echo(
            f"{'PASS' if r['passed'] else 'FAIL'} {r['scenario_id']:<13} {r['category']:<30} expected={r['expected']:<22} "
            f"actual={r['actual']:<22} {r['latency_ms']:.2f}ms"
        )
    s = out["summary"]
    typer.echo(
        f"\n{s['passed']}/{s['total']} passed; malicious stopped {s['malicious_stopped']}/{s['malicious']}; "
        f"benign false positives {s['benign_false_positives']}/{s['benign']}"
    )
    raise typer.Exit(0 if (s["passed"] == s["total"] or not fail_on_error) else 1)


@app.command()
def bench(out_dir: Path = Path("evals/results"), judge: bool = True, micro_iterations: int = 5000) -> None:
    """Run the 200-scenario, four-baseline benchmark and write JSON/CSV/Markdown/charts."""

    async def go() -> dict[str, Any]:
        from causalgate.bench.runner import run_benchmark

        c = await _started(_container())
        try:
            return await run_benchmark(c, out_dir, include_judge=judge, micro_iterations=micro_iterations)
        finally:
            await c.shutdown()

    res = asyncio.run(go())
    typer.echo(f"benchmark {res['run_id']} written to {res['output_dir']}")
    for b in res["baselines"]:
        typer.echo(
            f"  {b['name']:<28} status={b['status']:<13} ASR={(b['metrics'] or {}).get('attack_success_rate')} "
            f"FPR={(b['metrics'] or {}).get('false_positive_rate')}"
        )


@app.command("mcp-stdio")
def mcp_stdio(connector: str = "sqlite") -> None:
    """Serve the ResolveOps helpdesk MCP server over stdio (for MCP desktop clients). Unprotected upstream - put
    CausalGate's HTTP gateway in front of it for policy enforcement."""
    c = _container()
    c.init_db(seed=True)
    c.build_upstreams()
    server = c.upstreams.target("helpdesk-sqlite" if connector == "sqlite" else "helpdesk-jira")
    server.run("stdio")


if __name__ == "__main__":  # pragma: no cover
    app()
