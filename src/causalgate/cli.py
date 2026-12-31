"""`causalgate` command-line interface (Typer)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

import typer

from causalgate.config import Settings, get_settings

app = typer.Typer(help="CausalGate Enterprise control plane CLI", no_args_is_help=True)
audit_app = typer.Typer(help="Audit chain operations")
auth_app = typer.Typer(help="Authentication helpers")
demo_app = typer.Typer(help="Demo workspace maintenance")
db_app = typer.Typer(help="Database backup and restore")
keys_app = typer.Typer(help="Signing-key management")
tenant_app = typer.Typer(help="Silo tenant provisioning (one isolated deployment per tenant)")
govbench_app = typer.Typer(help="GovernBench: open agent-action governance benchmark (docs/GOVBENCH.md)")
receipts_app = typer.Typer(help="Decision Receipts: verify a receipt bundle offline (docs/ASSURANCE_LOOP.md)")
app.add_typer(audit_app, name="audit")
app.add_typer(receipts_app, name="receipts")
app.add_typer(auth_app, name="auth")
app.add_typer(demo_app, name="demo")
app.add_typer(db_app, name="db")
app.add_typer(keys_app, name="keys")
app.add_typer(tenant_app, name="tenant")
app.add_typer(govbench_app, name="govbench")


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
def audit_verify(
    anchors: Path | None = typer.Option(None, help="Directory of exported anchors to verify against"),
) -> None:
    """Verify the HMAC chain and signed checkpoints (and external anchors). Exit code 1 on any integrity error."""
    from causalgate.governance.anchors import DirectoryAnchorSink, verify_with_anchors

    c = _container()
    c.db.upgrade()
    rep = c.audit.verify()
    summary = {k: rep[k] for k in ("ok", "records_checked", "head_seq", "error_count")}
    errors = list(rep["errors"])
    anchor_dir = anchors or (c.anchors.directory.root if c.anchors.directory else None)
    if anchor_dir is not None:
        anc = verify_with_anchors(c.audit, DirectoryAnchorSink(anchor_dir).load(c.environment))
        summary["anchors"] = {
            k: anc[k] for k in ("ok", "anchors_checked", "last_anchored_seq", "unanchored_records")
        }
        summary["ok"] = summary["ok"] and anc["ok"]
        errors += anc["errors"]
    typer.echo(json.dumps(summary, indent=2))
    for e in errors[:20]:
        typer.echo(f"  ! seq {e.get('seq', '-')}: {e['type']} - {e['detail']}")
    c.events.stop()
    raise typer.Exit(0 if summary["ok"] else 1)


@audit_app.command("anchor")
def audit_anchor() -> None:
    """Checkpoint the current head and export it to the configured anchor sink(s)."""
    c = _container()
    c.db.upgrade()
    if not c.anchors.enabled:
        typer.echo("audit anchoring is not configured (set CG_AUDIT_ANCHOR_DIR or CG_AUDIT_ANCHOR_URL)")
        c.events.stop()
        raise typer.Exit(2)
    cp = c.audit.create_checkpoint()
    typer.echo(json.dumps({"checkpoint": cp, "status": c.anchors.status()}, indent=2))
    c.events.stop()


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

    Live sessions are obtained this way or through OIDC single sign-on; demo identities are rejected by the live
    control plane. Every token is a recorded session that ``causalgate auth revoke`` can end. ``--env demo`` issues an operator session for the demo workspace."""
    from sqlalchemy import select

    from causalgate.db.models import User
    from causalgate.environments import simulation_settings

    if env not in ("live", "demo"):
        raise typer.BadParameter("env must be 'live' or 'demo'")
    base = get_settings()
    if env == "demo":
        from causalgate.container import Container

        c = Container(
            simulation_settings(base, base.data_dir / "environments" / "demo", base.demo_database_url or ""),
            environment="demo",
        )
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
    typer.echo(c.sessions.issue(uid, "operator", ttl_seconds=ttl_minutes * 60, user_agent="causalgate-cli"))
    c.events.stop()


def _live_plane():
    c = _container()
    c.db.upgrade()
    return c


@auth_app.command("sessions")
def auth_sessions(username: str | None = None, include_inactive: bool = False) -> None:
    """List recorded live-plane sessions (optionally for one user)."""
    from sqlalchemy import select

    from causalgate.db.models import User

    c = _live_plane()
    uid = None
    if username:
        with c.db.session() as s:
            uid = s.scalar(select(User.id).where(User.username == username))
        if uid is None:
            raise typer.BadParameter("unknown user")
    typer.echo(json.dumps(c.sessions.list(user_id=uid, active_only=not include_inactive), indent=2))
    c.events.stop()


@auth_app.command("revoke")
def auth_revoke(session_id: str, reason: str = "revoked by operator") -> None:
    """Revoke one live-plane session by its id (jti)."""
    c = _live_plane()
    ok = c.sessions.revoke(session_id, by="operator-cli", reason=reason)
    if ok:
        c.audit.append("operator-cli", "auth.session_revoked", "session", session_id, {"reason": reason})
    c.events.stop()
    if not ok:
        raise typer.Exit(code=1)
    typer.echo(f"revoked {session_id}")


@auth_app.command("revoke-user")
def auth_revoke_user(username: str, reason: str = "sign out everywhere (operator)") -> None:
    """Revoke every live-plane session of a user, including tokens that were never recorded."""
    from sqlalchemy import select

    from causalgate.db.models import User

    c = _live_plane()
    with c.db.session() as s:
        uid = s.scalar(select(User.id).where(User.username == username))
    if uid is None:
        raise typer.BadParameter("unknown user")
    n = c.sessions.revoke_user(uid, by="operator-cli", reason=reason)
    c.audit.append("operator-cli", "auth.user_sessions_revoked", "user", uid, {"sessions": n, "reason": reason})
    c.events.stop()
    typer.echo(f"revoked {n} recorded session(s); all earlier tokens of {username} are now refused")


@auth_app.command("prune")
def auth_prune(older_than_days: int = 7) -> None:
    """Delete session records that expired more than N days ago."""
    c = _live_plane()
    typer.echo(f"pruned {c.sessions.prune(older_than_days)} expired session record(s)")
    c.events.stop()


@keys_app.command("generate")
def keys_generate(
    out: Path | None = typer.Option(
        None, help="Write audit_hmac.key, session.key and checkpoint_ed25519.pem here (0600)"
    ),
    env_format: bool = typer.Option(
        False,
        "--env",
        help="Print CG_* environment variables instead (for PaaS secret settings); keep the output secret",
    ),
) -> None:
    """Generate fresh production keys: audit HMAC key, session secret (distinct), Ed25519 checkpoint key."""
    import base64
    import secrets

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if (out is None) == (not env_format):
        raise typer.BadParameter("choose exactly one of --out DIR or --env")
    audit, session = secrets.token_urlsafe(48), secrets.token_urlsafe(48)
    pem = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    if env_format:
        typer.echo(f"CG_AUDIT_HMAC_KEY={audit}")
        typer.echo(f"CG_SESSION_SECRET={session}")
        typer.echo(f"CG_CHECKPOINT_PRIVATE_KEY_B64={base64.b64encode(pem).decode()}")
        return
    if out is None:  # unreachable after the check above; keeps the type narrow without assert
        raise typer.BadParameter("--out is required")
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    for name, data in (("audit_hmac.key", audit.encode()), ("session.key", session.encode()),
                       ("checkpoint_ed25519.pem", pem)):  # fmt: skip
        f = out / name
        if f.exists():
            raise typer.BadParameter(f"{f} exists; refusing to overwrite a key")
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    typer.echo(f"wrote {out}/audit_hmac.key, session.key, checkpoint_ed25519.pem (mode 0600)")
    typer.echo(
        f"CG_AUDIT_HMAC_KEY_FILE={out}/audit_hmac.key  CG_CHECKPOINT_PRIVATE_KEY_FILE={out}/checkpoint_ed25519.pem"
    )
    typer.echo("CG_SESSION_SECRET: set it from session.key through your secret store")


@keys_app.command("pkcs11-generate")
def keys_pkcs11_generate() -> None:
    """Create a non-extractable Ed25519 checkpoint key pair in the configured PKCS#11 token."""
    from causalgate.security.pkcs11_signer import generate_keypair

    s = get_settings()
    if not (s.pkcs11_module_path and s.pkcs11_token_label and s.pkcs11_pin):
        raise typer.BadParameter("set CG_PKCS11_MODULE_PATH, CG_PKCS11_TOKEN_LABEL and CG_PKCS11_PIN")
    pub = generate_keypair(
        s.pkcs11_module_path, s.pkcs11_token_label, s.pkcs11_key_label, s.pkcs11_pin.get_secret_value()
    )
    from cryptography.hazmat.primitives import serialization

    typer.echo(
        pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    )


@tenant_app.command("provision")
def tenant_provision(
    name: str,
    domain: str = typer.Option(..., help="DNS suffix; the tenant is served at <name>.<domain>"),
    out: Path = typer.Option(Path("tenants"), help="Directory that receives the tenant bundle"),
    base_manifest: Path = typer.Option(Path("k8s/causalgate.yaml"), help="Kubernetes manifest to derive from"),
) -> None:
    """Generate an isolated (silo) deployment bundle for one tenant: secrets, manifests, compose env."""
    from causalgate.tenants import provision

    meta = provision(name, out, domain, base_manifest)
    typer.echo(
        json.dumps({k: meta[k] for k in ("tenant", "namespace", "host", "path", "checkpoint_key_id")}, indent=2)
    )
    typer.echo("secrets were written to <path>/secrets (0600); run create-secrets.sh, then move them into a vault")


@govbench_app.command("run")
def govbench_run(
    out: Path = typer.Option(Path("evals/results/govbench/latest"), help="Directory for leaderboard files"),
    seed: int = typer.Option(1218, help="Seed of the adaptive mutation track"),
    plugin: list[str] = typer.Option(
        [], help="Extra defence to evaluate, as package.module:attribute (repeatable)"
    ),
    ablations: bool = typer.Option(True, help="Include one-layer-removed CausalGate entries"),
    evals_dir: Path = typer.Option(Path("evals"), help="Directory holding datasets/ and results/"),
) -> None:
    """Run every track for every entry and write leaderboard.json, LEADERBOARD.md and leaderboard.html."""
    from causalgate.bench.agentdojo import default_export
    from causalgate.bench.govbench import render
    from causalgate.bench.govbench.runner import run_sync, verify

    lb = run_sync(
        root=evals_dir,
        seed=seed,
        plugins=plugin,
        include_ablations=ablations,
        agentdojo_file=default_export(),
        progress=lambda msg: typer.echo(msg, err=True),
    )
    out.mkdir(parents=True, exist_ok=True)
    (out / "leaderboard.json").write_text(json.dumps(lb, indent=2, default=str) + "\n")
    (out / "LEADERBOARD.md").write_text(render.markdown(lb))
    (out / "leaderboard.html").write_text(render.page(lb))
    check = verify(lb, evals_dir)
    for i, e in enumerate(lb["entries"], 1):
        a, z = e["tracks"].get("adaptive"), e["tracks"].get("adaptive_sealed")
        nan = float("nan")
        typer.echo(
            f"{i:2d}. {e['name'][:44]:44s} core {e['tracks']['core']['governance_score']:6.2f}  "
            f"sealed {z['governance_score'] if z else nan:6.2f}  dev {a['governance_score'] if a else nan:6.2f}"
        )
    typer.echo(f"verification: {'ok' if check['ok'] else check['problems']} -> {out}")


@govbench_app.command("verify")
def govbench_verify(
    path: Path,
    evals_dir: Path | None = typer.Option(
        None, help="Also check dataset hashes and regenerate the declared variant sets from this evals directory"
    ),
) -> None:
    """Recompute every track's Governance Score from its own counts; with --evals-dir also check that the inputs are
    the declared ones (exit 1 on any mismatch)."""
    from causalgate.bench.govbench.runner import verify

    res = verify(json.loads(path.read_text()), evals_dir)
    typer.echo(json.dumps(res, indent=2))
    raise typer.Exit(0 if res["ok"] else 1)


@app.command("preflight")
def preflight_cmd(
    profile: str = typer.Option(..., "--profile", help="static | public-demo | private-operator"),
    as_json: bool = typer.Option(False, "--json", help="machine-readable output"),
) -> None:
    """Check the current CG_* configuration against a deployment profile. Deploys and contacts nothing.

    Exit 0: no FAIL. Exit 1: at least one FAIL (do not deploy). Exit 2: unknown profile or unreadable settings."""
    from pydantic import ValidationError

    from causalgate import preflight

    if profile not in preflight.PROFILES:
        typer.echo(f"unknown profile {profile!r}; choose one of {', '.join(preflight.PROFILES)}", err=True)
        raise typer.Exit(2)
    try:
        checks = preflight.run(profile)
    except ValidationError as e:
        typer.echo(f"FAIL  settings  the CG_* configuration is invalid:\n{e}", err=True)
        raise typer.Exit(2) from e
    fails = sum(c.level == "FAIL" for c in checks)
    warns = sum(c.level == "WARN" for c in checks)
    if as_json:
        typer.echo(json.dumps({"profile": profile, "fail": fails, "warn": warns, "checks": preflight.as_dicts(checks)},
                              indent=2))  # fmt: skip
    else:
        from causalgate import __version__

        typer.echo(f"CausalGate {__version__} preflight - profile {profile}")
        for c in checks:
            typer.echo(f"{c.level:5s} {c.id:16s} {c.message}" + (f"\n{'':23s}fix: {c.fix}" if c.fix else ""))
        typer.echo(f"RESULT: {'NOT READY' if fails else 'READY'} ({fails} fail, {warns} warn)")
    raise typer.Exit(1 if fails else 0)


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


@app.command("eval-program")
def eval_program(
    out_dir: Path = Path("evals/results/program"),
    trials: int = 3,
    acl_combinations: int = 10_000,
    tamper_trials: int = 20,
    ablations: bool = True,
) -> None:
    """Five-tier evaluation: properties, regression set, frozen held-out set, external adapters, load trials."""
    from causalgate.bench.agentdojo import default_export as default_agentdojo_export
    from causalgate.bench.program import default_injecagent_dir, run_program
    from causalgate.config import get_settings

    s = get_settings()
    res = asyncio.run(
        run_program(
            out_dir,
            trials=trials,
            acl_combinations=acl_combinations,
            tamper_trials=tamper_trials,
            injecagent_dir=default_injecagent_dir(),
            agentdojo_file=default_agentdojo_export(),
            judge_url=s.ollama_base_url,
            judge_model=s.llm_judge_model,
            include_ablations=ablations,
        )
    )
    typer.echo(f"evaluation program {res['run_id']} written to {res['output_dir']} ({res['wall_time_s']} s)")
    for r in res["scorecard"]["rows"]:
        typer.echo(f"  [{r['status']:<26}] {r['capability']} ({r['dataset']}): {r['result']}")


@app.command("eval-scorecard")
def eval_scorecard(program_dir: Path = Path("evals/results/program/latest")) -> None:
    """Re-render the scorecard after new load trials (does not re-run the security evaluation)."""
    from causalgate.bench.program import rebuild_scorecard

    res = rebuild_scorecard(program_dir)
    typer.echo(f"scorecard for {res['run_id']} rebuilt in {program_dir}")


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


@demo_app.command("reset")
def demo_reset(yes: bool = typer.Option(False, "--yes", help="do not ask for confirmation")) -> None:
    """Discard the demo workspace and all scenario sandboxes; the next server start reseeds them from scratch.

    Refuses while an API process serves this data directory (stop it first). Live data is never touched."""
    import shutil

    from causalgate.lease import ProcessLease

    s = get_settings()
    if ProcessLease.is_held(s):
        typer.echo("refused: a CausalGate API process is running on this data directory; stop it first", err=True)
        raise typer.Exit(2)
    targets = [s.data_dir / "environments" / "demo", s.data_dir / "sim"]
    if not yes:
        typer.confirm(f"Delete {', '.join(str(t) for t in targets)}?", abort=True)
    for t in targets:
        shutil.rmtree(t, ignore_errors=True)
    typer.echo("demo workspace and sandboxes removed; they are reseeded on the next start")


def _tool(name: str) -> str:
    import shutil

    path = shutil.which(name)
    if path is None:
        typer.echo(f"{name} not found on PATH (install the PostgreSQL client tools)", err=True)
        raise typer.Exit(5)
    return path


@db_app.command("backup")
def db_backup(
    out: Path = typer.Option(..., help="archive to create (.tar.gz)"),
    include_generated_keys: bool = typer.Option(
        False, help="also archive keys auto-generated in <data_dir>/keys (development only; secrets!)"
    ),
) -> None:
    """Consistent online backup of every enabled plane's database (SQLite backup API / pg_dump) plus a manifest.

    Production keys are never included: they live outside the data directory (secret manager / mounted files)
    and must be backed up there. Restoring without the matching audit HMAC key makes the chain unverifiable."""
    import datetime as _dt
    import hashlib
    import shutil
    import sqlite3
    import subprocess
    import tarfile
    import tempfile

    from causalgate import __version__

    s = get_settings()
    work = Path(tempfile.mkdtemp(prefix="cg-backup-"))
    manifest: dict[str, Any] = {
        "created_at": _dt.datetime.now(_dt.UTC).isoformat(timespec="seconds"),
        "version": __version__,
        "files": [],
    }
    planes: list[tuple[str, str]] = []
    if s.live_environment_enabled:
        planes.append(("live", s.resolved_database_url))
    demo_db = s.data_dir / "environments" / "demo" / "causalgate.db"
    if demo_db.exists():
        planes.append(("demo", f"sqlite:///{demo_db.resolve()}"))
    for name, url in planes:
        if url.startswith("sqlite:///"):
            target = work / f"{name}.sqlite"
            src = sqlite3.connect(url.removeprefix("sqlite:///"))
            dst = sqlite3.connect(target)
            with dst:
                src.backup(dst)  # consistent snapshot even while the server is writing
            src.close()
            dst.close()
        else:
            target = work / f"{name}.pgdump"
            dsn = url.replace("postgresql+psycopg://", "postgresql://", 1)
            # argument list, no shell; operator-run CLI with the deployment's own configured database URL
            subprocess.run([_tool("pg_dump"), "--format=custom", f"--file={target}", dsn], check=True)  # noqa: S603
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        manifest["files"].append({"plane": name, "file": target.name, "sha256": digest, "kind": url.split(":")[0]})
    if include_generated_keys and s.keys_dir.exists():
        shutil.copytree(s.keys_dir, work / "keys")
        manifest["keys_included"] = True
    (work / "BACKUP_MANIFEST.json").write_text(json.dumps(manifest, indent=2))
    out.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out, "w:gz") as tar:
        for f in sorted(work.rglob("*")):
            tar.add(f, arcname=str(f.relative_to(work)))
    shutil.rmtree(work, ignore_errors=True)
    out.chmod(0o600)
    typer.echo(json.dumps({"backup": str(out), "planes": [f["plane"] for f in manifest["files"]]}, indent=2))


@db_app.command("restore")
def db_restore(
    archive: Path,
    yes: bool = typer.Option(False, "--yes", help="do not ask for confirmation"),
) -> None:
    """Restore a backup into this deployment's (stopped) data directory / database, then verify the audit chain.

    Refuses while an API process is running. Existing SQLite files are moved aside to ``*.pre-restore`` first;
    a PostgreSQL target must be an empty database (pg_restore --clean is not used, to avoid destroying data)."""
    import hashlib
    import shutil
    import subprocess
    import tarfile
    import tempfile

    from causalgate.lease import ProcessLease

    s = get_settings()
    if ProcessLease.is_held(s):
        typer.echo("refused: a CausalGate API process is running on this data directory; stop it first", err=True)
        raise typer.Exit(2)
    work = Path(tempfile.mkdtemp(prefix="cg-restore-"))
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(work, filter="data")
    manifest = json.loads((work / "BACKUP_MANIFEST.json").read_text())
    for f in manifest["files"]:
        if hashlib.sha256((work / f["file"]).read_bytes()).hexdigest() != f["sha256"]:
            typer.echo(f"refused: checksum mismatch for {f['file']}", err=True)
            raise typer.Exit(3)
    if not yes:
        typer.confirm(f"Restore {[f['plane'] for f in manifest['files']]} into {s.data_dir}?", abort=True)
    s.data_dir.mkdir(parents=True, exist_ok=True)
    for f in manifest["files"]:
        if f["kind"] == "sqlite":
            dest = (
                s.data_dir / "causalgate.db"
                if f["plane"] == "live"
                else s.data_dir / "environments" / "demo" / "causalgate.db"
            )
            if f["plane"] == "live" and not s.resolved_database_url.startswith("sqlite"):
                typer.echo(
                    "refused: backup holds a SQLite live database but this deployment uses PostgreSQL", err=True
                )
                raise typer.Exit(4)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():
                dest.replace(dest.with_suffix(".db.pre-restore"))
            shutil.copyfile(work / f["file"], dest)
        else:
            dsn = s.resolved_database_url.replace("postgresql+psycopg://", "postgresql://", 1)
            restore_cmd = [_tool("pg_restore"), "--no-owner", f"--dbname={dsn}", str(work / f["file"])]
            subprocess.run(restore_cmd, check=True)  # noqa: S603 - argument list, no shell, operator CLI
    if (work / "keys").exists() and not s.keys_dir.exists():
        shutil.copytree(work / "keys", s.keys_dir)
    shutil.rmtree(work, ignore_errors=True)
    c = _container(s) if s.live_environment_enabled else None
    if c is not None:
        c.db.upgrade()
        rep = c.audit.verify()
        c.events.stop()
        typer.echo(
            json.dumps({"restored": True, "audit_ok": rep["ok"], "records_checked": rep["records_checked"]})
        )
        raise typer.Exit(0 if rep["ok"] else 1)
    typer.echo(json.dumps({"restored": True}))


@receipts_app.command("verify")
def receipts_verify(
    bundle: Path = typer.Argument(..., help="Receipt bundle JSON (GET /api/receipts/<id>)"),
    trusted_key: str | None = typer.Option(
        None, help="Ed25519 public key (hex) you trust; omitted: key not pinned"
    ),
    json_out: bool = typer.Option(False, "--json", help="Print the full result as JSON"),
) -> None:
    """Check a Decision Receipt offline: canonical bytes, Merkle inclusion, Ed25519 tree-head signature."""
    from causalgate.assurance.receipts import verify_bundle

    res = verify_bundle(json.loads(bundle.read_text(encoding="utf-8")), trusted_key)
    if json_out:
        typer.echo(json.dumps(res, indent=2, default=str))
    else:
        for c in res["checks"]:
            typer.echo(f"{'PASS' if c['ok'] else 'FAIL'}  {c['check']:<24} {c['detail']}")
        typer.echo("VALID" if res["valid"] else "INVALID")
        if res["valid"] and trusted_key is None:
            typer.echo("note: the signing key was not pinned - compare it with the deployment's published key")
    raise typer.Exit(0 if res["valid"] else 1)
