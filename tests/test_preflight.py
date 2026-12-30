"""`causalgate preflight`: unsafe deployment settings are reported before anything is deployed (1.3.2, F-07)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from causalgate import preflight
from causalgate.cli import app as cli
from causalgate.config import Settings

K1, K2 = "a" * 48, "b" * 48


def _s(**kw) -> Settings:
    base = {"env": "production", "data_dir": "/srv/causalgate", "cors_origins": []}
    return Settings(_env_file=None, **(base | kw))  # type: ignore[call-arg]


def _demo(**kw) -> Settings:
    good = {"public_demo": True, "live_environment_enabled": False, "demo_mode": True,
            "rate_limit_client_ip_header": "cf-connecting-ip"}  # fmt: skip
    return _s(**(good | kw))


def _levels(checks) -> dict[str, str]:
    return {c.id: c.level for c in checks}


def test_render_public_demo_settings_are_ready() -> None:
    checks = preflight.run("public-demo", _demo(), {"RENDER": "true"})
    assert not [c for c in checks if c.level == "FAIL"], checks
    lv = _levels(checks)
    assert lv["live-plane"] == "PASS" and lv["rate-limit"] == "PASS" and lv["storage"] == "NOTE"


@pytest.mark.parametrize(
    ("settings", "env", "check_id", "level"),
    [
        ({"live_environment_enabled": True}, {}, "live-plane", "FAIL"),
        ({"public_demo": False}, {}, "public-demo", "FAIL"),
        ({"live_scenarios_enabled": True}, {}, "live-scenarios", "FAIL"),
        ({"env": "development"}, {}, "env", "FAIL"),
        ({"cors_origins": ["*"]}, {}, "cors", "FAIL"),
        ({"cors_origins": ["http://localhost:5173"]}, {}, "cors", "WARN"),
        ({"mcp_allowed_hosts": ["*"]}, {}, "mcp-origin", "FAIL"),
        ({}, {"FORWARDED_ALLOW_IPS": "*"}, "forwarded", "FAIL"),
        ({}, {"WEB_CONCURRENCY": "4"}, "workers", "FAIL"),
        ({"rate_limit": "off"}, {}, "rate-limit", "WARN"),
        ({"rate_limit_client_ip_header": ""}, {}, "client-address", "WARN"),
        ({"rate_limit_client_ip_header": "x-real-ip"}, {"RENDER": "true"}, "client-address", "WARN"),
        ({"max_request_bytes": 0}, {}, "body-limit", "WARN"),
    ],
)
def test_unsafe_public_demo_settings_are_flagged(settings, env, check_id, level) -> None:
    assert _levels(preflight.run("public-demo", _demo(**settings), env)).get(check_id) == level


def test_private_operator_needs_explicit_separate_keys_and_durable_storage() -> None:
    lv = _levels(preflight.run("private-operator", _s(), {}))
    assert lv["session-secret"] == lv["audit-key"] == lv["checkpoint-key"] == "FAIL"
    same = _s(session_secret=K1, audit_hmac_key=K1, checkpoint_private_key_b64="eA==")
    assert _levels(preflight.run("private-operator", same, {}))["key-separation"] == "FAIL"
    short = _s(session_secret="short", audit_hmac_key=K2, checkpoint_private_key_b64="eA==")
    assert _levels(preflight.run("private-operator", short, {}))["session-secret"] == "FAIL"
    good = _s(session_secret=K1, audit_hmac_key=K2, checkpoint_private_key_b64="eA==", demo_mode=False)
    assert _levels(preflight.run("private-operator", good, {"RENDER": "true"}))["storage"] == "FAIL"
    checks = preflight.run("private-operator", good, {})
    lv = _levels(checks)
    assert not [c for c in checks if c.level == "FAIL"], checks
    assert lv["keys"] == "PASS" and lv["anchoring"] == "WARN" and lv["access"] == "WARN"
    assert (
        _levels(preflight.run("private-operator", good.model_copy(update={"public_demo": True}), {}))[
            "public-demo"
        ]
        == "FAIL"
    )


def test_distributed_control_on_sqlite_is_refused() -> None:
    s = _s(session_secret=K1, audit_hmac_key=K2, checkpoint_private_key_b64="eA==", distributed_control=True)
    assert _levels(preflight.run("private-operator", s, {}))["distributed-db"] == "FAIL"


def test_static_profile_checks_base_path_and_frontend_secrets() -> None:
    assert _levels(preflight.run("static", env={"CG_BASE_PATH": "/causalgate-enterprise/"}))["base-path"] == "PASS"
    assert _levels(preflight.run("static", env={"CG_BASE_PATH": "causalgate"}))["base-path"] == "FAIL"
    assert _levels(preflight.run("static", env={"VITE_API_SECRET": "x"}))["frontend-secrets"] == "FAIL"
    with pytest.raises(ValueError):
        preflight.run("saas")


def test_cli_exit_codes(monkeypatch, tmp_path) -> None:
    runner = CliRunner()
    assert runner.invoke(cli, ["preflight", "--profile", "multi-tenant"]).exit_code == 2
    for k, v in {"CG_ENV": "production", "CG_PUBLIC_DEMO": "true", "CG_LIVE_ENVIRONMENT_ENABLED": "false",
                 "CG_DEMO_MODE": "true", "CG_CORS_ORIGINS": "[]", "CG_DATA_DIR": str(tmp_path),
                 "CG_RATE_LIMIT_CLIENT_IP_HEADER": "cf-connecting-ip"}.items():  # fmt: skip
        monkeypatch.setenv(k, v)
    ok = runner.invoke(cli, ["preflight", "--profile", "public-demo", "--json"])
    assert ok.exit_code == 0, ok.output
    assert json.loads(ok.output)["fail"] == 0
    monkeypatch.setenv("CG_LIVE_ENVIRONMENT_ENABLED", "true")
    bad = runner.invoke(cli, ["preflight", "--profile", "public-demo"])
    assert bad.exit_code == 1 and "FAIL  live-plane" in bad.output and "NOT READY" in bad.output


def test_render_blueprint_passes_the_public_demo_preflight_without_warnings() -> None:
    """render.yaml is what Render deploys: its own settings, not hand-set ones, must pass (found 2026-12-30: the
    blueprint did not set CG_CORS_ORIGINS, so the development origins stayed allowed)."""
    import yaml

    root = Path(__file__).resolve().parents[1]
    service = yaml.safe_load((root / "render.yaml").read_text())["services"][0]
    env = {e["key"]: str(e["value"]) for e in service["envVars"]}
    assert service["plan"] == "free" and service["healthCheckPath"] == "/health"
    kw = {k[3:].lower(): v for k, v in env.items() if k.startswith("CG_")}
    kw["cors_origins"] = json.loads(kw["cors_origins"])
    checks = preflight.run("public-demo", Settings(_env_file=None, data_dir="/srv/x", **kw), {"RENDER": "true"})
    assert [c for c in checks if c.level in ("FAIL", "WARN")] == [], checks
