"""In-app rate limiting (public demo on hosts without nginx), env-provided checkpoint key, `keys generate`."""

from __future__ import annotations

import base64
import os
import stat
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from causalgate.app import create_app
from causalgate.cli import app as cli
from causalgate.config import Settings
from causalgate.ratelimit import ZONES, RateLimitMiddleware, TokenBuckets, client_of, zone_for
from causalgate.security.keys import KeyConfigurationError, load_keyring
from tests.conftest import make_settings


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_zones_mirror_the_nginx_edge() -> None:
    assert zone_for("POST", "/api/auth/demo-login") is ZONES["login"]
    assert zone_for("POST", "/api/scenarios/mcp-rug-pull/execute") is ZONES["execute"]
    assert zone_for("POST", "/api/scenario-executions/sx_1/replay") is ZONES["execute"]
    assert zone_for("GET", "/api/scenario-executions/sx_1/evidence") is ZONES["evidence"]
    assert zone_for("POST", "/api/benchmark-runs") is ZONES["benchmark"]
    assert zone_for("GET", "/api/benchmark-runs") is ZONES["api"]  # listing is ordinary API traffic
    assert zone_for("GET", "/api/events/stream") is ZONES["stream"]
    assert zone_for("GET", "/api/me") is ZONES["api"]
    assert zone_for("GET", "/health") is None and zone_for("GET", "/assets/app.js") is None


def test_token_bucket_burst_then_refill() -> None:
    clock = FakeClock()
    b = TokenBuckets(clock=clock)
    z = ZONES["login"]  # 10/min, burst 6
    assert all(b.take(z, "1.2.3.4") == 0 for _ in range(z.burst))
    wait = b.take(z, "1.2.3.4")
    assert 5.9 < wait <= 6.0  # one token every 6 s
    assert b.take(z, "5.6.7.8") == 0  # other clients are unaffected
    clock.t += 6.0
    assert b.take(z, "1.2.3.4") == 0


def test_memory_is_bounded() -> None:
    b = TokenBuckets(max_keys=100)
    for i in range(1000):
        b.take(ZONES["api"], f"10.0.{i // 256}.{i % 256}")
    assert len(b._b) == 100


def test_client_address_from_the_trusted_hop_cannot_be_forged() -> None:
    scope = {"client": ("10.0.0.9", 5000), "headers": [(b"x-forwarded-for", b"6.6.6.6, 203.0.113.7")]}
    assert client_of(scope, 0) == "10.0.0.9"  # no proxy trusted: the socket peer
    assert client_of(scope, 1) == "203.0.113.7"  # the entry our own edge appended, not the client-supplied one
    assert client_of({"client": ("10.0.0.9", 1), "headers": []}, 1) == "10.0.0.9"
    # Render: Cloudflare in front, X-Forwarded-For only appended to - the edge's own header is the trustworthy one
    cf = {"client": ("10.0.0.9", 1), "headers": [(b"x-forwarded-for", b"6.6.6.6, 198.51.100.4, 104.22.17.40"),
                                                (b"cf-connecting-ip", b"198.51.100.4")]}  # fmt: skip
    assert client_of(cf, 0, b"cf-connecting-ip") == "198.51.100.4"
    assert (
        client_of({"client": ("10.0.0.9", 1), "headers": []}, 0, b"cf-connecting-ip") == "10.0.0.9"
    )  # header absent


@pytest.fixture()
def limited(tmp_path):
    app = create_app(make_settings(tmp_path, live_environment_enabled=False, public_demo=True), background=False)
    with TestClient(app) as tc:
        yield app, tc


def test_public_demo_turns_the_limiter_on_and_returns_429(limited) -> None:
    app, tc = limited
    assert any(m.cls is RateLimitMiddleware for m in app.user_middleware)
    codes = [tc.post("/api/auth/demo-login", json={"username": "sam.security"}).status_code for _ in range(8)]
    assert codes[: ZONES["login"].burst] == [200] * ZONES["login"].burst
    assert codes[-1] == 429
    r = tc.post("/api/auth/demo-login", json={"username": "sam.security"})
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    assert r.json()["error"]["code"] == "RATE_LIMITED"
    assert tc.get("/health").status_code == 200  # health checks are never limited


def test_limiter_is_off_for_operator_deployments_unless_asked(tmp_path) -> None:
    app = create_app(make_settings(tmp_path / "a"), background=False)
    assert not any(m.cls is RateLimitMiddleware for m in app.user_middleware)
    app = create_app(make_settings(tmp_path / "b", rate_limit="on"), background=False)
    assert any(m.cls is RateLimitMiddleware for m in app.user_middleware)
    app = create_app(make_settings(tmp_path / "c", live_environment_enabled=False, public_demo=True,
                                   rate_limit="off"), background=False)  # fmt: skip
    assert not any(m.cls is RateLimitMiddleware for m in app.user_middleware)


# ------------------------------------------------------------------ keys for hosts that only offer env variables
def _prod(tmp: Path, **kw) -> Settings:
    return Settings(env="production", data_dir=tmp, **kw)


def test_keys_generate_env_output_loads_in_production(tmp_path) -> None:
    r = CliRunner().invoke(cli, ["keys", "generate", "--env"])
    assert r.exit_code == 0, r.output
    env = dict(line.split("=", 1) for line in r.output.strip().splitlines())
    assert set(env) == {"CG_AUDIT_HMAC_KEY", "CG_SESSION_SECRET", "CG_CHECKPOINT_PRIVATE_KEY_B64"}
    assert env["CG_AUDIT_HMAC_KEY"] != env["CG_SESSION_SECRET"]
    ring = load_keyring(_prod(tmp_path, audit_hmac_key=env["CG_AUDIT_HMAC_KEY"],
                              session_secret=env["CG_SESSION_SECRET"],
                              checkpoint_private_key_b64=env["CG_CHECKPOINT_PRIVATE_KEY_B64"]))  # fmt: skip
    assert ring.sources == {"audit_hmac": "environment", "session": "environment", "checkpoint": "environment"}
    sig = ring.checkpoint_private.sign(b"head")
    ring.checkpoint_public.verify(sig, b"head")


def test_keys_generate_files_are_private_and_never_overwritten(tmp_path) -> None:
    out = tmp_path / "keys"
    assert CliRunner().invoke(cli, ["keys", "generate", "--out", str(out)]).exit_code == 0
    for name in ("audit_hmac.key", "session.key", "checkpoint_ed25519.pem"):
        assert stat.S_IMODE(os.stat(out / name).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o700
    again = CliRunner().invoke(cli, ["keys", "generate", "--out", str(out)])
    assert again.exit_code != 0 and "refusing to overwrite" in again.output
    assert CliRunner().invoke(cli, ["keys", "generate"]).exit_code != 0  # one of --out / --env is required


def test_bad_env_checkpoint_key_fails_closed(tmp_path) -> None:
    common = {
        "audit_hmac_key": "a" * 8 + "Zx9!kQ2#mP7@vL4$wR6%tY1^uI3&oE5*",
        "session_secret": "s" * 4 + "B8n?cX3)jH6(gF2-dS9+aW1=qZ7~eR4]",
    }
    with pytest.raises(KeyConfigurationError, match="base64-encoded PEM"):
        load_keyring(_prod(tmp_path / "x", checkpoint_private_key_b64="not-base64!", **common))
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key

    ec_pem = generate_private_key(SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(KeyConfigurationError, match="Ed25519"):
        load_keyring(_prod(tmp_path / "y", checkpoint_private_key_b64=base64.b64encode(ec_pem).decode(), **common))
