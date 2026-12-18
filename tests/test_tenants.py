"""Silo tenant provisioning bundle."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest
import yaml

from causalgate.config import Settings
from causalgate.security.keys import load_keyring
from causalgate.tenants import provision

BASE = Path(__file__).resolve().parent.parent / "k8s" / "causalgate.yaml"


def test_bundle_is_isolated_secret_free_and_production_valid(tmp_path) -> None:
    meta = provision("acme-co", tmp_path, "tenants.example.com", BASE)
    root = Path(meta["path"])
    secrets_dir = root / "secrets"
    for f in secrets_dir.iterdir():
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
    docs = list(yaml.safe_load_all((root / "k8s" / "tenant.yaml").read_text()))
    assert {d["metadata"].get("namespace", d["metadata"]["name"]) for d in docs} == {"cg-acme-co"}
    assert all(d["metadata"]["labels"]["causalgate.io/tenant"] == "acme-co" for d in docs)
    manifest = (root / "k8s" / "tenant.yaml").read_text()
    for f in secrets_dir.iterdir():
        assert f.read_bytes().strip().decode() not in manifest  # no secret value in any manifest
    assert "acme-co.tenants.example.com" in manifest and "causalgate.example.com" not in manifest
    assert any(d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "deny-other-tenants" for d in docs)
    # the generated keys satisfy the production key policy
    s = Settings(env="production", data_dir=tmp_path / "data", audit_hmac_key_file=secrets_dir / "audit_hmac.key",
                 session_secret=(secrets_dir / "session.key").read_text(),
                 checkpoint_private_key_file=secrets_dir / "checkpoint_ed25519.pem")  # fmt: skip
    kr = load_keyring(s)
    assert kr.checkpoint_key_id == meta["checkpoint_key_id"] and kr.audit_key_id == meta["audit_key_id"]
    # a second tenant gets different keys; an existing bundle is never overwritten
    other = provision("globex", tmp_path, "tenants.example.com", BASE)
    assert (
        other["audit_key_id"] != meta["audit_key_id"] and other["checkpoint_key_id"] != meta["checkpoint_key_id"]
    )
    with pytest.raises(FileExistsError):
        provision("acme-co", tmp_path, "tenants.example.com", BASE)


@pytest.mark.parametrize("bad", ["A", "acme_co", "-acme", "x" * 40, "acme-"])
def test_invalid_tenant_names_are_refused(tmp_path, bad) -> None:
    with pytest.raises(ValueError):
        provision(bad, tmp_path, "tenants.example.com", BASE)
