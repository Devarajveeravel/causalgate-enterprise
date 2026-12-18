"""Audit checkpoints signed inside a PKCS#11 token (SoftHSM2). Skipped, with the reason, when SoftHSM2 or
python-pkcs11 is not installed (the CI image installs both)."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives import serialization

MODULE = next((p for p in ("/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so")
               if os.path.exists(p)), None)  # fmt: skip
pkcs11 = pytest.importorskip("pkcs11", reason="python-pkcs11 not installed")
pytestmark = pytest.mark.skipif(not (MODULE and shutil.which("softhsm2-util")), reason="SoftHSM2 not installed")


@pytest.fixture
def token(tmp_path, monkeypatch):
    conf = tmp_path / "softhsm2.conf"
    (tmp_path / "tokens").mkdir()
    conf.write_text(
        f"directories.tokendir = {tmp_path / 'tokens'}\nobjectstore.backend = file\nlog.level = ERROR\n"
    )
    monkeypatch.setenv("SOFTHSM2_CONF", str(conf))
    subprocess.run(["softhsm2-util", "--init-token", "--free", "--label", "cg", "--pin", "4321", "--so-pin", "8765"],
                   check=True, capture_output=True)  # fmt: skip
    return {"checkpoint_signer": "pkcs11", "pkcs11_module_path": MODULE, "pkcs11_token_label": "cg",
            "pkcs11_pin": "4321"}  # fmt: skip


def test_checkpoints_are_signed_in_the_token_and_verify(token, tmp_path) -> None:
    from causalgate.container import Container
    from causalgate.governance.anchors import build_anchor, verify_with_anchors
    from causalgate.security.pkcs11_signer import Pkcs11Ed25519Signer, generate_keypair
    from tests.conftest import make_settings

    pub = generate_keypair(MODULE, "cg", "causalgate-checkpoint", "4321")
    with pytest.raises(ValueError, match="already exists"):
        generate_keypair(MODULE, "cg", "causalgate-checkpoint", "4321")
    c = Container(make_settings(tmp_path / "d", **token))
    c.db.upgrade()
    assert isinstance(c.keys.checkpoint_private, Pkcs11Ed25519Signer) and c.keys.sources["checkpoint"] == "pkcs11"
    assert c.keys.checkpoint_public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) == pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    for i in range(5):
        c.audit.append("u", "t.e", "x", str(i), {"i": i})
    cp = c.audit.create_checkpoint()
    rep = c.audit.verify()
    assert rep["ok"] and rep["checkpoints"][-1]["signature_valid"]
    assert verify_with_anchors(c.audit, [build_anchor(c.audit, cp, "live") | {"file": "a"}])["ok"]
    assert not list((tmp_path / "d").rglob("checkpoint_ed25519.pem"))  # no file key was created
    c.db.dispose()


def test_missing_or_wrong_pkcs11_config_fails_closed(token, tmp_path) -> None:
    from causalgate.container import Container
    from causalgate.security.keys import KeyConfigurationError
    from tests.conftest import make_settings

    with pytest.raises(KeyConfigurationError, match="CG_PKCS11_PIN"):
        Container(make_settings(tmp_path / "a", **{**token, "pkcs11_pin": None}))
    with pytest.raises(KeyConfigurationError, match="unavailable"):  # no key with that label in the token
        Container(make_settings(tmp_path / "b", **token, pkcs11_key_label="does-not-exist"))
