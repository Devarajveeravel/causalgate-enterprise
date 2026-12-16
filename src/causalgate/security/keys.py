"""Key management.

Keys are *externalizable*: production deployments inject them via environment/secret mounts (Kubernetes secrets,
Vault agent, cloud KMS-exported files). In development a key is generated once into ``data/keys`` with 0600
permissions. In ``production`` the process refuses to start without explicitly provided keys.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from causalgate.config import Settings

log = logging.getLogger(__name__)


class KeyConfigurationError(RuntimeError):
    pass


def _key_id(material: bytes) -> str:
    return hashlib.sha256(material).hexdigest()[:12]


def _write_secret(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


@dataclass
class KeyRing:
    audit_hmac_key: bytes
    audit_key_id: str
    session_secret: bytes
    checkpoint_private: Ed25519PrivateKey
    checkpoint_key_id: str
    sources: dict[str, str]

    @property
    def checkpoint_public(self) -> Ed25519PublicKey:
        return self.checkpoint_private.public_key()

    def checkpoint_public_pem(self) -> str:
        return self.checkpoint_public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()


def _load_symmetric(
    settings: Settings, env_value: str | None, file_path: Path | None, default_name: str, label: str
) -> tuple[bytes, str]:
    if env_value:
        return env_value.encode("utf-8"), "environment"
    if file_path is not None:
        if not file_path.exists():
            raise KeyConfigurationError(f"{label} key file {file_path} does not exist")
        return file_path.read_bytes().strip(), f"file:{file_path}"
    if settings.env == "production":
        raise KeyConfigurationError(f"{label} key must be provided explicitly in production")
    path = settings.keys_dir / default_name
    if not path.exists():
        _write_secret(path, base64.b64encode(secrets.token_bytes(32)))
        log.warning("generated development %s key at %s - do not use in production", label, path)
    return path.read_bytes().strip(), f"dev-file:{path}"


def load_keyring(settings: Settings) -> KeyRing:
    settings.ensure_dirs()
    audit, audit_src = _load_symmetric(
        settings,
        settings.audit_hmac_key.get_secret_value() if settings.audit_hmac_key else None,
        settings.audit_hmac_key_file,
        "audit_hmac.key",
        "audit HMAC",
    )
    session, session_src = _load_symmetric(
        settings,
        settings.session_secret.get_secret_value() if settings.session_secret else None,
        None,
        "session.key",
        "session",
    )
    cp_path = settings.checkpoint_private_key_file
    if cp_path is None:
        if settings.env == "production":
            raise KeyConfigurationError("checkpoint signing key must be provided explicitly in production")
        cp_path = settings.keys_dir / "checkpoint_ed25519.pem"
        if not cp_path.exists():
            pem = Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            _write_secret(cp_path, pem)
            log.warning("generated development checkpoint signing key at %s", cp_path)
        cp_src = f"dev-file:{cp_path}"
    else:
        cp_src = f"file:{cp_path}"
    priv = serialization.load_pem_private_key(cp_path.read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise KeyConfigurationError("checkpoint key must be an Ed25519 private key")
    pub_raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return KeyRing(
        audit_hmac_key=audit,
        audit_key_id=_key_id(audit),
        session_secret=session,
        checkpoint_private=priv,
        checkpoint_key_id=_key_id(pub_raw),
        sources={
            "audit_hmac": audit_src.split(":")[0],
            "session": session_src.split(":")[0],
            "checkpoint": cp_src.split(":")[0],
        },
    )
