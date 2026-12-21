"""Key management.

Keys are *externalizable*: production deployments inject them via environment/secret mounts (Kubernetes secrets,
Vault agent, cloud KMS-exported files). In development a key is generated once into ``data/keys`` with 0600
permissions. In ``production`` the process refuses to start without explicitly provided keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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
    checkpoint_private: Any  # Ed25519PrivateKey, or a PKCS#11 signer with the same sign()/public_key() interface
    checkpoint_key_id: str
    sources: dict[str, str]

    @property
    def checkpoint_public(self) -> Ed25519PublicKey:
        return self.checkpoint_private.public_key()

    def checkpoint_public_pem(self) -> str:
        return self.checkpoint_public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()


_PLACEHOLDERS = {
    "change-me",
    "changeme",
    "secret",
    "password",
    "test",
    "dev",
    "example",
    "causalgate",
    "replace-me",
}
MIN_SECRET_BYTES = 32


def _check_strength(settings: Settings, value: bytes, label: str) -> None:
    """Production and staging refuse short or placeholder symmetric secrets (fail closed at startup)."""
    if settings.env not in ("production", "staging"):
        return
    if value.strip().lower().decode("utf-8", "replace") in _PLACEHOLDERS or len(set(value)) < 8:
        raise KeyConfigurationError(
            f"{label} key is a placeholder or has too little variety; generate a random one"
        )
    if len(value) < MIN_SECRET_BYTES:
        raise KeyConfigurationError(
            f"{label} key is {len(value)} bytes; at least {MIN_SECRET_BYTES} random bytes are required "
            '(e.g. python -c "import secrets; print(secrets.token_urlsafe(48))")'
        )


def _load_symmetric(
    settings: Settings, env_value: str | None, file_path: Path | None, default_name: str, label: str
) -> tuple[bytes, str]:
    if env_value:
        _check_strength(settings, env_value.encode("utf-8"), label)
        return env_value.encode("utf-8"), "environment"
    if file_path is not None:
        if not file_path.exists():
            raise KeyConfigurationError(f"{label} key file {file_path} does not exist")
        value = file_path.read_bytes().strip()
        _check_strength(settings, value, label)
        return value, f"file:{file_path}"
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
    if settings.env in ("production", "staging") and hmac.compare_digest(audit, session):
        raise KeyConfigurationError("the session secret must differ from the audit HMAC key")
    if settings.checkpoint_signer == "pkcs11":
        from causalgate.security.pkcs11_signer import Pkcs11Ed25519Signer

        missing = [n for n, v in (("CG_PKCS11_MODULE_PATH", settings.pkcs11_module_path),
                                  ("CG_PKCS11_TOKEN_LABEL", settings.pkcs11_token_label),
                                  ("CG_PKCS11_PIN", settings.pkcs11_pin)) if not v]  # fmt: skip
        if missing:
            raise KeyConfigurationError(f"CG_CHECKPOINT_SIGNER=pkcs11 needs {', '.join(missing)}")
        try:
            signer = Pkcs11Ed25519Signer(
                str(settings.pkcs11_module_path),
                str(settings.pkcs11_token_label),
                settings.pkcs11_key_label,
                settings.pkcs11_pin.get_secret_value(),  # type: ignore[union-attr]
            )
        except Exception as exc:  # never fall back to a file key silently
            raise KeyConfigurationError(f"PKCS#11 checkpoint key unavailable: {type(exc).__name__}") from exc
        pub_raw = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return KeyRing(
            audit_hmac_key=audit,
            audit_key_id=_key_id(audit),
            session_secret=session,
            checkpoint_private=signer,
            checkpoint_key_id=_key_id(pub_raw),
            sources={
                "audit_hmac": audit_src.split(":")[0],
                "session": session_src.split(":")[0],
                "checkpoint": "pkcs11",
            },
        )
    if settings.checkpoint_private_key_b64 is not None:
        try:
            pem = base64.b64decode(settings.checkpoint_private_key_b64.get_secret_value().strip(), validate=True)
            env_priv = serialization.load_pem_private_key(pem, password=None)
        except Exception as exc:
            raise KeyConfigurationError(
                "CG_CHECKPOINT_PRIVATE_KEY_B64 is not a base64-encoded PEM private key"
            ) from exc
        if not isinstance(env_priv, Ed25519PrivateKey):
            raise KeyConfigurationError("checkpoint key must be an Ed25519 private key")
        pub_raw = env_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return KeyRing(
            audit_hmac_key=audit,
            audit_key_id=_key_id(audit),
            session_secret=session,
            checkpoint_private=env_priv,
            checkpoint_key_id=_key_id(pub_raw),
            sources={
                "audit_hmac": audit_src.split(":")[0],
                "session": session_src.split(":")[0],
                "checkpoint": "environment",
            },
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
