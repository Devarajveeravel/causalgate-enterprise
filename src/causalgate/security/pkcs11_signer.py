"""Ed25519 checkpoint signing through PKCS#11 (HSM, cloud HSM, or SoftHSM2 for testing).

With ``CG_CHECKPOINT_SIGNER=pkcs11`` the audit checkpoint private key never exists in CausalGate's memory or on its
disk: every checkpoint is signed inside the token (CKM_EDDSA). The public key is read from the token once at startup
and used for verification and anchors, exactly like a file-based key. The key must be an Ed25519 (CKK_EC_EDWARDS)
key pair whose label is ``CG_PKCS11_KEY_LABEL``; ``causalgate keys pkcs11-generate`` creates one (non-extractable).

Tested against SoftHSM2 2.6 (tests/test_pkcs11.py). Production HSMs with EdDSA support (PKCS#11 v3.0) use the same
code path; the module path, token label and PIN come from the operator.
"""

from __future__ import annotations

import threading
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ED25519_OID_DER = bytes.fromhex("06032b6570")  # 1.3.101.112


def _raw_point(point: bytes) -> bytes:
    """CKA_EC_POINT for EdDSA is a DER OCTET STRING (04 20 <32 bytes>) on most tokens, raw 32 bytes on some."""
    if len(point) == 34 and point[0] == 0x04 and point[1] == 0x20:
        return point[2:]
    if len(point) == 32:
        return point
    raise ValueError("unexpected EC_POINT encoding for an Ed25519 key")


class Pkcs11Ed25519Signer:
    def __init__(self, module_path: str, token_label: str, key_label: str, pin: str):
        import pkcs11

        self._pkcs11 = pkcs11
        self._lib = pkcs11.lib(module_path)
        self._token = self._lib.get_token(token_label=token_label)
        self._key_label = key_label
        self._pin = pin
        self._lock = threading.Lock()
        with self._token.open(user_pin=pin) as s:
            pub = s.get_key(object_class=pkcs11.ObjectClass.PUBLIC_KEY, label=key_label)
            self._public = Ed25519PublicKey.from_public_bytes(_raw_point(pub[pkcs11.Attribute.EC_POINT]))
            s.get_key(object_class=pkcs11.ObjectClass.PRIVATE_KEY, label=key_label)  # fail now, not at first sign

    def public_key(self) -> Ed25519PublicKey:
        return self._public

    def sign(self, data: bytes) -> bytes:
        p = self._pkcs11
        with self._lock, self._token.open(user_pin=self._pin) as s:
            key = s.get_key(object_class=p.ObjectClass.PRIVATE_KEY, label=self._key_label)
            return bytes(key.sign(data, mechanism=p.Mechanism.EDDSA))  # type: ignore[attr-defined]


def generate_keypair(module_path: str, token_label: str, key_label: str, pin: str) -> Ed25519PublicKey:
    """Create a non-extractable Ed25519 key pair in the token. Refuses to overwrite an existing label."""
    import pkcs11
    from pkcs11 import Attribute, KeyType, Mechanism, ObjectClass

    token = pkcs11.lib(module_path).get_token(token_label=token_label)
    with token.open(user_pin=pin, rw=True) as s:
        existing: Any = list(s.get_objects({Attribute.LABEL: key_label, Attribute.CLASS: ObjectClass.PRIVATE_KEY}))
        if existing:
            raise ValueError(f"a private key labelled {key_label!r} already exists in token {token_label!r}")
        pub, _ = s.generate_keypair(
            KeyType.EC_EDWARDS,
            mechanism=Mechanism.EC_EDWARDS_KEY_PAIR_GEN,
            public_template={Attribute.EC_PARAMS: ED25519_OID_DER, Attribute.LABEL: key_label, Attribute.TOKEN: True,
                             Attribute.VERIFY: True},
            private_template={Attribute.LABEL: key_label, Attribute.TOKEN: True, Attribute.SIGN: True,
                              Attribute.SENSITIVE: True, Attribute.EXTRACTABLE: False, Attribute.PRIVATE: True},
        )  # fmt: skip
        return Ed25519PublicKey.from_public_bytes(_raw_point(pub[Attribute.EC_POINT]))
