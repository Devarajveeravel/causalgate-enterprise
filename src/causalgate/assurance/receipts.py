"""Decision Receipts: a portable, offline-verifiable record of one governed decision.

A receipt states *what was decided* (tool, principal, final and engine decision, detection codes), *under which
policy* (registry version and the SHA-256 of the exact policy content) and commits to *what was asked* with a salted
SHA-256 commitment to the canonical arguments (small values such as refund amounts cannot be guessed from it; the
operator can open the commitment for a party that holds the arguments).

Receipts are hashed into RFC 6962 Merkle trees. A batch is sealed by signing its tree head with the deployment's
Ed25519 checkpoint key, and the seal is appended to the HMAC audit chain. A verification bundle carries the
receipt's canonical bytes, its inclusion proof and the signed tree head, so anyone can check it without contacting
the issuer (``verify_bundle`` here, ``web/src/lib/receipts.ts`` in the browser, ``causalgate receipts verify``).

What a valid bundle proves: the receipt is unchanged since it was sealed into that batch by the holder of the
signing key. Whether that key is the operator's is checked against the published key (``/api/receipts/public-key``,
audit anchors). It does not prove the decision was *right*; the Policy Time Machine re-runs it against the pinned
policy for that.
"""

from __future__ import annotations

import json
import secrets
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from causalgate.assurance import merkle
from causalgate.security.canonical import canonical_json, sha256_hex

RECEIPT_TYPE = "causalgate.decision_receipt.v1"
HEAD_TYPE = "causalgate.receipt_batch.v1"
BUNDLE_TYPE = "causalgate.receipt_bundle.v1"


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_salt() -> str:
    return secrets.token_hex(16)


def commitment(salt: str, arguments: dict[str, Any]) -> str:
    """Salted commitment to the arguments: SHA-256(salt ":" canonical_json(arguments))."""
    return sha256_hex(f"{salt}:{canonical_json(arguments)}")


def policy_hash(policy: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(policy))


def build_receipt(
    *,
    receipt_id: str,
    ts: str,
    environment: str,
    source: str,
    principal_id: str,
    principal_role: str,
    tool: str,
    server_id: str | None,
    run_id: str | None,
    action: str,
    base_action: str,
    codes: list[str],
    policy_version: int,
    policy_sha256: str,
    input_commitment: str,
    autonomy_mode: str | None,
    engine_version: str,
) -> str:
    """Return the receipt's canonical JSON. These exact bytes are hashed and must be kept verbatim."""
    body = {
        "type": RECEIPT_TYPE,
        "id": receipt_id,
        "ts": ts,
        "environment": environment,
        "source": source,
        "principal": {"id": principal_id, "role": principal_role},
        "tool": tool,
        "server_id": server_id,
        "run_id": run_id,
        "decision": {"action": action, "engine_action": base_action, "codes": sorted(set(codes))},
        "policy": {"name": "tool_permission/default", "version": policy_version, "sha256": policy_sha256},
        "input_commitment": input_commitment,
        "autonomy_mode": autonomy_mode,
        "engine": engine_version,
    }
    return canonical_json(body)


def leaf_hex(receipt_canonical: str) -> str:
    return merkle.leaf_hash(receipt_canonical.encode("utf-8")).hex()


def head_body(batch_id: int, root_hex: str, size: int, environment: str, key_id: str, ts: str) -> str:
    return canonical_json(
        {
            "type": HEAD_TYPE,
            "batch": batch_id,
            "root": root_hex,
            "size": size,
            "environment": environment,
            "key_id": key_id,
            "ts": ts,
        }
    )


def build_bundle(
    receipt_canonical: str,
    leaf_index: int,
    leaves_hex: list[str],
    head: str,
    signature_hex: str,
    public_key_hex: str,
    audit_seq: int | None,
) -> dict[str, Any]:
    leaves = [bytes.fromhex(h) for h in leaves_hex]
    path = merkle.inclusion_path(leaf_index, leaves)
    return {
        "type": BUNDLE_TYPE,
        "receipt": receipt_canonical,
        "proof": {"leaf_index": leaf_index, "tree_size": len(leaves), "path": [p.hex() for p in path]},
        "head": head,
        "signature": signature_hex,
        "public_key": public_key_hex,
        "audit_seq": audit_seq,
    }


def verify_bundle(bundle: dict[str, Any], trusted_public_key_hex: str | None = None) -> dict[str, Any]:
    """Check a bundle offline. Returns every check with its outcome so a failure says exactly what broke."""
    checks: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: str = "") -> bool:
        checks.append({"check": name, "ok": ok, "detail": detail})
        return ok

    receipt_raw = bundle.get("receipt")
    head_raw = bundle.get("head")
    proof = bundle.get("proof") or {}
    try:
        receipt = json.loads(receipt_raw) if isinstance(receipt_raw, str) else None
        head = json.loads(head_raw) if isinstance(head_raw, str) else None
    except ValueError:
        receipt = head = None
    if not check("well_formed", isinstance(receipt, dict) and isinstance(head, dict), "receipt and head parse"):
        return {"valid": False, "checks": checks}
    assert isinstance(receipt, dict) and isinstance(head, dict) and isinstance(receipt_raw, str)
    check("receipt_type", receipt.get("type") == RECEIPT_TYPE, str(receipt.get("type")))
    check("head_type", head.get("type") == HEAD_TYPE, str(head.get("type")))
    check("canonical_receipt", canonical_json(receipt) == receipt_raw, "receipt bytes are in canonical form")
    try:
        index, size = int(proof["leaf_index"]), int(proof["tree_size"])
        path = [bytes.fromhex(p) for p in proof["path"]]
        root = bytes.fromhex(str(head["root"]))
    except (KeyError, TypeError, ValueError):
        check("proof_parse", False, "malformed proof or head")
        return {"valid": False, "checks": checks}
    check("tree_size_matches_head", size == head.get("size"), f"proof {size} / head {head.get('size')}")
    check(
        "inclusion",
        merkle.verify_inclusion(merkle.leaf_hash(receipt_raw.encode("utf-8")), index, size, path, root),
        f"leaf {index} of {size}",
    )
    pub_hex = str(bundle.get("public_key", ""))
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub.verify(bytes.fromhex(str(bundle.get("signature", ""))), str(head_raw).encode("utf-8"))
        sig_ok = True
    except (ValueError, InvalidSignature):
        sig_ok = False
    check("signature", sig_ok, "Ed25519 over the tree head")
    if trusted_public_key_hex is not None:
        check(
            "trusted_key", pub_hex.lower() == trusted_public_key_hex.lower(), "bundle key equals the trusted key"
        )
    return {"valid": all(c["ok"] for c in checks), "checks": checks, "receipt": receipt, "head": head}


def public_key_hex(public_key: Ed25519PublicKey) -> str:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
