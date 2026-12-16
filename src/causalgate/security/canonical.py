"""Canonical JSON serialisation and hashing used for fingerprints, audit payloads and cassettes."""

from __future__ import annotations

import hashlib
import hmac
import json
import unicodedata
from typing import Any


def _normalize(value: Any) -> Any:
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, dict):
        return {unicodedata.normalize("NFC", str(k)): _normalize(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize(v) for v in value]
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def canonical_json(value: Any) -> str:
    """Deterministic JSON: NFC strings, sorted keys, no insignificant whitespace, integral floats as ints."""
    return json.dumps(_normalize(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_hash(value: Any) -> str:
    return sha256_hex(canonical_json(value))


def keyed_hash(key: bytes, value: Any) -> str:
    """HMAC-SHA256 of the canonical form. Used for input hashes so low-entropy values cannot be brute-forced."""
    return hmac.new(key, canonical_json(value).encode("utf-8"), hashlib.sha256).hexdigest()
