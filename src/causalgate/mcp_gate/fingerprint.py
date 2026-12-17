"""Canonical MCP tool-definition fingerprinting and structural drift diffs."""

from __future__ import annotations

from typing import Any

from causalgate.governance.registry import diff_paths
from causalgate.security.canonical import canonical_hash

# Fields that define what a tool does and how a model is told to use it. Display-only metadata (icons) and
# volatile `_meta` are excluded so cosmetic changes do not trigger quarantine; everything a model reads is included.
FINGERPRINT_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def normalize_tool(defn: dict[str, Any]) -> dict[str, Any]:
    """Accepts MCP SDK model dumps (camelCase or snake_case) and returns the canonical subset."""
    aliases = {"input_schema": "inputSchema", "output_schema": "outputSchema"}
    norm: dict[str, Any] = {}
    for k, v in defn.items():
        key = aliases.get(k, k)
        if key in FINGERPRINT_FIELDS and v is not None:
            norm[key] = v
    return norm


# JSON Schema keywords whose value is a schema / a map of schemas / a list of schemas.
_SCHEMA_ONE = ("items", "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames",
               "unevaluatedProperties", "unevaluatedItems", "additionalItems")  # fmt: skip
_SCHEMA_MAP = ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas")
_SCHEMA_LIST = ("allOf", "anyOf", "oneOf", "prefixItems")
FINGERPRINT_VERSION = 2


def _set_semantics(schema: Any) -> Any:
    """Canonicalise the JSON Schema keywords whose arrays are sets: ``required`` and a ``type`` list (always), and
    ``enum`` when every member is a string. Walks only schema positions, so a *property* named "required" or
    "enum" is never touched. Membership changes still change the fingerprint."""
    if not isinstance(schema, dict):
        return schema
    out: dict[str, Any] = {}
    for k, v in schema.items():
        if k in ("required", "type") and isinstance(v, list) and all(isinstance(x, str) for x in v):
            out[k] = (
                sorted(set(v)) if len(set(v)) == len(v) else v
            )  # duplicates are kept verbatim (invalid anyway)
        elif k == "enum" and isinstance(v, list) and v and all(isinstance(x, str) for x in v):
            out[k] = sorted(v)
        elif k in _SCHEMA_ONE:
            out[k] = _set_semantics(v)
        elif k in _SCHEMA_MAP and isinstance(v, dict):
            out[k] = {name: _set_semantics(sub) for name, sub in v.items()}
        elif k in _SCHEMA_LIST and isinstance(v, list):
            out[k] = [_set_semantics(x) for x in v]
        else:
            out[k] = v
    return out


def canonical_tool(defn: dict[str, Any]) -> dict[str, Any]:
    norm = normalize_tool(defn)
    for key in ("inputSchema", "outputSchema"):
        if key in norm:
            norm[key] = _set_semantics(norm[key])
    return norm


def fingerprint(defn: dict[str, Any]) -> str:
    """Fingerprint v2: canonical JSON (sorted keys, NFC, integral floats) of the canonical tool definition with
    JSON-Schema set semantics. Equal definitions hash equally; any change in meaning changes the hash."""
    return canonical_hash(canonical_tool(defn))


def fingerprint_v1(defn: dict[str, Any]) -> str:
    """The 1.2.x fingerprint (no set semantics). Kept only to migrate stored pins."""
    return canonical_hash(normalize_tool(defn))


def tool_diff(old: dict[str, Any], new: dict[str, Any]) -> list[dict[str, Any]]:
    changes = diff_paths(normalize_tool(old), normalize_tool(new))
    for c in changes:
        for side in ("old", "new"):
            if isinstance(c.get(side), str) and len(c[side]) > 400:
                c[side] = c[side][:400] + "..."
    return changes
