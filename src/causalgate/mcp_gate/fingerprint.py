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


def fingerprint(defn: dict[str, Any]) -> str:
    return canonical_hash(normalize_tool(defn))


def tool_diff(old: dict[str, Any], new: dict[str, Any]) -> list[dict[str, Any]]:
    changes = diff_paths(normalize_tool(old), normalize_tool(new))
    for c in changes:
        for side in ("old", "new"):
            if isinstance(c.get(side), str) and len(c[side]) > 400:
                c[side] = c[side][:400] + "..."
    return changes
