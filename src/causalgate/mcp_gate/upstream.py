"""Connections to upstream MCP servers, always through the official MCP Python SDK ``mcp.Client``.

Targets may be an in-process ``Server``/``MCPServer`` (SDK in-memory transport), a Streamable HTTP URL, or a stdio
command (``StdioServerParameters``). Modern servers are reached with the 2026-07-28 stateless request envelope
(``mode='auto'`` probes ``server/discover`` and falls back to the initialize handshake for legacy servers).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from mcp import Client, StdioServerParameters
from mcp.server import MCPServer, Server


@dataclass
class UpstreamResult:
    structured: Any
    text: str
    is_error: bool
    protocol_version: str | None = None

    def as_payload(self) -> dict[str, Any]:
        return {"structured": self.structured, "text": self.text, "is_error": self.is_error}


def _parse_result(result: Any) -> tuple[Any, str]:
    text_parts = [getattr(c, "text", "") for c in (result.content or []) if getattr(c, "type", "") == "text"]
    text = "\n".join(text_parts)
    structured = result.structured_content
    if structured is None and text:
        try:
            structured = json.loads(text)
        except json.JSONDecodeError:
            structured = None
    if isinstance(structured, dict) and set(structured) == {"result"}:
        structured = structured["result"]
    return structured, text


class UpstreamManager:
    def __init__(self, mode: str = "auto"):
        self._targets: dict[str, Server[Any] | MCPServer | str | StdioServerParameters] = {}
        self.mode = mode

    def add(self, server_id: str, target: Server[Any] | MCPServer | str | StdioServerParameters) -> None:
        self._targets[server_id] = target

    def has(self, server_id: str) -> bool:
        return server_id in self._targets

    def target(self, server_id: str) -> Any:
        return self._targets[server_id]

    def describe(self, server_id: str) -> tuple[str, str]:
        t = self._targets[server_id]
        if isinstance(t, str):
            return "http", t
        if isinstance(t, StdioServerParameters):
            return "stdio", f"{t.command} {' '.join(t.args)}"
        name = t.name if isinstance(t, MCPServer) else getattr(t, "name", "in-process")
        return "memory", f"in-process:{name}"

    async def list_tools(self, server_id: str) -> tuple[list[dict[str, Any]], str]:
        async with Client(self._targets[server_id], mode=self.mode) as c:
            res = await c.list_tools()
            tools = [t.model_dump(by_alias=True, exclude_none=True) for t in res.tools]
            return tools, c.protocol_version

    async def call_tool(self, server_id: str, name: str, arguments: dict[str, Any]) -> UpstreamResult:
        async with Client(self._targets[server_id], mode=self.mode) as c:
            res = await c.call_tool(name, arguments)
            structured, text = _parse_result(res)
            return UpstreamResult(
                structured=structured, text=text, is_error=bool(res.is_error), protocol_version=c.protocol_version
            )
