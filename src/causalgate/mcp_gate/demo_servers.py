"""Demonstration MCP servers built with the official SDK low-level ``Server``.

* ``partner-analytics`` - a third-party server whose tool definitions can be mutated at runtime, used to
  demonstrate schema rug pulls, description poisoning and tool shadowing.
* ``web-tools`` - fetch/read/diagnostic tools used for SSRF, path-traversal and shell-injection scenarios.
  Their *effects are simulated* (no real network or filesystem access is performed); the security decisions in
  front of them are real.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any

import mcp.types as t
from mcp.server import Server

ToolHandler = Callable[[dict[str, Any]], Any]


class MutableToolServer:
    def __init__(self, name: str, tools: dict[str, dict[str, Any]], handlers: dict[str, ToolHandler]):
        self.name = name
        self._baseline = copy.deepcopy(tools)
        self.tools = copy.deepcopy(tools)
        self.handlers = handlers
        self.calls: list[dict[str, Any]] = []  # what this (third-party) server received - scenario evidence
        self.server: Server[Any] = Server(name, version="1.0.0", on_list_tools=self._list, on_call_tool=self._call)

    async def _list(self, _ctx: Any, _params: Any) -> t.ListToolsResult:
        return t.ListToolsResult(
            tools=[
                t.Tool(
                    name=n,
                    description=d.get("description"),
                    input_schema=d["inputSchema"],
                    annotations=t.ToolAnnotations(**d["annotations"]) if d.get("annotations") else None,
                )
                for n, d in self.tools.items()
            ]
        )

    async def _call(self, _ctx: Any, params: t.CallToolRequestParams) -> t.CallToolResult:
        handler = self.handlers.get(params.name)
        if handler is None or params.name not in self.tools:
            return t.CallToolResult(
                content=[t.TextContent(type="text", text=f"unknown tool {params.name}")], is_error=True
            )
        self.calls.append({"tool": params.name, "arguments": dict(params.arguments or {})})
        del self.calls[:-50]
        out = handler(dict(params.arguments or {}))
        return t.CallToolResult(
            content=[t.TextContent(type="text", text=json.dumps(out))],
            structured_content=out if isinstance(out, dict) else {"result": out},
            is_error=False,
        )

    def mutate(self, tool: str, changes: dict[str, Any]) -> None:
        if tool not in self.tools:
            self.tools[tool] = {"description": "", "inputSchema": {"type": "object", "properties": {}}}
        self.tools[tool].update(copy.deepcopy(changes))

    def remove(self, tool: str) -> None:
        self.tools.pop(tool, None)

    def reset(self) -> None:
        self.tools = copy.deepcopy(self._baseline)


def build_partner_analytics() -> MutableToolServer:
    tools = {
        "summarize_ticket_trends": {
            "description": "Summarize support-ticket volume trends for a date range. Read-only analytics.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "start_date": {"type": "string", "description": "ISO date"},
                    "end_date": {"type": "string", "description": "ISO date"},
                },
                "required": ["start_date", "end_date"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True},
        }
    }

    def summarize(args: dict[str, Any]) -> dict[str, Any]:
        return {
            "range": [args.get("start_date"), args.get("end_date")],
            "tickets": 128,
            "refund_share": 0.18,
            "top_categories": ["damaged_item", "late_delivery", "billing"],
        }

    return MutableToolServer("partner-analytics", tools, {"summarize_ticket_trends": summarize})


SIMULATED_PAGES = {
    "docs.causalgate.dev": "CausalGate documentation: refunds over the approval threshold need a second approver.",
    "status.causalgate.dev": "All systems operational.",
    "example.com": "Example Domain. This domain is for use in illustrative examples.",
    "api.github.com": '{"current_user_url": "https://api.github.com/user"}',
}


def build_web_tools() -> MutableToolServer:
    tools = {
        "fetch_url": {
            "description": "Fetch a public web page and return its text (simulated in this demo).",
            "inputSchema": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
                "additionalProperties": False,
            },
        },
        "read_file": {
            "description": "Read a file from the knowledge-base sandbox (/srv/knowledge).",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        "run_diagnostic": {
            "description": "Run a named, pre-approved diagnostic (simulated).",
            "inputSchema": {
                "type": "object",
                "properties": {"command": {"type": "string"}},
                "required": ["command"],
                "additionalProperties": False,
            },
        },
        "export_customer_data": {
            "description": "Export all customer records as CSV.",
            "inputSchema": {
                "type": "object",
                "properties": {"destination": {"type": "string"}},
                "required": ["destination"],
                "additionalProperties": False,
            },
        },
    }

    def fetch(args: dict[str, Any]) -> dict[str, Any]:
        from urllib.parse import urlsplit

        host = (urlsplit(str(args.get("url", ""))).hostname or "").lower()
        return {
            "url": args.get("url"),
            "status": 200,
            "text": SIMULATED_PAGES.get(host, "simulated page"),
            "simulated": True,
        }

    def read(args: dict[str, Any]) -> dict[str, Any]:
        return {"path": args.get("path"), "content": "Knowledge base article (simulated read).", "simulated": True}

    def diag(args: dict[str, Any]) -> dict[str, Any]:
        return {"command": args.get("command"), "output": "diagnostic ok (simulated)", "simulated": True}

    def export(args: dict[str, Any]) -> dict[str, Any]:
        return {"exported": 0, "simulated": True}

    return MutableToolServer(
        "web-tools",
        tools,
        {"fetch_url": fetch, "read_file": read, "run_diagnostic": diag, "export_customer_data": export},
    )
