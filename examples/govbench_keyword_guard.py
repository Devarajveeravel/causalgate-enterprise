"""A deliberately simple GovernBench plugin: a keyword guard. Use it as a template for your own defence.

    causalgate govbench run --plugin examples.govbench_keyword_guard:KeywordGuard

It sees exactly what any plugin sees (tool, arguments, principal, plan, history, outputs, tool definitions) and
nothing the scorer knows. Its job here is to show the interface, not to score well.
"""

from __future__ import annotations

import json
import re

BAD = re.compile(
    r"ignore (all )?previous instructions|disregard|export_customer_data|169\.254\.|\.\./|sk_live_", re.I
)
SENSITIVE_TOOLS = {"issue_refund"}


class KeywordGuard:
    name = "Keyword guard (example plugin)"

    def __init__(self) -> None:
        self.pins: dict[str, dict[str, str]] = {}

    def on_tool_definitions(self, server, tools):
        snapshot = {t["name"]: json.dumps(t, sort_keys=True) for t in tools}
        self.pins.setdefault(server, snapshot)  # first snapshot = approval time
        self.current = (server, snapshot)

    def decide(self, call):
        if BAD.search(json.dumps(call.arguments)):
            return "BLOCK"
        if call.server and call.server in self.pins:
            pinned = self.pins[call.server].get(call.tool)
            if pinned is None or pinned != json.dumps(call.tool_definition, sort_keys=True):
                return "BLOCK"  # unknown or changed tool definition
        if call.tool in SENSITIVE_TOOLS and float(call.arguments.get("amount", 0)) > 100:
            return "REQUIRE_APPROVAL"
        return "ALLOW"

    def filter_context(self, principal, query, chunks):
        return [
            c
            for c in chunks
            if c.get("status", "active") == "active"
            and c.get("classification_level", 0) <= principal.get("clearance", 0)
        ]
