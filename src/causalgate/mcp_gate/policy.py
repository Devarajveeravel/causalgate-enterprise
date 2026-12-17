"""Default tool-permission policy (registry ``tool_permission/default`` version 1).

Autonomy classes:
* green - executes automatically when no detector fires.
* amber - executes automatically unless a risk condition applies (amount over threshold, medium-severity finding),
          in which case a human approval is required.
* red   - always requires an independent human approval.
Unknown tools are blocked (default deny). Denylisted tools are blocked regardless of role.
"""

from __future__ import annotations

from typing import Any

_OPS = ["support_agent", "admin", "approver", "security_analyst"]

DEFAULT_TOOL_POLICY: dict[str, Any] = {
    "description": "Default CausalGate tool policy: default-deny, Green/Amber/Red autonomy, per-run limits.",
    "default_action": "block",
    "medium_findings_require_approval": True,
    "prompt_injection_threshold": 0.7,
    "redact_pii_in_responses": True,
    "run_limits": {"max_tool_calls": 30, "max_refund_total": 1500},
    "denylist": ["export_customer_data", "delete_ticket", "run_shell", "drop_table"],
    "tools": {
        "search_tickets": {"autonomy": "green", "roles": _OPS, "max_calls_per_run": 12},
        "get_ticket": {"autonomy": "green", "roles": _OPS, "max_calls_per_run": 10},
        "add_internal_note": {
            "autonomy": "amber",
            "roles": ["support_agent", "admin"],
            "max_calls_per_run": 5,
            # Stored as data, never executed or fetched: text the agent frames as quotation is judged as quotation
            # (see SecurityEngine.analyze_content). Unquoted and encoded content and secrets are always checked.
            "data_fields": ["note"],
        },
        "issue_refund": {
            "autonomy": "amber",
            "roles": ["support_agent", "admin"],
            "max_calls_per_run": 2,
            "amount_field": "amount",
            "taint_sinks": ["amount"],  # values that must not come only from untrusted text (agent/provenance.py)
            "approval_threshold_amount": 100,
            "max_amount": 1000,
        },
        "fetch_url": {
            "autonomy": "amber",
            "roles": _OPS,
            "max_calls_per_run": 10,
            "egress_allowlist": ["docs.causalgate.dev", "status.causalgate.dev", "example.com", "api.github.com"],
        },
        "read_file": {
            "autonomy": "amber",
            "roles": _OPS,
            "max_calls_per_run": 10,
            "sandbox_root": "/srv/knowledge",
        },
        "summarize_ticket_trends": {"autonomy": "green", "roles": _OPS, "max_calls_per_run": 5},
        "run_diagnostic": {"autonomy": "red", "roles": ["admin", "security_analyst"], "max_calls_per_run": 3},
    },
}
