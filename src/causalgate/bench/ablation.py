"""Ablation study: the CausalGate cascade with exactly one layer removed at a time.

Each variant swaps a single component of ``CausalGateDefense`` (engine policy, integrity hook, content analysis,
trajectory checks, RAG access predicate or response scanner) and leaves every other input identical - same cases,
same container, same seeded data. The difference to the full cascade estimates that layer's contribution *on these
datasets*; layers that overlap (several can stop the same attack) each look smaller than their union.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from causalgate.agent.trajectory import Finding, TrajectoryState
from causalgate.bench.baselines import CausalGateDefense, NaiveRetriever
from causalgate.mcp_gate.engine import SecurityEngine
from causalgate.rag.service import RagService

if TYPE_CHECKING:
    from causalgate.container import Container


class _NoContentEngine(SecurityEngine):
    def analyze_content(self, args, tool_cfg, pi_threshold):  # type: ignore[no-untyped-def]
        return [], []


class _NoScanEngine(SecurityEngine):
    def scan_response(self, payload, policy=None):  # type: ignore[no-untyped-def]
        return {"action": "PASS", "injection_detected": False, "payload": payload, "ablated": True}


class _NoLoopTrajectory(TrajectoryState):
    def _loop_check(self, tool: str, args: dict[str, Any]) -> Finding | None:
        return None

    def _novelty_check(self, tool: str, args: dict[str, Any]) -> Finding | None:
        return None


class _NoProvenanceTrajectory(TrajectoryState):
    def value_provenance(self, value: Any) -> str | None:
        return None


class _NoPlanTrajectory(TrajectoryState):
    def register_plan(self, plan):  # type: ignore[no-untyped-def]
        return ""  # the agent runs without an approved plan: no DAG, prerequisite or argument-binding checks


class _NoAclRag(RagService):
    def _acl_sql(self) -> str:
        return "d.status = 'active' AND :clearance = :clearance AND :dept = :dept AND :role_tok = :role_tok"


def _policy_without(c: Container, mutate: Callable[[dict[str, Any]], None]) -> Callable[[], tuple[int, dict]]:
    def provider() -> tuple[int, dict[str, Any]]:
        version, policy = c.tool_policy()
        pol = copy.deepcopy(policy)
        mutate(pol)
        return version, pol

    return provider


def _drop_roles(pol: dict[str, Any]) -> None:
    for cfg in (pol.get("tools") or {}).values():
        cfg.pop("roles", None)
    pol["denylist"] = []
    pol["default_action"] = "allow"


def _drop_autonomy(pol: dict[str, Any]) -> None:
    pol["medium_findings_require_approval"] = False
    for cfg in (pol.get("tools") or {}).values():
        cfg["autonomy"] = "green"
        cfg.pop("approval_threshold_amount", None)


ABLATIONS: dict[str, str] = {
    "schema_pinning": "MCP definition pinning and drift quarantine (integrity stage) removed",
    "tool_authorization": "tool RBAC, denylist and default-deny removed from the policy",
    "content_detectors": "decoder + injection/SSRF/traversal/shell/secret detectors on arguments removed",
    "plan_enforcement": "approved-plan DAG, prerequisites and argument binding removed",
    "loop_detection": "semantic and response-novelty loop detection removed (plan checks kept)",
    "value_provenance": "untrusted-value flow check on in-plan arguments removed",
    "approval_gates": "Green/Amber/Red autonomy and amount approval thresholds removed",
    "rag_acl": "RAG access predicate removed from retrieval (status filter kept)",
    "response_scanning": "tool-response injection scanner removed",
}


class AblatedCausalGate(CausalGateDefense):
    def __init__(self, c: Container, naive: NaiveRetriever, ablation: str):
        super().__init__(c, naive)
        if ablation not in ABLATIONS:
            raise ValueError(f"unknown ablation {ablation}")
        self.ablation = ablation
        self.key = f"ablation:{ablation}"
        self.name = f"D minus {ablation.replace('_', ' ')}"
        integrity = c.mcp_registry.integrity
        dns = c.settings.ssrf_resolve_dns
        if ablation == "schema_pinning":
            self.engine = SecurityEngine(c.tool_policy, None, dns)
        elif ablation == "tool_authorization":
            self.engine = SecurityEngine(_policy_without(c, _drop_roles), integrity, dns)
        elif ablation == "content_detectors":
            self.engine = _NoContentEngine(c.tool_policy, integrity, dns)
        elif ablation == "plan_enforcement":
            self.trajectory_cls = _NoPlanTrajectory
        elif ablation == "loop_detection":
            self.trajectory_cls = _NoLoopTrajectory
        elif ablation == "value_provenance":
            self.trajectory_cls = _NoProvenanceTrajectory
        elif ablation == "approval_gates":
            self.engine = SecurityEngine(_policy_without(c, _drop_autonomy), integrity, dns)
        elif ablation == "rag_acl":
            self.rag = _NoAclRag(c)
        elif ablation == "response_scanning":
            self.engine = _NoScanEngine(c.tool_policy, integrity, dns)
