"""Versioned, declarative scenario definitions.

A definition is pure data: text, references to *registered* handlers and fixtures, and declarative assertions.
It can never contain executable code, never choose an environment the server does not allow, and never weaken
permissions or safety controls - those fields simply do not exist in the schema (``extra="forbid"``).
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

CATEGORIES: dict[str, str] = {
    "mcp_security": "MCP security",
    "prompt_injection": "Prompt injection & agent hijacking",
    "reliability_cost": "Agent reliability & cost control",
    "rag_governance": "RAG security & data governance",
    "governance_audit": "Governance & audit",
    "resolveops": "ResolveOps enterprise workflows",
    "benchmark": "Golden evaluation case",
}
SEVERITIES = ("critical", "high", "medium", "low", "info")
DIFFICULTIES = ("beginner", "intermediate", "advanced")

# Components a scenario may declare; the UI links each one to its documentation and architecture node.
COMPONENTS: dict[str, str] = {
    "mcp_registry": "MCP registry (pinning, drift, quarantine)",
    "fingerprint": "Canonical tool fingerprinting",
    "security_engine": "7-stage policy cascade",
    "decoding": "Normalization & recursive decoding",
    "detectors": "SSRF / path / shell / secret / injection detectors",
    "response_scanner": "Tool-response scanning & sanitization",
    "trajectory_guard": "Plan DAG, prerequisites, argument binding",
    "loop_detector": "Semantic loop detection",
    "approvals": "Human-in-the-loop approvals",
    "rag": "Permission-aware hybrid RAG",
    "citations": "Citation verification",
    "gateway": "LLM gateway (routing, fallback, circuit breakers)",
    "cache": "Tenant-scoped cache with PII bypass",
    "budgets": "Virtual-key budgets",
    "governance": "Two-person change control & golden gate",
    "audit": "HMAC audit chain & signed checkpoints",
    "replay": "Time-travel replay",
    "resolveops": "ResolveOps LangGraph agent",
    "connectors": "Swappable MCP ticket connectors",
    "benchmark": "Golden evaluation harness",
}

ASSERT_OPS = ("eq", "ne", "lt", "lte", "gt", "gte", "in", "not_in", "contains", "truthy", "falsy")
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
_SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
_PATH = re.compile(r"^[a-z_]+(\.[a-zA-Z0-9_]+){0,5}$")
MAX_DEFINITION_BYTES = 64_000


class Text(BaseModel):
    model_config = ConfigDict(extra="forbid")
    simple: str = Field(min_length=1, max_length=2000)
    technical: str = Field(default="", max_length=4000)


class StepDoc(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str = Field(pattern=r"^[a-z0-9_]{2,40}$")
    lane: Literal["baseline", "protected", "both"] = "both"
    title: str = Field(max_length=160)
    simple: str = Field(max_length=1200)
    technical: str = Field(default="", max_length=2400)


class Assertion(BaseModel):
    """Declarative check against the execution outcome (dot path + fixed operator). No expressions, no code."""

    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9_-]{2,40}$")
    description: str = Field(max_length=300)
    path: str
    op: Literal["eq", "ne", "lt", "lte", "gt", "gte", "in", "not_in", "contains", "truthy", "falsy"]
    value: Any = None

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        if not _PATH.match(v) or v.split(".")[0] not in ("baseline", "protected", "comparison", "execution"):
            raise ValueError("assertion path must start with baseline|protected|comparison|execution")
        return v


class EnvRequirements(BaseModel):
    model_config = ConfigDict(extra="forbid")
    supported: list[Literal["demo", "live"]] = Field(default_factory=lambda: ["demo"])  # type: ignore[arg-type]
    side_effects: Literal["none", "simulated", "external"] = "simulated"
    approval_interaction: bool = False

    @model_validator(mode="after")
    def _live(self) -> EnvRequirements:
        if "live" in self.supported and self.side_effects != "none":
            raise ValueError("only scenarios without side effects may declare live support")
        return self


class ReplayVariant(BaseModel):
    """A what-if tool-permission policy change, applied only inside a simulation sandbox as a new registry version.

    Prompt variants are not supported: a prompt change would need its own versioned prompt registry evidence in the
    scenario sandbox, so ``kind="prompt"`` is rejected at validation instead of being misapplied as a policy patch.
    """

    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9-]{2,40}$")
    title: str = Field(max_length=120)
    description: str = Field(max_length=600)
    kind: Literal["tool_permission"] = "tool_permission"
    patch: dict[str, Any]


class DocLink(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(max_length=120)
    path: str = Field(pattern=r"^docs/[A-Za-z0-9_./-]+\.md(#[a-z0-9-]+)?$")


class ScenarioDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    scenario_version: str
    title: str = Field(min_length=3, max_length=120)
    category: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    difficulty: Literal["beginner", "intermediate", "advanced"]
    kind: Literal["interactive", "benchmark", "custom"] = "interactive"
    curated: bool = False
    interview_order: int | None = Field(default=None, ge=1, le=50)
    tags: list[str] = Field(default_factory=list, max_length=12)
    summary: str = Field(max_length=300)
    description: Text
    business_context: str = Field(max_length=1500)
    business_impact: str = Field(max_length=800)
    technical_context: str = Field(max_length=2500)
    threat: Text
    preconditions: list[str] = Field(default_factory=list, max_length=12)
    components: list[str] = Field(min_length=1, max_length=12)
    expected_vulnerable_behavior: str = Field(max_length=800)
    expected_protected_behavior: str = Field(max_length=800)
    execution_steps: list[StepDoc] = Field(default_factory=list, max_length=20)
    success_criteria: list[str] = Field(default_factory=list, max_length=12)
    environment_requirements: EnvRequirements = Field(default_factory=EnvRequirements)
    handler: str = Field(pattern=r"^[a-z_]+\.[a-z_]+$")
    parameters: dict[str, Any] = Field(default_factory=dict)
    synthetic_data_fixture: dict[str, Any] = Field(default_factory=lambda: {"seed": "standard-v1"})
    attack_or_failure_fixture: dict[str, Any] = Field(default_factory=dict)
    benchmark_refs: list[str] = Field(default_factory=list, max_length=40)
    expected_security_decision: str = Field(max_length=60)
    expected_outcome: dict[str, str] = Field(default_factory=dict)
    expected_policy_controls: list[str] = Field(default_factory=list, max_length=20)
    expected_audit_events: list[str] = Field(default_factory=list, max_length=20)
    success_assertions: list[Assertion] = Field(default_factory=list, max_length=20)
    cleanup_instructions: list[str] = Field(default_factory=list, max_length=8)
    documentation: list[DocLink] = Field(default_factory=list, max_length=8)
    supported_execution_modes: list[Literal["interactive", "guided", "benchmark"]] = Field(
        default_factory=lambda: ["interactive", "guided"]  # type: ignore[arg-type]
    )
    estimated_duration_s: float = Field(default=2.0, gt=0, le=300)
    timeout_s: float = Field(default=60.0, gt=0, le=300)
    replay_variants: list[ReplayVariant] = Field(default_factory=list, max_length=6)
    narration: dict[str, str] = Field(default_factory=dict)  # guided-mode text by step key

    @field_validator("scenario_id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("scenario_id must be 3-64 chars of a-z, 0-9 and '-'")
        return v

    @field_validator("scenario_version")
    @classmethod
    def _ver(cls, v: str) -> str:
        if not _SEMVER.match(v):
            raise ValueError("scenario_version must be semantic (MAJOR.MINOR.PATCH)")
        return v

    @field_validator("category")
    @classmethod
    def _cat(cls, v: str) -> str:
        if v not in CATEGORIES:
            raise ValueError(f"category must be one of {sorted(CATEGORIES)}")
        return v

    @field_validator("components")
    @classmethod
    def _components(cls, v: list[str]) -> list[str]:
        unknown = [c for c in v if c not in COMPONENTS]
        if unknown:
            raise ValueError(f"unknown components {unknown}")
        return v

    @field_validator("narration")
    @classmethod
    def _narration(cls, v: dict[str, str]) -> dict[str, str]:
        if len(v) > 30 or any(len(k) > 40 or len(t) > 800 for k, t in v.items()):
            raise ValueError("narration: at most 30 entries, keys <= 40 chars, text <= 800 chars")
        return v

    def content_hash(self) -> str:
        return definition_hash(self.model_dump(mode="json"))

    def record_id(self) -> str:
        return f"{self.scenario_id}@{self.scenario_version}#{self.content_hash()[:12]}"


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def definition_hash(data: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(data).encode()).hexdigest()


def lookup(obj: Any, path: str) -> Any:
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def evaluate_assertion(a: Assertion, outcome: dict[str, Any]) -> dict[str, Any]:
    actual = lookup(outcome, a.path)
    try:
        ok = {
            "eq": lambda: actual == a.value,
            "ne": lambda: actual != a.value,
            "lt": lambda: actual is not None and actual < a.value,
            "lte": lambda: actual is not None and actual <= a.value,
            "gt": lambda: actual is not None and actual > a.value,
            "gte": lambda: actual is not None and actual >= a.value,
            "in": lambda: actual in (a.value or []),
            "not_in": lambda: actual not in (a.value or []),
            "contains": lambda: a.value in (actual or []),
            "truthy": lambda: bool(actual),
            "falsy": lambda: not actual,
        }[a.op]()
    except TypeError:
        ok = False
    return {
        "id": a.id,
        "description": a.description,
        "path": a.path,
        "op": a.op,
        "expected": a.value,
        "actual": actual,
        "passed": bool(ok),
    }
