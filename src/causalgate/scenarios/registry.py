"""Scenario registry and validator: built-in interactive definitions, benchmark-derived cases, custom imports."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml
from pydantic import ValidationError
from sqlalchemy import select

from causalgate.db.models import ScenarioDefinitionRecord
from causalgate.scenarios.handlers import HANDLERS
from causalgate.scenarios.handlers.benchmark_case import benchmark_definition, dataset_index
from causalgate.scenarios.schema import MAX_DEFINITION_BYTES, ScenarioDefinition, canonical_json

if TYPE_CHECKING:
    from causalgate.container import Container

DEFINITIONS_DIR = Path(__file__).parent / "definitions"
# Keys a custom/imported definition's replay variant may touch (what-if policy changes inside a sandbox only).
VARIANT_TOP_KEYS = {
    "tools",
    "run_limits",
    "prompt_injection_threshold",
    "denylist",
    "medium_findings_require_approval",
}


class ScenarioValidationError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


def validate_definition(raw: dict[str, Any], *, source: str = "builtin") -> ScenarioDefinition:
    """Schema + semantic validation. Imported (custom) content gets the strictest treatment."""
    errors: list[str] = []
    size = len(canonical_json(raw).encode())
    if size > MAX_DEFINITION_BYTES:
        raise ScenarioValidationError([f"definition is {size} bytes (max {MAX_DEFINITION_BYTES})"])
    if source == "custom":
        raw = {**raw, "kind": "custom", "curated": False, "interview_order": None}
    try:
        d = ScenarioDefinition.model_validate(raw)
    except ValidationError as e:
        raise ScenarioValidationError(
            [f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in e.errors()]
        ) from e
    h = HANDLERS.get(d.handler)
    if h is None:
        errors.append(f"handler '{d.handler}' is not registered (allowed: {sorted(HANDLERS)})")
    else:
        try:
            h.parse(d.parameters)
        except ValidationError as e:
            errors += [f"parameters.{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in e.errors()]
        if "live" in d.environment_requirements.supported and not h.live_safe:
            errors.append(f"handler '{d.handler}' changes state and cannot declare live support")
    for v in d.replay_variants:
        bad = set(v.patch) - VARIANT_TOP_KEYS if v.kind == "tool_permission" else set()
        if bad:
            errors.append(f"replay_variants.{v.id}: keys {sorted(bad)} may not be patched")
    if source == "custom" and d.handler == "benchmark.case":
        errors.append("custom scenarios cannot wrap benchmark cases; run the case directly")
    if errors:
        raise ScenarioValidationError(errors)
    return d


@lru_cache(maxsize=1)
def builtin_definitions() -> dict[str, ScenarioDefinition]:
    out: dict[str, ScenarioDefinition] = {}
    for f in sorted(DEFINITIONS_DIR.glob("*.yaml")):
        raw = yaml.safe_load(f.read_text(encoding="utf-8"))
        d = validate_definition(raw)
        if d.scenario_id in out:
            raise ScenarioValidationError([f"duplicate scenario_id {d.scenario_id} in {f.name}"])
        out[d.scenario_id] = d
    return out


@lru_cache(maxsize=1)
def benchmark_definitions() -> dict[str, ScenarioDefinition]:
    out = {}
    for case in dataset_index().values():
        d = validate_definition(benchmark_definition(case), source="benchmark")
        out[d.scenario_id] = d
    return out


class ScenarioRegistry:
    """Resolves scenario ids to definitions. Custom definitions live in the environment's own database."""

    def __init__(self, c: Container):
        self.c = c

    def custom(self) -> dict[str, ScenarioDefinition]:
        out: dict[str, ScenarioDefinition] = {}
        with self.c.db.session() as s:
            rows = s.scalars(
                select(ScenarioDefinitionRecord)
                .where(ScenarioDefinitionRecord.source == "custom", ScenarioDefinitionRecord.active.is_(True))
                .order_by(ScenarioDefinitionRecord.created_at)
            ).all()
            for r in rows:
                out[r.scenario_id] = ScenarioDefinition.model_validate(r.definition)
        return out

    def all(self, include_benchmark: bool = True) -> dict[str, ScenarioDefinition]:
        out = dict(builtin_definitions())
        out.update(self.custom())
        if include_benchmark:
            out.update(benchmark_definitions())
        return out

    def get(self, scenario_id: str) -> ScenarioDefinition:
        d = builtin_definitions().get(scenario_id) or self.custom().get(scenario_id)
        if d is None:
            d = benchmark_definitions().get(scenario_id)
        if d is None:
            raise LookupError(f"unknown scenario {scenario_id}")
        return d

    def source_of(self, scenario_id: str) -> str:
        if scenario_id in builtin_definitions():
            return "builtin"
        if scenario_id in benchmark_definitions():
            return "benchmark"
        return "custom"

    def snapshot(self, d: ScenarioDefinition, actor: str, source: str | None = None) -> str:
        """Persist the exact definition version used (idempotent) and return its record id."""
        rid = d.record_id()
        with self.c.db.session() as s:
            if s.get(ScenarioDefinitionRecord, rid) is None:
                s.add(
                    ScenarioDefinitionRecord(
                        id=rid,
                        scenario_id=d.scenario_id,
                        version=d.scenario_version,
                        content_hash=d.content_hash(),
                        source=source or self.source_of(d.scenario_id),
                        definition=json.loads(d.model_dump_json()),
                        created_by=actor,
                    )
                )
        return rid

    def load_snapshot(self, record_id: str) -> ScenarioDefinition:
        with self.c.db.session() as s:
            r = s.get(ScenarioDefinitionRecord, record_id)
            if r is None:
                raise LookupError(f"definition snapshot {record_id} not found")
            return ScenarioDefinition.model_validate(r.definition)

    def versions(self, scenario_id: str) -> list[dict[str, Any]]:
        with self.c.db.session() as s:
            rows = s.scalars(
                select(ScenarioDefinitionRecord)
                .where(ScenarioDefinitionRecord.scenario_id == scenario_id)
                .order_by(ScenarioDefinitionRecord.created_at.desc())
            ).all()
            out = [
                {
                    "definition_id": r.id,
                    "version": r.version,
                    "content_hash": r.content_hash,
                    "source": r.source,
                    "created_by": r.created_by,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                    "active": r.active,
                }
                for r in rows
            ]
        try:
            cur = self.get(scenario_id)
            cid = cur.record_id()
            if not any(v["definition_id"] == cid for v in out):
                out.insert(
                    0,
                    {
                        "definition_id": cid,
                        "version": cur.scenario_version,
                        "content_hash": cur.content_hash(),
                        "source": self.source_of(scenario_id),
                        "created_by": "repository",
                        "created_at": None,
                        "active": True,
                        "note": "current definition (not yet executed in this environment)",
                    },
                )
        except LookupError:
            pass
        return out

    def import_custom(self, raw: dict[str, Any], actor: str) -> ScenarioDefinition:
        d = validate_definition(raw, source="custom")
        if d.scenario_id in builtin_definitions() or d.scenario_id in benchmark_definitions():
            raise ScenarioValidationError([f"scenario_id {d.scenario_id} is reserved by a built-in scenario"])
        with self.c.db.session() as s:
            for r in s.scalars(
                select(ScenarioDefinitionRecord).where(
                    ScenarioDefinitionRecord.scenario_id == d.scenario_id,
                    ScenarioDefinitionRecord.source == "custom",
                )
            ):
                r.active = False
        self.snapshot(d, actor, source="custom")
        with self.c.db.session() as s:
            rec = s.get(ScenarioDefinitionRecord, d.record_id())
            if rec is not None:
                rec.active = True
        self.c.audit.append(actor, "scenario.imported", "scenario", d.scenario_id, {"version": d.scenario_version})
        return d
