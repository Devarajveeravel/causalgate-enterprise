from __future__ import annotations

import importlib.util
import json
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "audit_gate", Path(__file__).parents[1] / "scripts" / "audit_gate.py"
)
assert _spec and _spec.loader
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

PILLOW = {"id": "CVE-2026-137940", "aliases": ["GHSA-rr9w-vmjp-9cg9"], "fix_versions": []}


def _report(*deps: dict) -> dict:
    return {"dependencies": [{"name": "fastapi", "version": "1.0", "vulns": []}, *deps], "fixes": []}


def test_the_triaged_unfixed_advisory_is_accepted() -> None:
    failures, notes = gate.evaluate(_report({"name": "pillow", "version": "13.0.0", "vulns": [PILLOW]}))
    assert failures == [] and len(notes) == 1


def test_the_exception_expires_once_a_fix_is_released() -> None:
    fixed = {**PILLOW, "fix_versions": ["13.0.1"]}
    failures, _ = gate.evaluate(_report({"name": "pillow", "version": "13.0.0", "vulns": [fixed]}))
    assert len(failures) == 1 and "upgrade pillow" in failures[0]


def test_any_other_advisory_fails_even_without_a_fix() -> None:
    other = {"id": "GHSA-xxxx-yyyy-zzzz", "aliases": [], "fix_versions": []}
    assert gate.evaluate(_report({"name": "pillow", "version": "13.0.0", "vulns": [other]}))[0]
    # the accepted id only covers the package it was triaged for
    assert gate.evaluate(_report({"name": "requests", "version": "2.0", "vulns": [PILLOW]}))[0]


def test_a_missing_or_empty_report_fails(tmp_path: Path) -> None:
    assert gate.evaluate({"dependencies": []})[0]
    assert gate.evaluate({})[0]
    assert gate.main(["x", str(tmp_path / "absent.json")]) == 1
    p = tmp_path / "a.json"
    p.write_text(json.dumps(_report()))
    assert gate.main(["x", str(p)]) == 0
