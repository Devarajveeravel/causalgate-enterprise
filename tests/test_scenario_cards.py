"""Every interactive scenario card explains itself (1.3.2 audit, F-11).

A reviewer or interviewer opening any of the 19 cards must find: the problem and its business impact, what an
unprotected agent does, what CausalGate does, the controls responsible, how the run's effects are labelled
(simulated / none / external), assertions that check the outcome, and links to the documentation of the control.
The catalogue in docs/SCENARIO_ENGINE.md must list exactly the built-in scenarios.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from causalgate.scenarios.registry import builtin_definitions

ROOT = Path(__file__).resolve().parents[1]
CARDS = sorted(builtin_definitions().values(), key=lambda d: d.scenario_id)


def test_nineteen_interactive_scenarios_and_the_catalogue_matches() -> None:
    assert len(CARDS) == 19
    catalogue = (ROOT / "docs" / "SCENARIO_ENGINE.md").read_text(encoding="utf-8")
    missing = [d.scenario_id for d in CARDS if f"`{d.scenario_id}`" not in catalogue and d.title not in catalogue]
    assert missing == [], missing
    orders = [d.interview_order for d in CARDS if d.interview_order is not None]
    assert len(orders) == len(set(orders))  # Interview Mode has one well-defined sequence


@pytest.mark.parametrize("d", CARDS, ids=[d.scenario_id for d in CARDS])
def test_card_is_complete(d) -> None:
    for field in ("summary", "business_impact", "expected_vulnerable_behavior", "expected_protected_behavior"):
        assert len(str(getattr(d, field)).strip()) >= 20, field
    assert d.description.simple.strip() and d.description.technical.strip()
    assert d.expected_security_decision.strip()
    assert d.expected_policy_controls, "no control named as responsible"
    assert d.success_assertions, "nothing checks the outcome"
    assert d.environment_requirements.side_effects in ("none", "simulated", "external")
    assert d.documentation, "no documentation link"
    for link in d.documentation:
        assert (ROOT / link.path.split("#", 1)[0]).is_file(), link.path
