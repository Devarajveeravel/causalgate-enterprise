"""Explainable complexity routing and the default (version 1) routing registry entry."""

from __future__ import annotations

import math
import re
from typing import Any

DEFAULT_ROUTING: dict[str, Any] = {
    "description": "Default routing. Mock models carry DEMONSTRATION prices so cost attribution can be exercised "
    "offline; local Ollama models cost $0. Edit through Governance > change proposals.",
    "models": {
        "mock-small": {
            "provider": "mock",
            "tier": "small",
            "input_per_1k": 0.00015,
            "output_per_1k": 0.0006,
            "price_basis": "demonstration",
            "fallbacks": ["mock-small-b"],
        },
        "mock-small-b": {
            "provider": "mock",
            "tier": "small",
            "input_per_1k": 0.0002,
            "output_per_1k": 0.0008,
            "price_basis": "demonstration",
            "fallbacks": [],
        },
        "mock-large": {
            "provider": "mock",
            "tier": "large",
            "input_per_1k": 0.0025,
            "output_per_1k": 0.01,
            "price_basis": "demonstration",
            "fallbacks": ["mock-small"],
        },
        "mock-flaky-429": {
            "provider": "mock",
            "tier": "small",
            "input_per_1k": 0.0001,
            "output_per_1k": 0.0004,
            "price_basis": "demonstration",
            "fallbacks": ["mock-small"],
        },
        "mock-down-503": {
            "provider": "mock",
            "tier": "small",
            "input_per_1k": 0.0001,
            "output_per_1k": 0.0004,
            "price_basis": "demonstration",
            "fallbacks": ["mock-small-b"],
        },
        "ollama/llama3.2:3b": {
            "provider": "ollama",
            "tier": "small",
            "input_per_1k": 0.0,
            "output_per_1k": 0.0,
            "price_basis": "local",
            "fallbacks": ["mock-small"],
        },
        "ollama/qwen2.5:7b": {
            "provider": "ollama",
            "tier": "large",
            "input_per_1k": 0.0,
            "output_per_1k": 0.0,
            "price_basis": "local",
            "fallbacks": ["ollama/llama3.2:3b", "mock-large"],
        },
    },
    "routes": {"auto": {"small": ["mock-small", "mock-small-b"], "large": ["mock-large", "mock-small"]}},
    "complexity": {"large_threshold": 0.5},
    "retry": {"max_retries": 1, "backoff_ms": 25, "max_backoff_ms": 1000, "timeout_s": 20},
    "circuit": {"failure_threshold": 3, "cooldown_s": 30},
}

_REASONING = re.compile(
    r"\b(analy[sz]e|compare|contrast|step[- ]by[- ]step|prove|derive|design|architect|trade-?offs?|refactor|debug|"
    r"optimi[sz]e|evaluate|critique|reason|legal|contract|diagnos|plan|strategy|explain why)\w*",
    re.I,
)
_CODE = re.compile(r"```|\bdef \w+\(|\bclass \w+|function\s*\(|SELECT .* FROM|=>|\{\s*\"", re.I)


def score_complexity(messages: list[dict[str, Any]], large_threshold: float = 0.5) -> dict[str, Any]:
    """Deterministic, explainable complexity score in [0, 1]. Each feature's contribution is returned."""
    text = "\n".join(str(m.get("content", "")) for m in messages)
    user_turns = sum(1 for m in messages if m.get("role") == "user")
    length = len(text)
    features = {
        "length": min(1.0, math.log10(max(length, 10)) / 4.0) * 0.35,  # ~10k chars saturates
        "reasoning_terms": min(1.0, len(_REASONING.findall(text)) / 3.0) * 0.35,
        "code": 0.2 if _CODE.search(text) else 0.0,
        "multi_turn": min(1.0, max(0, user_turns - 1) / 4.0) * 0.1,
        "questions": min(1.0, text.count("?") / 4.0) * 0.05,
    }
    score = round(min(1.0, sum(features.values())), 4)
    return {
        "score": score,
        "tier": "large" if score >= large_threshold else "small",
        "features": {k: round(v, 4) for k, v in features.items()},
    }
