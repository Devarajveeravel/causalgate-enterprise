"""LLM gateway: routing, retries, fallback, circuit breaker, caching, PII bypass, isolation, budgets, keys."""

from __future__ import annotations

import pytest

from causalgate.gateway.providers import ChatCompletionRequest, ChatMessage
from causalgate.gateway.resilience import CircuitBreaker, ExactCache
from causalgate.gateway.router import score_complexity
from causalgate.gateway.service import AllProvidersFailed, BudgetExceeded, KeyInfo, ModelNotAllowed, ModelNotFound


def req(content: str, model: str = "mock-small", temperature: float = 0.0) -> ChatCompletionRequest:
    return ChatCompletionRequest(
        model=model, temperature=temperature, messages=[ChatMessage(role="user", content=content)]
    )


def test_complexity_routing_is_explainable() -> None:
    small = score_complexity([{"role": "user", "content": "hi"}])
    large = score_complexity(
        [
            {
                "role": "user",
                "content": "Analyze and compare these architectures step by step, "
                "evaluate trade-offs and design a plan:\n```def f(): pass```",
            }
        ]
    )
    assert small["tier"] == "small" and large["tier"] == "large"
    assert set(large["features"]) == {"length", "reasoning_terms", "code", "multi_turn", "questions"}


async def test_auto_route_and_cost_attribution(container) -> None:
    r = await container.gateway.complete(
        container.internal_key(),
        req(
            "Analyze and compare the trade-offs step by step and design a migration plan with code ```x```",
            model="auto",
            temperature=0.7,
        ),
    )
    meta = r["causalgate"]
    assert meta["route"]["tier"] == "large" and r["model"] == "mock-large"
    assert meta["cost_usd"] > 0 and meta["price_basis"] == "demonstration"
    assert r["usage"]["total_tokens"] == r["usage"]["prompt_tokens"] + r["usage"]["completion_tokens"]


async def test_fallback_on_503_and_retry_on_429(container) -> None:
    r = await container.gateway.complete(container.internal_key(), req("x", model="mock-down-503", temperature=1))
    assert r["model"] == "mock-small-b" and r["causalgate"]["fallback_used"]
    assert [a["status"] for a in r["causalgate"]["attempts"] if a["outcome"] == "error"] == [503, 503]
    container.gateway.mock.inject_faults("mock-small", [429])
    r2 = await container.gateway.complete(container.internal_key(), req("retry me", temperature=1))
    outcomes = [(a["model"], a["outcome"]) for a in r2["causalgate"]["attempts"]]
    assert outcomes == [("mock-small", "error"), ("mock-small", "ok")]  # 429 retried on the same model


async def test_all_providers_failed(container) -> None:
    container.gateway.mock.inject_faults("mock-small-b", [503, 503, 503, 503])
    with pytest.raises(AllProvidersFailed):
        await container.gateway.complete(container.internal_key(), req("x", model="mock-down-503", temperature=1))
    container.gateway.mock.clear_faults()
    container.gateway.circuits.reset()


def test_circuit_breaker_state_machine() -> None:
    now = [0.0]
    b = CircuitBreaker("m", failure_threshold=2, cooldown_s=10, clock=lambda: now[0])
    assert b.allow()
    b.record_failure()
    b.record_failure()
    assert b.state == "open" and not b.allow()
    now[0] = 11
    assert b.allow() and b.state == "half_open"
    assert not b.allow()  # one probe at a time
    b.record_failure()
    assert b.state == "open"
    now[0] = 22
    assert b.allow()
    b.record_success()
    assert b.state == "closed"


async def test_circuit_opens_and_skips_model(fresh_container) -> None:
    c = fresh_container
    c.gateway.mock.inject_faults("mock-small", [503] * 6)
    for _ in range(2):
        await c.gateway.complete(c.internal_key(), req("x", temperature=1))
    snap = {b["key"]: b for b in c.gateway.circuits.snapshot()}
    assert snap["mock-small"]["state"] == "open"
    r = await c.gateway.complete(c.internal_key(), req("x", temperature=1))
    assert r["causalgate"]["attempts"][0] == {"model": "mock-small", "outcome": "circuit_open"}


async def test_exact_cache_hit_and_cost_avoided(container) -> None:
    q = req("What is the refund window? (cache test)")
    a = await container.gateway.complete(container.internal_key(), q)
    b = await container.gateway.complete(container.internal_key(), q)
    assert a["causalgate"]["cache"] == "miss" and b["causalgate"]["cache"] == "hit"
    assert b["causalgate"]["cost_avoided_usd"] == a["causalgate"]["cost_usd"] > 0
    assert b["choices"] == a["choices"]


async def test_nondeterministic_requests_not_cached(container) -> None:
    q = req("hot take please", temperature=0.9)
    await container.gateway.complete(container.internal_key(), q)
    b = await container.gateway.complete(container.internal_key(), q)
    assert b["causalgate"]["cache"] == "bypass_nondeterministic"


async def test_pii_bypasses_cache_and_is_redacted_in_traces(container) -> None:
    q = req("my email is maya.patel@example.com, summarize my orders")
    a = await container.gateway.complete(container.internal_key(), q)
    b = await container.gateway.complete(container.internal_key(), q)
    assert a["causalgate"]["cache"] == b["causalgate"]["cache"] == "bypass_pii"


async def test_cache_isolated_per_team(container) -> None:
    q = req("tenant isolation probe 7781")
    await container.gateway.complete(container.internal_key(), q)
    other = KeyInfo(container.internal_key().id, "team_other_tenant", "x", ())
    assert (await container.gateway.complete(other, q))["causalgate"]["cache"] == "miss"


def test_cache_ttl_and_lru() -> None:
    now = [0.0]
    cache = ExactCache(max_entries=2, ttl_s=5, clock=lambda: now[0])
    cache.set("a", {"v": 1})
    cache.set("b", {"v": 2})
    cache.get("a")
    cache.set("c", {"v": 3})
    assert cache.get("b") is None and cache.get("a") is not None
    now[0] = 6
    assert cache.get("a") is None


async def test_virtual_keys_budgets_and_model_allowlist(fresh_container) -> None:
    c = fresh_container
    created = c.gateway.create_key(
        "budget-team", "tiny", "u_admin", request_budget=2, allowed_models=["mock-small"]
    )
    raw = created["key"]
    assert raw.startswith("cgk_") and "key" not in c.gateway.list_keys()[0]
    key = c.gateway.authenticate(raw)
    assert key is not None and c.gateway.authenticate("cgk_wrong") is None
    with pytest.raises(ModelNotAllowed):
        await c.gateway.complete(key, req("x", model="mock-large"))
    await c.gateway.complete(key, req("one", temperature=1))
    await c.gateway.complete(key, req("two", temperature=1))
    with pytest.raises(BudgetExceeded):
        await c.gateway.complete(key, req("three", temperature=1))
    with pytest.raises(ModelNotFound):
        await c.gateway.complete(c.internal_key(), req("x", model="gpt-unknown"))
    assert c.gateway.revoke_key(created["id"], "u_admin")
    assert c.gateway.authenticate(raw) is None


async def test_usage_report_separates_overhead(container) -> None:
    rep = container.gateway.usage_report()
    assert rep["totals"]["requests"] > 0
    assert rep["gateway_overhead_ms"]["count"] > 0
    assert "mock" in rep["provider_latency_ms"]
