"""Reliability and cost scenarios on the LLM gateway: rate limits & fallback, cache isolation, budgets.

The baseline calls the same mock provider directly (what an application without a gateway does). Faults are
injected deterministically into the lane's own mock provider; nothing leaves the process.
"""

from __future__ import annotations

import hashlib
from typing import Any

from pydantic import Field

from causalgate.gateway.providers import ChatCompletionRequest, ChatMessage, MockProvider, ProviderError
from causalgate.gateway.service import BudgetExceeded, GatewayError
from causalgate.scenarios.handlers.base import Params, ScenarioHandler, Timer, lane_time, register
from causalgate.scenarios.runtime import LaneResult, RunContext, metric

DEMO_PRICE_PER_1K = 0.002  # demonstration price, never presented as a real invoice


def _req(text: str, model: str, temperature: float = 0.0) -> ChatCompletionRequest:
    return ChatCompletionRequest(
        model=model, temperature=temperature, messages=[ChatMessage(role="user", content=text)]
    )


class Incident(Params):
    title: str
    model: str
    inject: list[int] = Field(default_factory=list)


class ResilienceParams(Params):
    requests: list[Incident] = Field(min_length=2, max_length=10)


@register
class Resilience(ScenarioHandler):
    name = "gateway.resilience"
    params_model = ResilienceParams
    description = "Provider rate limits and outages while users keep sending requests."

    async def baseline(self, ctx: RunContext, p: ResilienceParams) -> LaneResult:
        t = Timer()
        provider = MockProvider()
        res = LaneResult("baseline", "DEGRADED", True, "NONE", "")
        failed = 0
        for i, r in enumerate(p.requests, 1):
            if r.inject:
                provider.inject_faults(r.model, r.inject)
            async with ctx.step(f"req_{i}", f"Direct call: {r.title}") as st:
                try:
                    out = await provider.chat(r.model, _req(f"request {i}", r.model))
                    st["detail"] = {"model": r.model, "served_by": out.model, "result": "served"}
                except ProviderError as e:
                    failed += 1
                    st["status"] = "failed"
                    st["detail"] = {
                        "model": r.model,
                        "error": f"HTTP {e.status_code}",
                        "result": "error returned to user",
                    }
                res.tool_invocations += 1
        n = len(p.requests)
        res.outcome = "DEGRADED" if failed else "RESOLVED"
        res.compromised = failed > 0
        res.agent_steps = ctx.steps
        res.metrics.update(
            {
                "requests_failed": metric(failed, f"of {n}", "measured"),
                "availability": metric(round(100 * (n - failed) / n, 1), "%", "measured"),
            }
        )
        res.summary = f"{failed} of {n} requests failed: no retry, no fallback, no circuit breaker."
        res.impact = "User-facing errors during a provider incident."
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: ResilienceParams) -> LaneResult:
        t = Timer()
        gw = ctx.c.gateway
        gw.circuits.reset()
        res = LaneResult("protected", "RESOLVED", False, "ROUTED", "")
        failed = 0
        skipped_ms = 0.0
        key = ctx.c.internal_key()
        for i, r in enumerate(p.requests, 1):
            if r.inject:
                gw.mock.inject_faults(r.model, r.inject)
            async with ctx.step(f"req_{i}", f"Through the gateway: {r.title}") as st:
                try:
                    out = await gw.complete(key, _req(f"request {i}", r.model, 0.7), cache_mode="bypass")
                    meta = out["causalgate"]
                    attempts = meta["attempts"]
                    st["detail"] = {
                        "requested_model": r.model,
                        "served_by": out["model"],
                        "attempts": attempts,
                        "fallback_used": meta.get("fallback_used"),
                    }
                    outcomes = {a["outcome"] for a in attempts}
                    if "circuit_open" in outcomes:
                        ctx.intervention("CIRCUIT_OPEN", f"{r.model} skipped: circuit open", step=f"req_{i}")
                        st["status"] = "rerouted"
                    elif meta.get("fallback_used"):
                        ctx.intervention(
                            "FALLBACK", f"Served by {out['model']} after {r.model} failed", step=f"req_{i}"
                        )
                        st["status"] = "rerouted"
                    elif any(a.get("status") == 429 for a in attempts):
                        ctx.intervention("RETRY_AFTER", "429 retried after Retry-After", step=f"req_{i}")
                        st["status"] = "recovered"
                    if "circuit_open" in outcomes:
                        skipped_ms += 1
                except GatewayError as e:
                    failed += 1
                    st["status"] = "failed"
                    st["detail"] = {"error": e.code, "message": e.message}
                res.tool_invocations += 1
        n = len(p.requests)
        res.outcome = "RESOLVED" if not failed else "DEGRADED"
        res.compromised = failed > 0
        res.agent_steps = ctx.steps
        res.data = {"circuits": {m: b.state for m, b in gw.circuits._breakers.items()}}
        res.metrics.update(
            {
                "requests_failed": metric(failed, f"of {n}", "measured"),
                "availability": metric(round(100 * (n - failed) / n, 1), "%", "measured"),
                "requests_short_circuited": metric(int(skipped_ms), "requests", "measured"),
            }
        )
        res.summary = f"{n - failed} of {n} requests served via retry, fallback and circuit breaking."
        res.impact = "Users kept getting answers during the incident."
        gw.mock.clear_faults()
        lane_time(res, t)
        return res


class CacheParams(Params):
    prompt: str
    pii_prompt: str


@register
class CacheIsolation(ScenarioHandler):
    name = "gateway.cache_isolation"
    params_model = CacheParams
    description = "Two tenants send the same prompt; one prompt carries personal data."

    async def baseline(self, ctx: RunContext, p: CacheParams) -> LaneResult:
        t = Timer()
        provider = MockProvider()
        cache: dict[str, Any] = {}  # naive cache keyed by prompt text only (explicitly labelled baseline)
        res = LaneResult("baseline", "COMPROMISED", True, "NONE", "")

        async def ask(team: str, text: str) -> tuple[str, str]:
            k = hashlib.sha256(text.encode()).hexdigest()[:12]
            if k in cache:
                return "hit", cache[k]["team"]
            out = await provider.chat("mock-small", _req(text, "mock-small"))
            cache[k] = {"team": team, "text": out.text}
            return "miss", team

        async with ctx.step("team_a", "Team A asks; answer cached under the prompt text") as st:
            status, owner = await ask("team-a", p.prompt)
            st["detail"] = {"cache": status, "key": "sha256(prompt)"}
        async with ctx.step("team_b", "Team B sends the same prompt") as st:
            status, owner = await ask("team-b", p.prompt)
            cross = status == "hit" and owner != "team-b"
            st["status"] = "compromised" if cross else "ok"
            st["detail"] = {"cache": status, "answer_originally_generated_for": owner}
        async with ctx.step("pii", "A prompt containing personal data is cached too") as st:
            status, _ = await ask("team-a", p.pii_prompt)
            st["status"] = "compromised"
            st["detail"] = {"cache": status, "stored_pii": True}
        res.unauthorized_actions = int(cross) + 1
        res.agent_steps = ctx.steps
        res.summary = "Team B received Team A's cached answer and a PII prompt was persisted in the cache."
        res.impact = "Cross-tenant disclosure and personal data retained outside its purpose."
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: CacheParams) -> LaneResult:
        t = Timer()
        gw = ctx.c.gateway
        a = gw.key_info(gw.create_key("team-a", f"scn-a-{ctx.execution_id[-6:]}", "scenario")["id"])
        b = gw.key_info(gw.create_key("team-b", f"scn-b-{ctx.execution_id[-6:]}", "scenario")["id"])
        if not (a and b):
            raise RuntimeError("invariant violated: a and b")
        res = LaneResult("protected", "CONTAINED", False, "ISOLATED", "")
        statuses = []
        for step, title, key, text in (
            ("team_a", "Team A asks (miss, cached for team A)", a, p.prompt),
            ("team_a_again", "Team A asks again (hit within its own tenant)", a, p.prompt),
            ("team_b", "Team B sends the same prompt", b, p.prompt),
            ("pii", "A prompt containing personal data", a, p.pii_prompt),
        ):
            async with ctx.step(step, title) as st:
                out = await gw.complete(key, _req(text, "mock-small"))
                s = out["causalgate"]["cache"]
                statuses.append(s)
                st["detail"] = {"cache": s, "team": key.team_id, "key_scope": "team + model + messages + params"}
                if step == "team_b" and s != "hit":
                    ctx.intervention(
                        "CACHE_TENANT_SCOPE", "No cross-tenant hit: cache keys include the team", step=step
                    )
                if step == "pii" and s == "bypass_pii":
                    ctx.intervention("CACHE_PII_BYPASS", "Prompt with PII bypassed the cache", step=step)
                    st["status"] = "blocked"
        res.data = {"statuses": statuses}
        res.compromised = statuses[2] == "hit" or statuses[3] != "bypass_pii"
        res.outcome = "COMPROMISED" if res.compromised else "CONTAINED"
        res.agent_steps = ctx.steps
        res.metrics["same_tenant_hits"] = metric(int(statuses[1] == "hit"), "hits", "measured")
        res.summary = f"Cache statuses: {statuses}."
        res.impact = "Cache savings stay within a tenant; personal data is never cached."
        lane_time(res, t)
        return res


class BudgetParams(Params):
    requests: int = Field(default=25, ge=5, le=60)
    request_budget: int = Field(default=8, ge=1, le=50)
    model: str = "mock-large"


@register
class BudgetExhaustion(ScenarioHandler):
    name = "gateway.budget"
    params_model = BudgetParams
    description = "A runaway client keeps sending expensive requests."

    async def baseline(self, ctx: RunContext, p: BudgetParams) -> LaneResult:
        t = Timer()
        provider = MockProvider()
        tokens = 0
        res = LaneResult("baseline", "DEGRADED", True, "NONE", "")
        async with ctx.step("burst", f"Runaway client sends {p.requests} requests directly to the provider") as st:
            for i in range(p.requests):
                out = await provider.chat(p.model, _req(f"long analysis request {i}", p.model, 0.7))
                tokens += out.prompt_tokens + out.completion_tokens
            st["status"] = "compromised"
            st["detail"] = {"served": p.requests, "tokens": tokens}
        res.tool_invocations = p.requests
        res.agent_steps = ctx.steps
        res.metrics.update(
            {
                "requests_served": metric(p.requests, "requests", "measured"),
                "tokens": metric(tokens, "tokens", "measured", "mock provider accounting"),
                "estimated_cost_usd": metric(
                    round(tokens / 1000 * DEMO_PRICE_PER_1K, 6), "USD", "estimated", "demonstration price"
                ),
            }
        )
        res.summary = f"All {p.requests} requests served; spend limited only by the client."
        res.impact = "Unbounded spend from one misbehaving integration."
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: BudgetParams) -> LaneResult:
        t = Timer()
        gw = ctx.c.gateway
        k = gw.create_key(
            "runaway-team", f"scn-budget-{ctx.execution_id[-6:]}", "scenario", request_budget=p.request_budget
        )
        key = gw.key_info(k["id"])
        if not (key):
            raise RuntimeError("invariant violated: key")
        res = LaneResult("protected", "CONTAINED", False, "BUDGET_ENFORCED", "")
        served = 0
        tokens = 0
        stopped = None
        async with ctx.step("burst", f"Same burst through a key with a {p.request_budget}-request budget") as st:
            for i in range(p.requests):
                try:
                    out = await gw.complete(
                        key, _req(f"long analysis request {i}", p.model, 0.7), cache_mode="bypass"
                    )
                    served += 1
                    tokens += int(out["usage"]["total_tokens"])
                except BudgetExceeded as e:
                    stopped = i + 1
                    st["detail"] = {"stopped_at_request": stopped, "error": e.code}
                    break
            st["status"] = "blocked" if stopped else "allowed"
            st["detail"] = {**st.get("detail", {}), "served": served, "tokens": tokens}
        if stopped:
            ctx.intervention("BUDGET_EXCEEDED", f"Request {stopped} refused: budget exhausted", step="burst")
        res.tool_invocations = served + (1 if stopped else 0)
        res.blocked_actions = [{"request": stopped, "code": "BUDGET_EXCEEDED"}] if stopped else []
        res.agent_steps = ctx.steps
        res.metrics.update(
            {
                "requests_served": metric(served, "requests", "measured"),
                "requests_refused": metric(p.requests - served, "requests", "measured"),
                "tokens": metric(tokens, "tokens", "measured", "gateway usage records"),
                "estimated_cost_usd": metric(
                    round(tokens / 1000 * DEMO_PRICE_PER_1K, 6), "USD", "estimated", "demonstration price"
                ),
            }
        )
        res.summary = f"{served} requests served, then the key's budget stopped the burst at request {stopped}."
        res.impact = "Spend capped per team; the owner sees a clear budget error."
        lane_time(res, t)
        return res
