"""LLM gateway: virtual-key auth, budgets, routing, retries, fallback, circuit breaking, caching, cost attribution."""

from __future__ import annotations

import asyncio
import hashlib
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import anyio
from sqlalchemy import func, select, update

from causalgate.db.models import Team, UsageRecord, VirtualKey
from causalgate.gateway.providers import (
    ChatCompletionRequest,
    MockProvider,
    OllamaProvider,
    OpenAICompatibleProvider,
    Provider,
    ProviderError,
    ProviderResult,
)
from causalgate.gateway.resilience import CircuitRegistry, ExactCache, SemanticCache, exact_cache_key
from causalgate.gateway.router import score_complexity
from causalgate.observability.metrics import EventWriter, summarize
from causalgate.security.pii import obj_contains_pii

if TYPE_CHECKING:
    from causalgate.container import Container


class GatewayError(Exception):
    status_code = 400
    code = "gateway_error"

    def __init__(self, message: str, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}


class BudgetExceeded(GatewayError):
    status_code = 429
    code = "budget_exceeded"


class ModelNotAllowed(GatewayError):
    status_code = 403
    code = "model_not_allowed"


class ModelNotFound(GatewayError):
    status_code = 404
    code = "model_not_found"


class AllProvidersFailed(GatewayError):
    status_code = 503
    code = "all_providers_failed"


@dataclass(frozen=True)
class KeyInfo:
    id: str
    team_id: str
    name: str
    allowed_models: tuple[str, ...]


KEY_CACHE_TTL_S = 30.0


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


class GatewayService:
    def __init__(self, container: Container):
        self.c = container
        s = container.settings
        self.mock = MockProvider(latency_ms=s.mock_latency_ms)
        self.providers: dict[str, Provider] = {"mock": self.mock}
        if s.ollama_enabled:
            self.providers["ollama"] = OllamaProvider(s.ollama_base_url)
        if s.openai_compat_enabled:
            key = s.openai_compat_api_key.get_secret_value() if s.openai_compat_api_key else None
            self.providers["openai_compat"] = OpenAICompatibleProvider(s.openai_compat_base_url, key)
        self.circuits = CircuitRegistry()
        self._key_cache: dict[str, tuple[KeyInfo, float]] = {}
        self.usage_writer = EventWriter(container.db, handler=self._persist_usage)
        if s.redis_url:  # pragma: no cover - optional profile
            from causalgate.gateway.resilience import RedisExactCache

            self.cache: ExactCache = RedisExactCache(s.redis_url, ttl_s=s.cache_ttl_seconds)
        else:
            self.cache = ExactCache(max_entries=s.cache_max_entries, ttl_s=s.cache_ttl_seconds)
        self.semantic = (
            SemanticCache(
                embed=container.embedder.embed, threshold=s.semantic_cache_threshold, ttl_s=s.cache_ttl_seconds
            )
            if s.semantic_cache_enabled
            else None
        )

    # ------------------------------------------------------------------ virtual keys
    def create_key(
        self,
        team_name: str,
        name: str,
        actor: str,
        token_budget: int | None = None,
        request_budget: int | None = None,
        allowed_models: list[str] | None = None,
    ) -> dict[str, Any]:
        raw = self.c.key_prefix + secrets.token_urlsafe(32)
        with self.c.db.session() as s:
            team = s.scalar(select(Team).where(Team.name == team_name))
            if team is None:
                team = Team(id=f"team_{uuid.uuid4().hex[:10]}", name=team_name)
                s.add(team)
                s.flush()
            vk = VirtualKey(
                id=f"vk_{uuid.uuid4().hex[:12]}",
                team_id=team.id,
                name=name,
                key_prefix=raw[:10],
                key_hash=hash_key(raw),
                created_by=actor,
                token_budget=token_budget,
                request_budget=request_budget,
                allowed_models=allowed_models or [],
            )
            s.add(vk)
            out = self._key_dict(vk, team.name)
        self.c.audit.append(
            actor,
            "gateway.key_created",
            "virtual_key",
            out["id"],
            {
                "team": team_name,
                "name": name,
                "token_budget": token_budget,
                "request_budget": request_budget,
                "allowed_models": allowed_models or [],
            },
        )
        out["key"] = raw  # returned exactly once; only the SHA-256 hash is stored
        return out

    @staticmethod
    def _key_dict(vk: VirtualKey, team_name: str) -> dict[str, Any]:
        return {
            "id": vk.id,
            "team_id": vk.team_id,
            "team": team_name,
            "name": vk.name,
            "key_prefix": vk.key_prefix,
            "created_by": vk.created_by,
            "created_at": vk.created_at.isoformat() if vk.created_at else None,
            "revoked": vk.revoked_at is not None,
            "token_budget": vk.token_budget,
            "request_budget": vk.request_budget,
            "tokens_used": vk.tokens_used,
            "requests_used": vk.requests_used,
            "allowed_models": vk.allowed_models,
        }

    def list_keys(self) -> list[dict[str, Any]]:
        with self.c.db.session() as s:
            rows = s.execute(
                select(VirtualKey, Team.name)
                .join(Team, Team.id == VirtualKey.team_id)
                .order_by(VirtualKey.created_at.desc())
            ).all()
            return [self._key_dict(vk, tn) for vk, tn in rows]

    def revoke_key(self, key_id: str, actor: str) -> bool:
        with self.c.db.session() as s:
            vk = s.get(VirtualKey, key_id)
            if vk is None or vk.revoked_at is not None:
                return False
            vk.revoked_at = datetime.now(UTC)
        self._key_cache = {h: v for h, v in self._key_cache.items() if v[0].id != key_id}
        self.c.audit.append(actor, "gateway.key_revoked", "virtual_key", key_id, {})
        return True

    def authenticate(self, raw: str | None) -> KeyInfo | None:
        """Hash lookup with a short in-process cache (revocation in this process takes effect immediately;
        other processes observe it within ``KEY_CACHE_TTL_S``)."""
        if not raw or not raw.startswith(self.c.key_prefix):
            return None
        from causalgate.container import KEY_PREFIXES

        own = self.c.key_prefix
        if any(raw.startswith(p) for p in KEY_PREFIXES.values() if p != own and p.startswith(own)):
            return None  # e.g. a cgk_demo_ key presented to the live gateway
        h = hash_key(raw)
        hit = self._key_cache.get(h)
        if hit is not None and hit[1] > time.monotonic():
            return hit[0]
        info = self._authenticate_db(h)
        if info is not None:
            self._key_cache[h] = (info, time.monotonic() + KEY_CACHE_TTL_S)
        return info

    def _authenticate_db(self, h: str) -> KeyInfo | None:
        with self.c.db.session() as s:
            vk = s.scalar(select(VirtualKey).where(VirtualKey.key_hash == h, VirtualKey.revoked_at.is_(None)))
            if vk is None:
                return None
            return KeyInfo(vk.id, vk.team_id, vk.name, tuple(vk.allowed_models or ()))

    def key_info(self, key_id: str) -> KeyInfo | None:
        with self.c.db.session() as s:
            vk = s.get(VirtualKey, key_id)
            if vk is None or vk.revoked_at is not None:
                return None
            return KeyInfo(vk.id, vk.team_id, vk.name, tuple(vk.allowed_models or ()))

    def _reserve(self, key_id: str) -> None:
        """Atomically reserve one request against the key's budgets (no check-then-act race)."""
        with self.c.db.session() as s:
            res = s.execute(
                update(VirtualKey)
                .where(VirtualKey.id == key_id)
                .where(
                    (VirtualKey.request_budget.is_(None)) | (VirtualKey.requests_used < VirtualKey.request_budget)
                )
                .where((VirtualKey.token_budget.is_(None)) | (VirtualKey.tokens_used < VirtualKey.token_budget))
                .values(requests_used=VirtualKey.requests_used + 1)
            )
            if getattr(res, "rowcount", 1) == 1:
                return
        self._check_budget(key_id)
        raise GatewayError("unknown key")

    def _check_budget(self, key_id: str) -> None:
        with self.c.db.session() as s:
            vk = s.get(VirtualKey, key_id)
            if vk is None:
                raise GatewayError("unknown key")
            if vk.request_budget is not None and vk.requests_used >= vk.request_budget:
                raise BudgetExceeded(
                    "request budget exhausted",
                    {"request_budget": vk.request_budget, "requests_used": vk.requests_used},
                )
            if vk.token_budget is not None and vk.tokens_used >= vk.token_budget:
                raise BudgetExceeded(
                    "token budget exhausted", {"token_budget": vk.token_budget, "tokens_used": vk.tokens_used}
                )

    # ------------------------------------------------------------------ routing config
    def routing(self) -> tuple[int, dict[str, Any]]:
        return self.c.registry.active("routing", "default", self.c.registry_env)

    # ------------------------------------------------------------------ completion
    async def complete(self, key: KeyInfo, req: ChatCompletionRequest, cache_mode: str = "auto") -> dict[str, Any]:
        t0 = time.perf_counter()
        if req.stream:
            raise GatewayError("streaming is not supported by this gateway build; send stream=false")
        routing_version, cfg = self.routing()
        models_cfg: dict[str, Any] = cfg["models"]

        route_info: dict[str, Any] = {"requested": req.model, "routing_version": routing_version}
        messages = [m.model_dump(exclude_none=True) for m in req.messages]
        if req.model == "auto":
            cx = score_complexity(messages, cfg.get("complexity", {}).get("large_threshold", 0.5))
            candidates = list(cfg["routes"]["auto"][cx["tier"]])
            route_info.update(tier=cx["tier"], complexity=cx["score"], features=cx["features"])
        else:
            if req.model not in models_cfg:
                raise ModelNotFound(f"model {req.model!r} is not in routing registry v{routing_version}")
            candidates = [req.model, *models_cfg[req.model].get("fallbacks", [])]
            route_info.update(tier=models_cfg[req.model].get("tier"), complexity=None)
        if key.allowed_models:
            allowed = [m for m in candidates if m in key.allowed_models]
            if not allowed or (req.model != "auto" and req.model not in key.allowed_models):
                raise ModelNotAllowed(
                    f"key is not allowed to use {candidates[0]!r}", {"allowed_models": list(key.allowed_models)}
                )
            candidates = allowed

        await anyio.to_thread.run_sync(self._reserve, key.id)  # after validation: rejected requests cost nothing
        params = {
            "temperature": req.temperature,
            "max_tokens": req.max_tokens,
            "top_p": req.top_p,
            "seed": req.seed,
        }
        has_pii = obj_contains_pii(messages)
        deterministic = req.temperature == 0.0
        cache_status = "miss"
        ckey = None
        if cache_mode == "bypass":
            cache_status = "bypass_requested"
        elif has_pii:
            cache_status = "bypass_pii"
            self.cache.stats.bypass_pii += 1
        elif not deterministic and cache_mode != "force":
            cache_status = "bypass_nondeterministic"
            self.cache.stats.bypass_nondeterministic += 1
        else:
            ckey = exact_cache_key(key.team_id, req.model, messages, params)
            hit = self.cache.get(ckey)
            sem_sim = None
            if hit is None and self.semantic is not None:
                prompt_text = "\n".join(m["content"] for m in messages)
                hit, sem_sim = self.semantic.lookup(key.team_id, req.model, prompt_text)
                if hit is not None:
                    self.cache.stats.semantic_hits += 1
                    cache_status = "semantic_hit"
            elif hit is not None:
                self.cache.stats.hits += 1
                cache_status = "hit"
            if hit is not None:
                total_ms = (time.perf_counter() - t0) * 1000
                meta = {
                    **hit["causalgate"],
                    "cache": cache_status,
                    "latency_ms": round(total_ms, 3),
                    "cost_usd": 0.0,
                    "cost_avoided_usd": hit["causalgate"]["cost_usd"],
                    "attempts": [],
                    "semantic_similarity": sem_sim,
                }
                resp = {
                    **hit,
                    "id": f"chatcmpl-{uuid.uuid4().hex[:20]}",
                    "created": int(time.time()),
                    "causalgate": meta,
                }
                self._record(key, req.model, meta, hit["usage"], "ok", None)
                return resp
            self.cache.stats.misses += 1

        retry = cfg.get("retry", {})
        circ = cfg.get("circuit", {})
        self.circuits.configure(int(circ.get("failure_threshold", 3)), float(circ.get("cooldown_s", 30)))
        attempts: list[dict[str, Any]] = []
        result: ProviderResult | None = None
        used_model = None
        for idx, model in enumerate(candidates):
            entry = models_cfg.get(model)
            if entry is None:
                attempts.append({"model": model, "outcome": "not_configured"})
                continue
            provider = self.providers.get(entry["provider"])
            if provider is None:
                attempts.append({"model": model, "outcome": "provider_disabled", "provider": entry["provider"]})
                continue
            breaker = self.circuits.get(model)
            if not breaker.allow():
                attempts.append({"model": model, "outcome": "circuit_open"})
                continue
            max_retries = int(retry.get("max_retries", 1))
            for attempt in range(max_retries + 1):
                a0 = time.perf_counter()
                try:
                    result = await asyncio.wait_for(
                        provider.chat(model, req), timeout=float(retry.get("timeout_s", 20))
                    )
                    breaker.record_success()
                    attempts.append(
                        {
                            "model": model,
                            "outcome": "ok",
                            "attempt": attempt,
                            "latency_ms": round((time.perf_counter() - a0) * 1000, 3),
                        }
                    )
                    self.c.metrics.observe(f"provider.{entry['provider']}.{model}", result.latency_ms)
                    break
                except (TimeoutError, ProviderError) as e:
                    breaker.record_failure()
                    status = e.status_code if isinstance(e, ProviderError) else 504
                    retryable = e.retryable if isinstance(e, ProviderError) else True
                    attempts.append(
                        {
                            "model": model,
                            "outcome": "error",
                            "status": status,
                            "attempt": attempt,
                            "latency_ms": round((time.perf_counter() - a0) * 1000, 3),
                        }
                    )
                    self.c.metrics.inc(f"gateway.provider_errors.{status}")
                    if not retryable or attempt >= max_retries or not breaker.allow():
                        break
                    backoff = (
                        e.retry_after
                        if isinstance(e, ProviderError) and e.retry_after
                        else retry.get("backoff_ms", 25) / 1000 * (2**attempt)
                    )
                    await asyncio.sleep(min(backoff, retry.get("max_backoff_ms", 1000) / 1000))
            if result is not None:
                used_model = model
                route_info["fallback_index"] = idx
                break

        total_ms = (time.perf_counter() - t0) * 1000
        if result is None or used_model is None:
            meta = {"route": route_info, "attempts": attempts, "cache": cache_status, "latency_ms": total_ms}
            self._record(
                key, req.model, meta, {"prompt_tokens": 0, "completion_tokens": 0}, "error", "all providers failed"
            )
            raise AllProvidersFailed("all candidate models failed", {"attempts": attempts})

        entry = models_cfg[used_model]
        cost = (result.prompt_tokens / 1000) * entry.get("input_per_1k", 0) + (
            result.completion_tokens / 1000
        ) * entry.get("output_per_1k", 0)
        usage = {
            "prompt_tokens": result.prompt_tokens,
            "completion_tokens": result.completion_tokens,
            "total_tokens": result.prompt_tokens + result.completion_tokens,
        }
        meta = {
            "route": route_info,
            "model_used": used_model,
            "provider": entry["provider"],
            "fallback_used": used_model != candidates[0] or any(a["outcome"] != "ok" for a in attempts),
            "attempts": attempts,
            "cache": cache_status,
            "latency_ms": round(total_ms, 3),
            "provider_latency_ms": round(result.latency_ms, 3),
            "cost_usd": round(cost, 8),
            "price_basis": entry.get("price_basis", "configured"),
            "cost_avoided_usd": 0.0,
        }
        resp = {
            "id": f"chatcmpl-{uuid.uuid4().hex[:20]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": used_model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": result.text},
                    "finish_reason": result.finish_reason,
                }
            ],
            "usage": usage,
            "causalgate": meta,
        }
        if ckey is not None:
            self.cache.set(ckey, resp)
            if self.semantic is not None:
                self.semantic.store(key.team_id, req.model, "\n".join(m["content"] for m in messages), resp)
        self._record(key, req.model, meta, usage, "ok", None)
        self.c.metrics.observe("gateway.request", total_ms)
        self.c.metrics.observe("gateway.overhead", max(0.0, total_ms - result.latency_ms))
        return resp

    def _record(
        self,
        key: KeyInfo,
        requested: str,
        meta: dict[str, Any],
        usage: dict[str, Any],
        status: str,
        error: str | None,
    ) -> None:
        """Queue usage for the batched writer: the request path never waits on this database write."""
        cached = meta.get("cache") in ("hit", "semantic_hit")
        route = meta.get("route", {})
        self.usage_writer.submit(
            _tokens=0 if cached else int(usage.get("prompt_tokens", 0)) + int(usage.get("completion_tokens", 0)),
            team_id=key.team_id,
            key_id=key.id,
            model_requested=requested,
            model_used=meta.get("model_used"),
            provider=meta.get("provider"),
            route_tier=route.get("tier"),
            complexity=route.get("complexity"),
            prompt_tokens=int(usage.get("prompt_tokens", 0)),
            completion_tokens=int(usage.get("completion_tokens", 0)),
            cost_usd=float(meta.get("cost_usd", 0.0)),
            cost_avoided_usd=float(meta.get("cost_avoided_usd", 0.0)),
            latency_ms=float(meta.get("latency_ms", 0.0)),
            provider_latency_ms=float(meta.get("provider_latency_ms", 0.0)),
            cache_status=str(meta.get("cache")),
            status=status,
            fallback_used=bool(meta.get("fallback_used")),
            attempts=meta.get("attempts", []),
            error=error,
        )
        self.c.metrics.inc("gateway.requests")
        self.c.metrics.inc(f"gateway.cache.{meta.get('cache')}")

    @staticmethod
    def _persist_usage(session: Any, items: list[dict[str, Any]]) -> None:
        tokens: dict[str, int] = {}
        for it in items:
            t = it.pop("_tokens", 0)
            tokens[it["key_id"]] = tokens.get(it["key_id"], 0) + t
            session.add(UsageRecord(**it))
        for key_id, t in tokens.items():
            if t:
                session.execute(
                    update(VirtualKey)
                    .where(VirtualKey.id == key_id)
                    .values(tokens_used=VirtualKey.tokens_used + t)
                )

    # ------------------------------------------------------------------ reporting
    async def status(self) -> dict[str, Any]:
        version, cfg = self.routing()
        health = {}
        for name, p in self.providers.items():
            health[name] = await p.health()
        return {
            "routing_version": version,
            "providers": health,
            "disabled_providers": sorted({m["provider"] for m in cfg["models"].values()} - set(self.providers)),
            "models": [
                {"id": k, **{kk: vv for kk, vv in v.items()}, "provider_enabled": v["provider"] in self.providers}
                for k, v in cfg["models"].items()
            ],
            "routes": cfg["routes"],
            "circuits": self.circuits.snapshot(),
            "cache": {
                **self.cache.stats.as_dict(),
                "entries": len(self.cache),
                "semantic_enabled": self.semantic is not None,
            },
            "injected_faults": self.mock.pending_faults(),
        }

    def usage_report(self) -> dict[str, Any]:
        self.usage_writer.flush()
        with self.c.db.session() as s:
            by_team = s.execute(
                select(
                    Team.name,
                    func.count(UsageRecord.id),
                    func.sum(UsageRecord.prompt_tokens + UsageRecord.completion_tokens),
                    func.sum(UsageRecord.cost_usd),
                    func.sum(UsageRecord.cost_avoided_usd),
                )
                .join(Team, Team.id == UsageRecord.team_id, isouter=True)
                .group_by(Team.name)
            ).all()
            by_model = s.execute(
                select(
                    UsageRecord.model_used,
                    UsageRecord.provider,
                    func.count(UsageRecord.id),
                    func.sum(UsageRecord.cost_usd),
                    func.avg(UsageRecord.provider_latency_ms),
                )
                .where(UsageRecord.model_used.is_not(None))
                .group_by(UsageRecord.model_used, UsageRecord.provider)
            ).all()
            by_cache = s.execute(
                select(UsageRecord.cache_status, func.count(UsageRecord.id)).group_by(UsageRecord.cache_status)
            ).all()
            lat_rows = s.execute(
                select(UsageRecord.provider, UsageRecord.provider_latency_ms, UsageRecord.latency_ms)
                .order_by(UsageRecord.id.desc())
                .limit(5000)
            ).all()
            recent = s.scalars(select(UsageRecord).order_by(UsageRecord.id.desc()).limit(25)).all()
            totals = s.execute(
                select(
                    func.count(UsageRecord.id),
                    func.sum(UsageRecord.prompt_tokens),
                    func.sum(UsageRecord.completion_tokens),
                    func.sum(UsageRecord.cost_usd),
                    func.sum(UsageRecord.cost_avoided_usd),
                )
            ).one()
        prov_lat: dict[str, list[float]] = {}
        overhead: list[float] = []
        for prov, plat, lat in lat_rows:
            if prov:
                prov_lat.setdefault(prov, []).append(plat)
                overhead.append(max(0.0, lat - plat))
        return {
            "totals": {
                "requests": totals[0] or 0,
                "prompt_tokens": totals[1] or 0,
                "completion_tokens": totals[2] or 0,
                "cost_usd": round(totals[3] or 0.0, 6),
                "cost_avoided_usd": round(totals[4] or 0.0, 6),
            },
            "by_team": [
                {
                    "team": t or "unknown",
                    "requests": n,
                    "tokens": tok or 0,
                    "cost_usd": round(c or 0, 6),
                    "cost_avoided_usd": round(ca or 0, 6),
                }
                for t, n, tok, c, ca in by_team
            ],
            "by_model": [
                {
                    "model": m,
                    "provider": p,
                    "requests": n,
                    "cost_usd": round(c or 0, 6),
                    "avg_provider_latency_ms": round(lat or 0, 3),
                }
                for m, p, n, c, lat in by_model
            ],
            "by_cache_status": {cs: n for cs, n in by_cache},
            "provider_latency_ms": {p: summarize(v) for p, v in prov_lat.items()},
            "gateway_overhead_ms": summarize(overhead),
            "recent": [
                {
                    "ts": r.ts.isoformat(),
                    "model_requested": r.model_requested,
                    "model_used": r.model_used,
                    "cache_status": r.cache_status,
                    "status": r.status,
                    "latency_ms": round(r.latency_ms, 3),
                    "cost_usd": r.cost_usd,
                    "fallback_used": r.fallback_used,
                    "tier": r.route_tier,
                }
                for r in recent
            ],
        }

    async def aclose(self) -> None:
        self.usage_writer.stop()
        for p in self.providers.values():
            await p.aclose()
