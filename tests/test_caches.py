"""Optional cache backends: semantic cache (partitioning, threshold, TTL, eviction, PII) and the Redis exact cache."""

from __future__ import annotations

import pytest

from causalgate.gateway.providers import ChatCompletionRequest, ChatMessage
from causalgate.gateway.resilience import RedisExactCache, SemanticCache
from causalgate.rag.embeddings import HashingEmbedder


def _req(content: str) -> ChatCompletionRequest:
    return ChatCompletionRequest(
        model="mock-small", temperature=0, messages=[ChatMessage(role="user", content=content)]
    )


def test_semantic_cache_partition_threshold_ttl_and_eviction(monkeypatch) -> None:
    emb = HashingEmbedder()
    cache = SemanticCache(embed=emb.embed, threshold=0.9, ttl_s=60, max_per_partition=2)
    cache.store("team-a", "mock-small", "What is the refund window for damaged items?", {"id": "r1"})

    hit, sim = cache.lookup("team-a", "mock-small", "what is the refund window for damaged items")
    assert hit == {"id": "r1"} and sim >= 0.9
    # another team or another model never sees team-a's entry
    assert cache.lookup("team-b", "mock-small", "What is the refund window for damaged items?")[0] is None
    assert cache.lookup("team-a", "mock-large", "What is the refund window for damaged items?")[0] is None
    # an unrelated prompt stays below the threshold
    miss, low = cache.lookup("team-a", "mock-small", "Summarize the quarterly security incident report")
    assert miss is None and low < 0.9

    # bounded partition: the oldest entry is evicted
    cache.store("team-a", "mock-small", "shipping time to Canada", {"id": "r2"})
    cache.store("team-a", "mock-small", "warranty length for headphones", {"id": "r3"})
    assert cache.lookup("team-a", "mock-small", "What is the refund window for damaged items?")[0] is None
    assert cache.lookup("team-a", "mock-small", "warranty length for headphones")[0] == {"id": "r3"}

    # expired entries are ignored
    import causalgate.gateway.resilience as res

    real = res.time.monotonic
    monkeypatch.setattr(res.time, "monotonic", lambda: real() + 120)
    assert cache.lookup("team-a", "mock-small", "warranty length for headphones")[0] is None


async def test_gateway_semantic_cache_hits_paraphrase_but_never_stores_pii(fresh_container) -> None:
    c = fresh_container
    c.gateway.semantic = SemanticCache(embed=c.embedder.embed, threshold=0.9)
    key = c.internal_key()

    first = await c.gateway.complete(key, _req("What is the refund window for damaged items?"))
    assert first["causalgate"]["cache"] not in ("hit", "semantic_hit")
    second = await c.gateway.complete(key, _req("what is the refund window for damaged items"))
    assert second["causalgate"]["cache"] == "semantic_hit"
    assert second["choices"][0]["message"]["content"] == first["choices"][0]["message"]["content"]

    pii = "My email is jane.doe@example.com. What is the refund window for damaged items?"
    r = await c.gateway.complete(key, _req(pii))
    assert r["causalgate"]["cache"] == "bypass_pii"
    partition = c.gateway.semantic._parts[(key.team_id, "mock-small")]
    assert len(partition) == 1  # only the first, PII-free prompt was ever stored


def test_redis_exact_cache_roundtrip_ttl_and_fail_open(monkeypatch) -> None:
    fakeredis = pytest.importorskip("fakeredis")
    import redis

    server = fakeredis.FakeServer()
    monkeypatch.setattr(redis.Redis, "from_url", staticmethod(lambda *a, **k: fakeredis.FakeRedis(server=server)))
    cache = RedisExactCache("redis://unused:6379/0", ttl_s=30)
    cache.set("k1", {"answer": 42})
    assert cache.get("k1") == {"answer": 42}
    assert cache.get("missing") is None
    raw = fakeredis.FakeRedis(server=server)
    assert 0 < raw.ttl("cg:cache:k1") <= 30  # entries expire

    # Redis outages must not break requests: reads miss and writes are dropped
    server.connected = False
    assert cache.get("k1") is None
    cache.set("k2", {"answer": 1})
