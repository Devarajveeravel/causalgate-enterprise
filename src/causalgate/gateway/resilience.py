"""Circuit breakers and caches for the LLM gateway."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from causalgate.security.canonical import canonical_hash


# --------------------------------------------------------------------------- circuit breaker
class CircuitBreaker:
    """Classic three-state breaker. ``open`` after N consecutive failures; one probe allowed after cooldown."""

    def __init__(
        self,
        key: str,
        failure_threshold: int = 3,
        cooldown_s: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.key = key
        self.failure_threshold = failure_threshold
        self.cooldown_s = cooldown_s
        self._clock = clock
        self.state = "closed"
        self.failures = 0
        self.opened_at: float | None = None
        self.total_failures = 0
        self.total_successes = 0
        self._probe_in_flight = False
        self._lock = threading.Lock()

    def allow(self) -> bool:
        with self._lock:
            if self.state == "closed":
                return True
            if self.state == "open":
                if self.opened_at is None:
                    raise RuntimeError("invariant violated: self.opened_at is None")
                if self._clock() - self.opened_at >= self.cooldown_s:
                    self.state = "half_open"
                    self._probe_in_flight = True
                    return True
                return False
            # half_open: only one probe at a time
            if self._probe_in_flight:
                return False
            self._probe_in_flight = True
            return True

    def record_success(self) -> None:
        with self._lock:
            self.total_successes += 1
            self.failures = 0
            self.state = "closed"
            self.opened_at = None
            self._probe_in_flight = False

    def record_failure(self) -> None:
        with self._lock:
            self.total_failures += 1
            self.failures += 1
            self._probe_in_flight = False
            if self.state == "half_open" or self.failures >= self.failure_threshold:
                self.state = "open"
                self.opened_at = self._clock()

    def snapshot(self) -> dict[str, Any]:
        remaining = None
        if self.state == "open" and self.opened_at is not None:
            remaining = max(0.0, self.cooldown_s - (self._clock() - self.opened_at))
        return {
            "key": self.key,
            "state": self.state,
            "consecutive_failures": self.failures,
            "total_failures": self.total_failures,
            "total_successes": self.total_successes,
            "cooldown_remaining_s": round(remaining, 2) if remaining is not None else None,
        }


class CircuitRegistry:
    def __init__(
        self, failure_threshold: int = 3, cooldown_s: float = 30.0, clock: Callable[[], float] = time.monotonic
    ):
        self.failure_threshold = failure_threshold
        self.cooldown_s = cooldown_s
        self._clock = clock
        self._breakers: dict[str, CircuitBreaker] = {}
        self._lock = threading.Lock()

    def configure(self, failure_threshold: int, cooldown_s: float) -> None:
        self.failure_threshold, self.cooldown_s = failure_threshold, cooldown_s
        for b in self._breakers.values():
            b.failure_threshold, b.cooldown_s = failure_threshold, cooldown_s

    def get(self, key: str) -> CircuitBreaker:
        with self._lock:
            if key not in self._breakers:
                self._breakers[key] = CircuitBreaker(key, self.failure_threshold, self.cooldown_s, self._clock)
            return self._breakers[key]

    def reset(self) -> None:
        with self._lock:
            self._breakers.clear()

    def snapshot(self) -> list[dict[str, Any]]:
        return [b.snapshot() for b in self._breakers.values()]


# --------------------------------------------------------------------------- caches
def exact_cache_key(team_id: str, model: str, messages: list[dict[str, Any]], params: dict[str, Any]) -> str:
    # The team id is part of the key: identical prompts from different tenants never share an entry.
    return canonical_hash({"team": team_id, "model": model, "messages": messages, "params": params})


@dataclass
class CacheStats:
    hits: int = 0
    misses: int = 0
    semantic_hits: int = 0
    bypass_pii: int = 0
    bypass_nondeterministic: int = 0
    evictions: int = 0

    def as_dict(self) -> dict[str, Any]:
        lookups = self.hits + self.misses + self.semantic_hits
        return {**self.__dict__, "hit_rate": ((self.hits + self.semantic_hits) / lookups) if lookups else None}


class ExactCache:
    def __init__(
        self, max_entries: int = 5000, ttl_s: float = 3600.0, clock: Callable[[], float] = time.monotonic
    ):
        self.max_entries = max_entries
        self.ttl_s = ttl_s
        self._clock = clock
        self._data: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._lock = threading.Lock()
        self.stats = CacheStats()

    def get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return None
            exp, value = item
            if exp < self._clock():
                del self._data[key]
                return None
            self._data.move_to_end(key)
            return value

    def set(self, key: str, value: dict[str, Any]) -> None:
        with self._lock:
            self._data[key] = (self._clock() + self.ttl_s, value)
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)
                self.stats.evictions += 1

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __len__(self) -> int:
        return len(self._data)


class RedisExactCache(ExactCache):
    """Same semantics backed by Redis (optional deployment profile)."""

    def __init__(self, url: str, ttl_s: float = 3600.0):
        super().__init__(ttl_s=ttl_s)
        import json

        import redis

        self._json = json
        self._r = redis.Redis.from_url(url, socket_timeout=0.2, socket_connect_timeout=0.5)

    def get(self, key: str) -> dict[str, Any] | None:
        try:
            raw = self._r.get(f"cg:cache:{key}")
        except Exception:
            return None
        return self._json.loads(raw) if raw else None

    def set(self, key: str, value: dict[str, Any]) -> None:
        try:
            self._r.setex(f"cg:cache:{key}", int(self.ttl_s), self._json.dumps(value))
        except Exception:
            return

    def __len__(self) -> int:
        return -1


@dataclass
class _SemEntry:
    vec: np.ndarray
    value: dict[str, Any]
    expires: float


@dataclass
class SemanticCache:
    """Embedding-similarity cache, partitioned per (team, model). Disabled by default (see docs)."""

    embed: Callable[[str], np.ndarray]
    threshold: float = 0.95
    ttl_s: float = 3600.0
    max_per_partition: int = 500
    _parts: dict[tuple[str, str], list[_SemEntry]] = field(default_factory=dict)

    def lookup(self, team_id: str, model: str, text: str) -> tuple[dict[str, Any] | None, float]:
        entries = self._parts.get((team_id, model))
        if not entries:
            return None, 0.0
        now = time.monotonic()
        q = self.embed(text)
        best, best_sim = None, 0.0
        for e in entries:
            if e.expires < now:
                continue
            sim = float(np.dot(q, e.vec))
            if sim > best_sim:
                best, best_sim = e, sim
        if best is not None and best_sim >= self.threshold:
            return best.value, best_sim
        return None, best_sim

    def store(self, team_id: str, model: str, text: str, value: dict[str, Any]) -> None:
        part = self._parts.setdefault((team_id, model), [])
        part.append(_SemEntry(self.embed(text), value, time.monotonic() + self.ttl_s))
        if len(part) > self.max_per_partition:
            del part[0]
