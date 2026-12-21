"""In-app per-client rate limiting for hosts without the nginx edge (PaaS public demos).

The zones and rates mirror ``deploy/nginx/causalgate-public-demo.conf`` so a public demo is protected the same way
whether nginx sits in front or not. Token buckets per (zone, client), in memory, bounded in size: this protects one
process (a public demo runs one); behind several processes put a shared edge (nginx, the platform's WAF) in front.

The client is, in order: the header named by ``CG_RATE_LIMIT_CLIENT_IP_HEADER`` when the platform's edge always sets
it (e.g. ``cf-connecting-ip`` on Render, which sits behind Cloudflare); else, with ``CG_RATE_LIMIT_PROXY_HOPS=N``, the
N-th address from the right of ``X-Forwarded-For`` - the one appended by your own edge, which a client cannot forge;
else the socket peer. Configure either only when every request really passes through that edge.
"""

from __future__ import annotations

import json
import math
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

from starlette.types import ASGIApp, Receive, Scope, Send


@dataclass(frozen=True)
class Zone:
    name: str
    per_second: float  # refill rate
    burst: int  # bucket size (nginx burst + 1)


# Same numbers as the nginx public-demo edge (rate, burst with nodelay).
ZONES = {
    "login": Zone("login", 10 / 60, 6),  # demo-login (token minting) 10/min, burst 5
    "execute": Zone("execute", 6 / 60, 4),  # scenario execute + replay 6/min, burst 3
    "benchmark": Zone("benchmark", 2 / 60, 2),  # benchmark runs 2/min, burst 1
    "evidence": Zone("evidence", 20 / 60, 6),  # evidence export 20/min, burst 5
    "stream": Zone("stream", 20, 21),  # SSE (re)connects 20/s, burst 20
    "api": Zone("api", 20, 41),  # everything else under /api 20/s, burst 40
}
_RULES: list[tuple[str | None, re.Pattern[str], str]] = [
    ("POST", re.compile(r"^/api/auth/demo-login$"), "login"),
    ("POST", re.compile(r"^/api/scenarios/[^/]+/execute$"), "execute"),
    ("POST", re.compile(r"^/api/scenario-executions/[^/]+/replay$"), "execute"),
    (None, re.compile(r"^/api/scenario-executions/[^/]+/evidence"), "evidence"),
    ("POST", re.compile(r"^/api/benchmark-runs$"), "benchmark"),
    (None, re.compile(r"^/api/(scenario-executions/[^/]+/stream|events/stream)$"), "stream"),
    (None, re.compile(r"^/(api|v1)/"), "api"),
]


def zone_for(method: str, path: str) -> Zone | None:
    for m, rx, zone in _RULES:
        if (m is None or m == method) and rx.match(path):
            return ZONES[zone]
    return None  # static files, /health: not limited


class TokenBuckets:
    def __init__(self, max_keys: int = 50_000, clock=time.monotonic):
        self._b: OrderedDict[tuple[str, str], tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()
        self._max = max_keys
        self._clock = clock

    def take(self, zone: Zone, client: str) -> float:
        """0.0 if allowed, else seconds until a token is available."""
        now = self._clock()
        key = (zone.name, client)
        with self._lock:
            tokens, last = self._b.pop(key, (float(zone.burst), now))
            tokens = min(float(zone.burst), tokens + (now - last) * zone.per_second)
            if tokens >= 1.0:
                self._b[key] = (tokens - 1.0, now)
                wait = 0.0
            else:
                self._b[key] = (tokens, now)
                wait = (1.0 - tokens) / zone.per_second
            while len(self._b) > self._max:  # bounded memory: evict least recently seen clients
                self._b.popitem(last=False)
        return wait


def client_of(scope: Scope, proxy_hops: int, client_ip_header: bytes = b"") -> str:
    if client_ip_header:
        for k, v in scope.get("headers", []):
            if k == client_ip_header and v.strip():
                return v.decode("latin-1").strip()
    if proxy_hops > 0:
        for k, v in scope.get("headers", []):
            if k == b"x-forwarded-for":
                hops = [h.strip() for h in v.decode("latin-1").split(",") if h.strip()]
                if len(hops) >= proxy_hops:
                    return hops[-proxy_hops]
                break
    peer = scope.get("client")
    return peer[0] if peer else "unknown"


class RateLimitMiddleware:
    def __init__(
        self, app: ASGIApp, proxy_hops: int = 0, client_ip_header: str = "", buckets: TokenBuckets | None = None
    ):
        self.app = app
        self.proxy_hops = proxy_hops
        self.client_ip_header = client_ip_header.strip().lower().encode("latin-1")
        self.buckets = buckets or TokenBuckets()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("method") != "OPTIONS":
            zone = zone_for(scope.get("method", "GET"), scope.get("path", ""))
            if zone is not None:
                wait = self.buckets.take(zone, client_of(scope, self.proxy_hops, self.client_ip_header))
                if wait > 0:
                    body = json.dumps({"error": {"code": "RATE_LIMITED", "message": "too many requests; slow down",
                                                 "retry_after_s": math.ceil(wait)}}).encode()  # fmt: skip
                    await send({"type": "http.response.start", "status": 429,
                                "headers": [(b"content-type", b"application/json"),
                                            (b"retry-after", str(math.ceil(wait)).encode()),
                                            (b"content-length", str(len(body)).encode())]})  # fmt: skip
                    await send({"type": "http.response.body", "body": body})
                    return
        await self.app(scope, receive, send)
