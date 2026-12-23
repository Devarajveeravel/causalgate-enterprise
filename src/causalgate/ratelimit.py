"""In-app per-client rate limiting for hosts without the nginx edge (PaaS public demos).

The zones and rates mirror ``deploy/nginx/causalgate-public-demo.conf`` so a public demo is protected the same way
whether nginx sits in front or not. Token buckets per (zone, client), in memory, bounded in size: this protects one
process (a public demo runs one); behind several processes put a shared edge (nginx, the platform's WAF) in front.

The client is, in order: the header named by ``CG_RATE_LIMIT_CLIENT_IP_HEADER`` when the platform's edge always sets
it (e.g. ``cf-connecting-ip`` on Render, which sits behind Cloudflare); else, with ``CG_RATE_LIMIT_PROXY_HOPS=N``, the
N-th address from the right of ``X-Forwarded-For`` - the one appended by your own edge, which a client cannot forge;
else the socket peer. Configure either only when every request really passes through that edge.

Addresses are parsed, not trusted as strings: ports and brackets are dropped, IPv4-mapped IPv6 becomes IPv4, and IPv6
clients share one bucket per /64 (one subscriber usually controls a whole /64, so per-address buckets would be free to
rotate). A value that is not an address falls back to the socket peer. Event streams are also capped at
``MAX_STREAMS_PER_CLIENT`` concurrent connections per client, like nginx's ``limit_conn cg_streams 4``.
"""

from __future__ import annotations

import ipaddress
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


MAX_STREAMS_PER_CLIENT = 4  # nginx: limit_conn cg_streams 4


def normalize_client(value: str) -> str | None:
    """Canonical bucket key for an address as it appears in a header: '1.2.3.4', '1.2.3.4:5678', '[2001:db8::1]:443',
    '2001:db8::1', '::ffff:1.2.3.4'. IPv6 is reduced to its /64. None when the value is not an IP address."""
    v = value.strip()
    if not v or len(v) > 64:
        return None
    if v.startswith("["):  # [v6] or [v6]:port
        v = v[1:].split("]", 1)[0]
    elif v.count(":") == 1:  # v4:port
        v = v.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(v.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.IPv6Network((int(ip) >> 64 << 64, 64)))
    return str(ip)


def client_of(scope: Scope, proxy_hops: int, client_ip_header: bytes = b"") -> str:
    headers = scope.get("headers", [])
    peer = scope.get("client")
    fallback = (normalize_client(peer[0]) or peer[0][:64]) if peer else "unknown"
    if client_ip_header:
        values = [v for k, v in headers if k == client_ip_header]
        if values:  # the edge set it: use it, or the peer if it is not an address (never a client-chosen string)
            return normalize_client(values[0].decode("latin-1")) or fallback
    if proxy_hops > 0:
        lines = [v.decode("latin-1") for k, v in headers if k == b"x-forwarded-for"]
        if lines:  # several header lines are one comma-separated list (RFC 9110 section 5.3)
            hops = [h.strip() for h in ",".join(lines).split(",") if h.strip()]
            if len(hops) >= proxy_hops:
                return normalize_client(hops[-proxy_hops]) or fallback
    return fallback


class RateLimitMiddleware:
    def __init__(
        self, app: ASGIApp, proxy_hops: int = 0, client_ip_header: str = "", buckets: TokenBuckets | None = None
    ):
        self.app = app
        self.proxy_hops = proxy_hops
        self.client_ip_header = client_ip_header.strip().lower().encode("latin-1")
        self.buckets = buckets or TokenBuckets()
        self.open_streams: dict[str, int] = {}  # client -> open event streams (entries removed at zero)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("method") != "OPTIONS":
            zone = zone_for(scope.get("method", "GET"), scope.get("path", ""))
            if zone is not None:
                client = client_of(scope, self.proxy_hops, self.client_ip_header)
                wait = self.buckets.take(zone, client)
                if wait > 0:
                    await _too_many(send, "too many requests; slow down", math.ceil(wait))
                    return
                if zone.name == "stream":
                    if self.open_streams.get(client, 0) >= MAX_STREAMS_PER_CLIENT:
                        await _too_many(send, f"at most {MAX_STREAMS_PER_CLIENT} open event streams per client", 5)
                        return
                    self.open_streams[client] = self.open_streams.get(client, 0) + 1
                    try:
                        await self.app(scope, receive, send)
                    finally:
                        left = self.open_streams.get(client, 1) - 1
                        if left > 0:
                            self.open_streams[client] = left
                        else:
                            self.open_streams.pop(client, None)
                    return
        await self.app(scope, receive, send)


async def _too_many(send: Send, message: str, retry_after: int) -> None:
    body = json.dumps(
        {"error": {"code": "RATE_LIMITED", "message": message, "retry_after_s": retry_after}}
    ).encode()
    await send({"type": "http.response.start", "status": 429,
                "headers": [(b"content-type", b"application/json"), (b"retry-after", str(retry_after).encode()),
                            (b"content-length", str(len(body)).encode())]})  # fmt: skip
    await send({"type": "http.response.body", "body": body})
