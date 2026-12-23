"""Public-demo abuse check against a real uvicorn server (in-app limiter, no nginx).

usage: python scripts/public_demo_abuse_test.py [--flood 3000] [--out results.json]

Starts a public-demo server (Live plane off, CG_RATE_LIMIT_PROXY_HOPS=1 so each simulated client is told apart by the
X-Forwarded-For address a trusted proxy would append) and measures:
  1. flood: one client sends --flood API requests with 50 in flight; how many are refused with 429, how fast;
  2. bystander: another client paced at 5 req/s during the flood; every request must succeed;
  3. streams: one client opens 10 event streams at once; at most 4 may stay open;
  4. login burst: 12 demo logins from one client; the burst is 6;
  5. server memory (RSS) before and after, and that the server is still healthy.
Exit 0 when every expectation holds.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def _rss_mib(pid: int) -> float:
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return round(int(line.split()[1]) / 1024, 1)
    return -1.0


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _login(h: httpx.AsyncClient, ip: str) -> str:
    r = await h.post("/api/auth/demo-login", json={"username": "sam.security"}, headers={"X-Forwarded-For": ip})
    r.raise_for_status()
    return r.json()["token"]


async def main_async(url: str, flood: int) -> dict[str, object]:
    out: dict[str, object] = {}
    async with httpx.AsyncClient(base_url=url, timeout=30) as h:
        attacker = {
            "Authorization": f"Bearer {await _login(h, '198.51.100.66')}",
            "X-Forwarded-For": "198.51.100.66",
        }
        bystander = {"Authorization": f"Bearer {await _login(h, '203.0.113.7')}", "X-Forwarded-For": "203.0.113.7"}
        statuses: list[int] = []
        sem = asyncio.Semaphore(50)

        async def hit() -> None:
            async with sem:
                statuses.append((await h.get("/api/scenarios", headers=attacker)).status_code)

        by_lat: list[float] = []
        by_codes: list[int] = []

        async def paced() -> None:
            for _ in range(25):
                t = time.perf_counter()
                by_codes.append((await h.get("/api/environment", headers=bystander)).status_code)
                by_lat.append((time.perf_counter() - t) * 1000)
                await asyncio.sleep(0.2)

        t0 = time.perf_counter()
        await asyncio.gather(paced(), *(hit() for _ in range(flood)))
        wall = time.perf_counter() - t0
        out["flood"] = {"requests": flood, "ok_200": statuses.count(200), "refused_429": statuses.count(429),
                        "other": len(statuses) - statuses.count(200) - statuses.count(429), "wall_s": round(wall, 2)}  # fmt: skip
        out["bystander"] = {"requests": len(by_codes), "ok_200": by_codes.count(200),
                            "p50_ms": round(statistics.median(by_lat), 1),
                            "max_ms": round(max(by_lat), 1)}  # fmt: skip

        streamer = {"Authorization": f"Bearer {await _login(h, '192.0.2.44')}", "X-Forwarded-For": "192.0.2.44"}
        opened: list[int] = []
        holds: list[asyncio.Task] = []
        release = asyncio.Event()

        async def stream() -> None:
            async with h.stream("GET", "/api/events/stream", headers=streamer) as r:
                opened.append(r.status_code)
                if r.status_code == 200:
                    await release.wait()

        for _ in range(10):
            holds.append(asyncio.create_task(stream()))
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.5)
        release.set()
        await asyncio.gather(*holds, return_exceptions=True)
        out["streams"] = {"attempted": 10, "open_200": opened.count(200), "refused_429": opened.count(429)}

        logins = [
            (await h.post("/api/auth/demo-login", json={"username": "sam.security"},
                          headers={"X-Forwarded-For": "192.0.2.99"})).status_code
            for _ in range(12)
        ]  # fmt: skip
        out["login_burst"] = {"attempted": 12, "ok_200": logins.count(200), "refused_429": logins.count(429)}
        out["healthy_after"] = (await h.get("/health")).status_code == 200
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--flood", type=int, default=3000)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    port = _free_port()
    data = tempfile.mkdtemp(prefix="cg-abuse-")
    env = {**os.environ, "CG_DATA_DIR": data, "CG_ENV": "test", "CG_PUBLIC_DEMO": "true",
           "CG_LIVE_ENVIRONMENT_ENABLED": "false", "CG_DEMO_MODE": "true", "CG_RATE_LIMIT_PROXY_HOPS": "1",
           "CG_LOG_LEVEL": "WARNING"}  # fmt: skip
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "causalgate.app:app_factory", "--factory", "--port",
                             str(port), "--log-level", "warning"], env=env, cwd=ROOT)  # fmt: skip
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(300):
            try:
                if httpx.get(f"{url}/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        rss_before = _rss_mib(proc.pid)
        res = asyncio.run(main_async(url, args.flood))
        res["rss_mib"] = {"before": rss_before, "after": _rss_mib(proc.pid)}
    finally:
        proc.terminate()
        proc.wait(timeout=30)
    checks = {
        "flood mostly refused": res["flood"]["refused_429"] >= res["flood"]["requests"] * 0.9,  # type: ignore[index]
        "flood: no errors": res["flood"]["other"] == 0,  # type: ignore[index]
        "bystander unaffected": res["bystander"]["ok_200"] == res["bystander"]["requests"],  # type: ignore[index]
        "at most 4 open streams": res["streams"]["open_200"] == 4,  # type: ignore[index]
        "login burst is 6": res["login_burst"]["ok_200"] == 6,  # type: ignore[index]
        "healthy after": res["healthy_after"],
    }
    res["checks"] = checks
    text = json.dumps(res, indent=2)
    print(text)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
