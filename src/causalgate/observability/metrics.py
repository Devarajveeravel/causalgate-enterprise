"""In-process metrics and a batched background writer for security events.

Security decisions are logged asynchronously so the hot policy path never blocks on a database write. Events are
flushed every 100 ms or 256 items, and synchronously on shutdown (`flush()`).
"""

from __future__ import annotations

import logging
import math
import queue
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any

from causalgate.db.models import SecurityEvent

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from causalgate.db import Database

log = logging.getLogger(__name__)


def percentile(values: Iterable[float], q: float) -> float | None:
    data = sorted(values)
    if not data:
        return None
    if len(data) == 1:
        return float(data[0])
    pos = (len(data) - 1) * (q / 100.0)
    lo, hi = math.floor(pos), math.ceil(pos)
    if lo == hi:
        return float(data[int(pos)])
    return float(data[lo] + (data[hi] - data[lo]) * (pos - lo))


def summarize(values: list[float]) -> dict[str, float | int | None]:
    return {
        "count": len(values),
        "mean": (sum(values) / len(values)) if values else None,
        "p50": percentile(values, 50),
        "p95": percentile(values, 95),
        "p99": percentile(values, 99),
        "max": max(values) if values else None,
    }


class Metrics:
    def __init__(self, reservoir: int = 20000):
        self._lock = threading.Lock()
        self.counters: dict[str, int] = defaultdict(int)
        self._lat: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=reservoir))
        self.started_at = time.time()

    def inc(self, name: str, n: int = 1) -> None:
        with self._lock:
            self.counters[name] += n

    def observe(self, name: str, ms: float) -> None:
        with self._lock:
            self._lat[name].append(ms)

    def latency(self, name: str) -> dict[str, Any]:
        with self._lock:
            values = list(self._lat.get(name, ()))
        return summarize(values)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            names = list(self._lat.keys())
            counters = dict(self.counters)
        return {
            "uptime_s": round(time.time() - self.started_at, 1),
            "counters": counters,
            "latency_ms": {n: self.latency(n) for n in names},
        }

    def prometheus(self) -> str:
        snap = self.snapshot()
        lines = []
        for k, v in sorted(snap["counters"].items()):
            metric = "causalgate_" + k.replace(".", "_").replace("-", "_")
            lines.append(f"# TYPE {metric} counter\n{metric} {v}")
        for k, s in sorted(snap["latency_ms"].items()):
            metric = "causalgate_" + k.replace(".", "_").replace("-", "_") + "_ms"
            for q in ("p50", "p95", "p99"):
                if s[q] is not None:
                    lines.append(f'{metric}{{quantile="{q[1:]}"}} {s[q]:.4f}')
        return "\n".join(lines) + "\n"


class EventWriter:
    """Batched background writer. ``handler(session, items)`` persists one batch (default: SecurityEvent rows)."""

    def __init__(
        self,
        db: Database,
        batch: int = 256,
        interval: float = 0.1,
        handler: Callable[[Session, list[dict[str, Any]]], None] | None = None,
    ):
        self._db = db
        self._handler = handler or (lambda s, items: s.add_all([SecurityEvent(**i) for i in items]))
        self._q: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._batch = batch
        self._interval = interval
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._flush_lock = threading.Lock()
        self.written = 0

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="cg-event-writer", daemon=True)
            self._thread.start()

    def submit(self, **event: Any) -> None:
        self._q.put(event)

    def _drain(self, limit: int) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        while len(items) < limit:
            try:
                item = self._q.get_nowait()
            except queue.Empty:
                break
            if item is not None:
                items.append(item)
        return items

    def flush(self) -> int:
        total = 0
        with self._flush_lock:
            while True:
                items = self._drain(self._batch)
                if not items:
                    break
                try:
                    with self._db.session() as s:
                        self._handler(s, items)
                    total += len(items)
                except Exception:  # pragma: no cover - logged, never crashes the hot path
                    log.exception("failed to persist %d security events", len(items))
        self.written += total
        return total

    def _loop(self) -> None:
        while not self._stop.is_set():
            time.sleep(self._interval)
            self.flush()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        self.flush()
