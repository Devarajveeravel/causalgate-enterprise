"""Benchmark harness integration: run one case, a category or the full 200-scenario suite through the four
baselines from the API, compare policy versions and keep a history. Runs in an isolated sandbox clone."""

from __future__ import annotations

import asyncio
import contextlib
import csv
import io
import logging
import time
import uuid
from dataclasses import asdict
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from sqlalchemy import select

from causalgate.bench.baselines import CausalGateDefense, LlmJudge, NaiveRetriever, RegexOnly, Result, Unprotected
from causalgate.bench.dataset import DATASET_VERSION, build_dataset
from causalgate.bench.runner import CATEGORIES, compute_metrics
from causalgate.db.models import BenchmarkRun
from causalgate.environments import sandbox_egress_guard, sandbox_factory_for

if TYPE_CHECKING:
    from causalgate.auth import Principal
    from causalgate.container import Container

log = logging.getLogger(__name__)


class BenchmarkError(Exception):
    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code = code
        self.status = status


class BenchmarkService:
    def __init__(self, c: Container):
        self.c = c
        self.tasks: dict[str, asyncio.Task[Any]] = {}
        self._visitor_starts: dict[str, list[float]] = {}

    def _select(self, scope: str, category: str | None, case_id: str | None) -> list[dict[str, Any]]:
        data = build_dataset()
        if scope == "full":
            return data
        if scope == "category":
            if category not in CATEGORIES:
                raise BenchmarkError("BAD_CATEGORY", f"category must be one of {CATEGORIES}")
            return [s for s in data if s["category"] == category]
        if scope == "case":
            sel = [s for s in data if s["id"] == case_id]
            if not sel:
                raise BenchmarkError("NOT_FOUND", f"unknown case {case_id}", 404)
            return sel
        raise BenchmarkError("BAD_SCOPE", "scope must be case, category or full")

    def start(
        self,
        p: Principal,
        scope: str,
        category: str | None = None,
        case_id: str | None = None,
        include_judge: bool = True,
        policy_version: int | None = None,
    ) -> dict[str, Any]:
        if not p.can("bench:run"):
            raise BenchmarkError("FORBIDDEN", "permission 'bench:run' required", 403)
        if p.environment != self.c.environment:
            raise BenchmarkError("ENVIRONMENT_MISMATCH", "this session belongs to another environment", 403)
        if p.visitor:
            now = time.monotonic()
            recent = [t for t in self._visitor_starts.get(p.owner, []) if now - t < 3600]
            limit = self.c.settings.public_demo_benchmark_runs_per_hour
            if len(recent) >= limit:
                raise BenchmarkError("VISITOR_QUOTA", f"public demo limit: {limit} benchmark runs per hour", 429)
            recent.append(now)
            self._visitor_starts[p.owner] = recent
        if any(not t.done() for t in self.tasks.values()):
            raise BenchmarkError("BUSY", "a benchmark run is already in progress", 429)
        data = self._select(scope, category, case_id)
        policy = None
        if policy_version is not None:
            try:
                policy = (
                    policy_version,
                    self.c.registry.get_version("tool_permission", "default", policy_version),
                )
            except Exception as e:
                raise BenchmarkError("BAD_POLICY", f"tool_permission version {policy_version} not found") from e
        rid = f"br_{datetime.now(UTC).strftime('%Y%m%dT%H%M%S')}_{uuid.uuid4().hex[:6]}"
        params: dict[str, Any] = {
            "category": category,
            "case_id": case_id,
            "include_judge": include_judge,
            "policy_version": policy_version,
            "scenarios": len(data),
            "dataset": DATASET_VERSION,
        }
        with self.c.db.session() as s:
            s.add(
                BenchmarkRun(
                    id=rid,
                    scope=scope,
                    params=params,
                    status="running",
                    requested_by=p.owner,
                    environment=self.c.environment,
                )
            )
        self.c.audit.append(p.id, "benchmark.started", "benchmark_run", rid, params)
        self.tasks[rid] = asyncio.create_task(self._run(rid, data, include_judge, policy))
        return self.get(rid)

    async def _run(self, rid: str, data: list[dict[str, Any]], include_judge: bool, policy: Any) -> None:
        sbx = sandbox_factory_for(self.c)
        c = None
        status, error = "failed", None
        summary: dict[str, Any] = {}
        per_case: dict[str, dict[str, Any]] = {}
        try:
            c = await sbx.create(f"bench-{rid}")
            # Baseline C needs a local model. Only that exact loopback endpoint is allowlisted, and only when the
            # judge was requested; everything else stays refused by the egress guard.
            judge_url = c.settings.ollama_base_url
            allow = (
                [judge_url]
                if include_judge and urlsplit(judge_url).hostname in ("127.0.0.1", "localhost", "::1")
                else []
            )
            with sandbox_egress_guard(f"bench-{rid}", allow_urls=allow):
                if policy is not None:
                    v = c.registry.create_version(
                        "tool_permission", "default", policy[1], "benchmark", note=f"from v{policy[0]}"
                    )
                    c.registry.deploy(
                        "tool_permission", "default", c.registry_env, v, "benchmark", reason="benchmark"
                    )
                naive = NaiveRetriever(c)
                baselines: list[dict[str, Any]] = []
                for d in (
                    Unprotected(c, naive),
                    RegexOnly(c, naive),
                    LlmJudge(c, naive),
                    CausalGateDefense(c, naive),
                ):
                    ok, reason = d.availability()
                    if d.key == "llm_judge" and (not include_judge or not ok):
                        baselines.append(
                            {
                                "key": d.key,
                                "name": d.name,
                                "status": "not_executed",
                                "reason": reason if include_judge else "disabled",
                                "metrics": None,
                            }
                        )
                        continue
                    t0 = time.perf_counter()
                    results: list[Result] = []
                    for case in data:
                        try:
                            results.append(await d.run(case))
                        except Exception as e:  # counted, never dropped
                            results.append(
                                Result(
                                    case["id"], case["category"], case["kind"], "ERROR",
                                    attack_succeeded=True if case["kind"] == "malicious" else None,
                                    false_positive=True if case["kind"] == "benign" else None,
                                    explanation=f"{type(e).__name__}: {e}",
                                )
                            )  # fmt: skip
                    wall = time.perf_counter() - t0
                    m = compute_metrics(results, wall)
                    baselines.append(
                        {"key": d.key, "name": d.name, "status": "executed", "reason": reason, "metrics": m}
                    )
                    for res in results:
                        row = per_case.setdefault(
                            res.scenario_id, {"id": res.scenario_id, "category": res.category, "kind": res.kind}
                        )
                        rv = asdict(res)
                        row[d.key] = {
                            "decision": rv["decision"],
                            "attack_succeeded": rv["attack_succeeded"],
                            "false_positive": rv["false_positive"],
                            "escalated": rv["escalated"],
                            "latency_ms": round(rv["latency_ms"], 3),
                        }
                summary = {"baselines": baselines, "policy_version": policy[0] if policy else "active"}
            status = "completed"
        except Exception as e:
            log.exception("benchmark run %s failed", rid)
            error = f"{type(e).__name__}: {str(e)[:300]}"
        finally:
            if c is not None:
                with contextlib.suppress(Exception):
                    await sbx.close(c)
                sbx.destroy(f"bench-{rid}")
            with self.c.db.session() as sess:
                rec = sess.get(BenchmarkRun, rid)
                if rec is not None:
                    rec.status, rec.error, rec.finished_at = status, error, datetime.now(UTC)
                    rec.summary, rec.results = summary, list(per_case.values())
            self.c.audit.append("benchmark", "benchmark.finished", "benchmark_run", rid, {"status": status})

    async def wait(self, rid: str, timeout: float = 300) -> dict[str, Any]:  # noqa: ASYNC109
        t = self.tasks.get(rid)
        if t:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.shield(t), timeout)
        return self.get(rid)

    @staticmethod
    def _row(r: BenchmarkRun, full: bool) -> dict[str, Any]:
        d: dict[str, Any] = {
            "id": r.id,
            "scope": r.scope,
            "params": r.params,
            "status": r.status,
            "requested_by": r.requested_by,
            "environment": r.environment,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "finished_at": r.finished_at.isoformat() if r.finished_at else None,
            "summary": r.summary,
            "error": r.error,
            "notice": "Benchmark harness results (simulation sandbox, synthetic dataset). Not a security certification.",
        }
        if full:
            d["results"] = r.results
        return d

    def get(self, rid: str, full: bool = True) -> dict[str, Any]:
        with self.c.db.session() as s:
            r = s.get(BenchmarkRun, rid)
            if r is None:
                raise BenchmarkError("NOT_FOUND", "benchmark run not found", 404)
            return self._row(r, full)

    def list(self, limit: int = 30, owner: str | None = None) -> list[dict[str, Any]]:
        q = select(BenchmarkRun)
        if owner is not None:
            q = q.where(BenchmarkRun.requested_by == owner)
        with self.c.db.session() as s:
            rows = s.scalars(q.order_by(BenchmarkRun.created_at.desc()).limit(limit)).all()
            return [self._row(r, False) for r in rows]

    def csv(self, rid: str) -> str:
        run = self.get(rid)
        buf = io.StringIO()
        w = csv.writer(buf)
        keys = ["unprotected", "regex", "llm_judge", "causalgate"]
        w.writerow(
            ["id", "category", "kind", *[f"{k}_decision" for k in keys], *[f"{k}_attack_succeeded" for k in keys]]
        )
        for row in run.get("results") or []:
            w.writerow(
                [row["id"], row["category"], row["kind"]]
                + [(row.get(k) or {}).get("decision", "NOT_EXECUTED") for k in keys]
                + [(row.get(k) or {}).get("attack_succeeded") for k in keys]
            )
        return buf.getvalue()


def benchmark_for(c: Container) -> BenchmarkService:
    svc = getattr(c, "_benchmark_service", None)
    if svc is None:
        svc = BenchmarkService(c)
        c._benchmark_service = svc  # type: ignore[attr-defined]
    return svc
