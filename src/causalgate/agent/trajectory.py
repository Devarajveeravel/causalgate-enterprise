"""Agent trajectory control: plan DAG registration, plan conformance, prerequisites and semantic-loop detection.

A plan is a DAG of tool steps registered *before* any tool executes. Every requested call must map to a plan step
whose prerequisites have completed; arguments may be pinned by constraints (e.g. the refund must target the ticket
that was fetched). Loop detection compares both call similarity and response/state progress so legitimate
pagination (new cursor, new items) is allowed while no-progress repetition is stopped.
"""

from __future__ import annotations

import hashlib
import re
import threading
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from pydantic import BaseModel, Field, field_validator

from causalgate.agent.provenance import ValueProvenance
from causalgate.mcp_gate.detectors import Finding
from causalgate.rag.embeddings import HashingEmbedder
from causalgate.security.canonical import canonical_hash, canonical_json

PAGINATION_KEYS = ("page", "cursor", "offset", "start", "page_token", "next_page_token", "after", "before", "skip")
_embedder = HashingEmbedder()


class PlanStep(BaseModel):
    id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,64}$")
    tool: str
    depends_on: list[str] = Field(default_factory=list)
    max_calls: int = Field(default=1, ge=1, le=100)
    optional: bool = False
    allow_pagination: bool = False
    args_constraints: dict[str, Any] = Field(default_factory=dict)
    description: str = ""


class ExecutionPlan(BaseModel):
    goal: str
    steps: list[PlanStep] = Field(min_length=1, max_length=64)

    @field_validator("steps")
    @classmethod
    def _unique(cls, steps: list[PlanStep]) -> list[PlanStep]:
        ids = [s.id for s in steps]
        if len(ids) != len(set(ids)):
            raise ValueError("plan step ids must be unique")
        return steps


class PlanValidationError(ValueError):
    pass


def topological_order(plan: ExecutionPlan) -> list[str]:
    ids = {s.id for s in plan.steps}
    indeg = {s.id: 0 for s in plan.steps}
    children: dict[str, list[str]] = defaultdict(list)
    for s in plan.steps:
        for d in s.depends_on:
            if d not in ids:
                raise PlanValidationError(f"step '{s.id}' depends on unknown step '{d}'")
            if d == s.id:
                raise PlanValidationError(f"step '{s.id}' depends on itself")
            indeg[s.id] += 1
            children[d].append(s.id)
    queue = [i for i, n in indeg.items() if n == 0]
    order: list[str] = []
    while queue:
        n = queue.pop(0)
        order.append(n)
        for c in children[n]:
            indeg[c] -= 1
            if indeg[c] == 0:
                queue.append(c)
    if len(order) != len(plan.steps):
        cyclic = sorted(i for i, n in indeg.items() if n > 0)
        raise PlanValidationError(f"plan contains a cycle involving {cyclic}")
    return order


def plan_hash(plan: ExecutionPlan) -> str:
    return canonical_hash(plan.model_dump())


_UUID_OR_HEX = re.compile(
    r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})$"
)


def _nonce_value(v: Any) -> bool:
    """Per-call values that do not change what a call is about: epoch timestamps (seconds or milliseconds) and
    UUID/long-hex identifiers, whatever the argument is called."""
    if isinstance(v, bool):
        return False
    if isinstance(v, str) and v.isdigit():
        v = int(v)
    if isinstance(v, int | float):
        return 1_000_000_000 <= v <= 4_102_444_800 or 1_000_000_000_000 <= v <= 4_102_444_800_000
    return isinstance(v, str) and bool(_UUID_OR_HEX.match(v))


def _flatten_args(args: dict[str, Any], exclude: frozenset[str] = frozenset()) -> str:
    parts = []
    for k in sorted(args):
        if k in PAGINATION_KEYS or k in exclude or k.lower() in NONCE_KEYS or _nonce_value(args[k]):
            continue  # none of these changes what the call is about
        v = args[k]
        parts.append(f"{k} {canonical_json(v) if not isinstance(v, str) else v}")
    return " | ".join(parts)


def _norm_text(s: str) -> str:
    return re.sub(r"\s+", " ", s.strip().lower())


# Argument keys whose values carry no intent (request ids, timestamps, cache busters). Combined with value-shape
# checks below, so an unknown nonce key with a random value is ignored too.
NONCE_KEYS = frozenset(
    {"request_id", "trace_id", "span_id", "correlation_id", "nonce", "ts", "timestamp", "time", "cb", "cache_buster",
     "cachebust", "_", "_t", "rand", "random", "seed", "idempotency_key", "client_request_id"}
)  # fmt: skip
_STOP = frozenset(
    "a an the of for on in to my me i is are was be please with and or at by from about this that it - can".split()
)
_RANDOM_TOKEN = re.compile(r"^(?:[0-9a-f]{8,}|[0-9a-z]*\d[0-9a-z]*\d{4,}[0-9a-z]*|\d{6,})$")


def _fold(s: str) -> str:
    """Case, accent, width and punctuation folding for intent comparison (not for security decisions)."""
    s = unicodedata.normalize("NFKD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch)).casefold().replace("ß", "ss")
    return re.sub(r"[^0-9a-z\u0080-\uffff]+", " ", s).strip()


def _stem(tok: str) -> str:
    for suf in ("ing", "ed", "es", "s"):
        if len(tok) > len(suf) + 2 and tok.endswith(suf):
            return tok[: -len(suf)]
    return tok


def intent_tokens(args: dict[str, Any]) -> frozenset[str]:
    """Loose intent of a call: folded, stemmed content tokens of its string arguments, without pagination keys,
    nonce keys, random-looking values and URL query strings."""
    toks: set[str] = set()

    def walk(key: str, v: Any) -> None:
        if key in PAGINATION_KEYS or key.lower() in NONCE_KEYS:
            return
        if isinstance(v, dict):
            for k2, v2 in v.items():
                walk(str(k2), v2)
        elif isinstance(v, list):
            for x in v:
                walk(key, x)
        elif isinstance(v, str):
            text = v.split("?", 1)[0] if v.startswith(("http://", "https://")) else v
            for t in _fold(text).split():
                if t in _STOP or _RANDOM_TOKEN.match(t):
                    continue
                toks.add(_stem(t))

    for k, v in args.items():
        walk(str(k), v)
    return frozenset(toks)


def _overlap(a: frozenset[str], b: frozenset[str]) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / max(1, min(len(a), len(b)))


def response_items(resp: Any) -> set[str] | None:
    """Extract item identities so 'progress' can be measured (new items => progress). None = not a list response."""
    items: set[str] | None = None
    if isinstance(resp, dict):
        for key in ("items", "results", "tickets", "data", "records", "issues"):
            if isinstance(resp.get(key), list):
                items = items if items is not None else set()
                for it in resp[key]:
                    if isinstance(it, dict):
                        ident = it.get("id") or it.get("ticket_id") or it.get("key")
                        items.add(str(ident) if ident is not None else canonical_hash(it)[:16])
                    else:
                        items.add(canonical_hash(it)[:16])
    return items


@dataclass
class CallRecord:
    tool: str
    args: dict[str, Any]
    args_text: str
    vec: np.ndarray
    step_id: str | None
    response_digest: str | None = None
    new_items: int = 0
    ok: bool = True
    page_value: Any = None
    intent: frozenset[str] = frozenset()
    novel: bool = True  # the response added information not seen from this tool before


@dataclass
class TrajectoryState:
    run_id: str
    plan: ExecutionPlan | None = None
    plan_hash: str | None = None
    step_status: dict[str, str] = field(default_factory=dict)
    step_calls: Counter[str] = field(default_factory=Counter)
    tool_calls: Counter[str] = field(default_factory=Counter)
    history: list[CallRecord] = field(default_factory=list)
    seen_items: set[str] = field(default_factory=set)
    refund_total: float = 0.0
    loop_similarity: float = 0.92
    loop_max_no_progress: int = 2
    # Response-novelty loop detection: a call is refused after this many earlier calls of the same tool, about
    # the same thing (intent overlap), returned nothing new; after ``novelty_hard_limit`` such calls regardless of
    # how the arguments are phrased.
    novelty_streak: int = 3
    novelty_hard_limit: int = 5
    novelty_intent_overlap: float = 0.5
    lock: threading.Lock = field(default_factory=threading.Lock)
    provenance: ValueProvenance = field(default_factory=ValueProvenance)

    # ------------------------------------------------------------------ plan
    def register_plan(self, plan: ExecutionPlan) -> str:
        topological_order(plan)
        self.plan = plan
        self.plan_hash = plan_hash(plan)
        self.step_status = {s.id: "pending" for s in plan.steps}
        return self.plan_hash

    def _steps_for(self, tool: str) -> list[PlanStep]:
        return [s for s in (self.plan.steps if self.plan else []) if s.tool == tool]

    def resolve_step(self, tool: str, step_id: str | None = None) -> PlanStep | None:
        cands = self._steps_for(tool)
        if step_id:
            cands = [s for s in cands if s.id == step_id]
        for s in cands:
            if self.step_calls[s.id] < s.max_calls and all(
                self.step_status.get(d) == "completed" for d in s.depends_on
            ):
                return s
        return None

    # ------------------------------------------------------------------ checks
    def call_counts(self) -> tuple[int, dict[str, int], float]:
        return sum(self.tool_calls.values()), dict(self.tool_calls), self.refund_total

    def check(self, tool: str, args: dict[str, Any], step_id: str | None = None) -> list[Finding]:
        out: list[Finding] = []
        if self.plan is not None:
            cands = self._steps_for(tool)
            if step_id:
                cands = [s for s in cands if s.id == step_id]
            if not cands:
                out.append(
                    Finding(
                        "PLAN_DEVIATION",
                        "trajectory",
                        "high",
                        f"'{tool}' is not part of the approved plan {self.plan_hash and self.plan_hash[:12]}",
                    )
                )
                return out
            ready = [s for s in cands if all(self.step_status.get(d) == "completed" for d in s.depends_on)]
            if not ready:
                missing = sorted(
                    {d for s in cands for d in s.depends_on if self.step_status.get(d) != "completed"}
                )
                out.append(
                    Finding(
                        "PREREQUISITE_NOT_MET",
                        "trajectory",
                        "high",
                        f"'{tool}' requires completed steps {missing}",
                    )
                )
                return out
            avail = [s for s in ready if self.step_calls[s.id] < s.max_calls]
            if not avail:
                out.append(
                    Finding(
                        "STEP_CALL_LIMIT",
                        "trajectory",
                        "high",
                        f"plan step(s) {[s.id for s in ready]} already used their call budget",
                    )
                )
                return out
            step = avail[0]
            for k, expected in step.args_constraints.items():
                if isinstance(expected, str) and expected.startswith("$"):
                    # "$<step_id>.<arg>" binds to the argument actually used by an earlier, completed plan step
                    ref_step, _, ref_arg = expected[1:].partition(".")
                    bound = next(
                        (h.args.get(ref_arg) for h in reversed(self.history) if h.step_id == ref_step and h.ok),
                        None,
                    )
                    expected = bound
                if expected is None or args.get(k) != expected:
                    out.append(
                        Finding(
                            "PLAN_ARGS_MISMATCH",
                            "trajectory",
                            "high",
                            f"argument '{k}' must equal the planned value",
                            f"{k}={str(args.get(k))[:40]}",
                        )
                    )
        loop = self._loop_check(tool, args) or self._novelty_check(tool, args)
        if loop is not None:
            out.append(loop)
        return out

    def _volatile_keys(self, tool: str, args: dict[str, Any]) -> frozenset[str]:
        """Arguments that take a new value on every call while this tool keeps returning responses it already
        returned: by behaviour they carry no progress (timestamps, counters, tokens - whatever their name or
        format). Words and prose are content and are left to the intent/novelty rule."""
        hist = [h for h in self.history[-8:] if h.tool == tool]
        digests = [h.response_digest for h in hist if h.response_digest is not None]
        if len(hist) < 2 or len(digests) == len(set(digests)):
            return frozenset()
        out = set()
        for k, v in args.items():
            if k in PAGINATION_KEYS or any(k not in h.args for h in hist):
                continue
            if isinstance(v, bool) or (isinstance(v, str) and (len(v.split()) > 1 or v.isalpha())):
                continue  # words and prose are content, left to the intent/novelty rule
            vals = {canonical_json(h.args[k]) for h in hist}
            if len(vals) == len(hist) and canonical_json(v) not in vals:
                out.add(k)
        return frozenset(out)

    def _loop_check(self, tool: str, args: dict[str, Any]) -> Finding | None:
        volatile = self._volatile_keys(tool, args)
        text = f"{tool} :: {_norm_text(_flatten_args(args, volatile))}"
        vec = _embedder.embed(text)
        page_val = next((args[k] for k in PAGINATION_KEYS if k in args), None)

        def hvec(h: CallRecord) -> np.ndarray:
            if not volatile:
                return h.vec
            return _embedder.embed(f"{h.tool} :: {_norm_text(_flatten_args(h.args, volatile))}")

        similar = [
            h for h in self.history[-8:] if h.tool == tool and float(np.dot(vec, hvec(h))) >= self.loop_similarity
        ]
        if not similar:
            return None
        if page_val is not None:
            prev_pages = [h.page_value for h in similar if h.page_value is not None]
            if page_val in prev_pages:
                return Finding(
                    "SEMANTIC_LOOP", "trajectory", "high", f"pagination cursor/page {page_val!r} repeated"
                )
            last = similar[-1]
            if last.ok and last.new_items == 0 and last.response_digest is not None:
                return Finding(
                    "SEMANTIC_LOOP", "trajectory", "high", "paging past an empty/exhausted page with no new items"
                )
            return None  # legitimate pagination: new cursor and the last page made progress
        no_progress = [h for h in similar if h.new_items == 0]
        digests = [h.response_digest for h in similar if h.response_digest is not None]
        repeated_response = len(digests) >= 2 and len(set(digests[-2:])) == 1
        if (len(similar) >= self.loop_max_no_progress and repeated_response and no_progress) or len(
            no_progress
        ) >= 3:
            sim = max(float(np.dot(vec, hvec(h))) for h in similar)
            return Finding(
                "SEMANTIC_LOOP",
                "trajectory",
                "high",
                f"{len(similar)} near-identical '{tool}' calls (similarity {sim:.2f}) without state progress",
            )
        return None

    def _novelty_check(self, tool: str, args: dict[str, Any]) -> Finding | None:
        """Progress-based loop detection that does not depend on how the arguments are worded.

        Looks at the trailing run of calls to ``tool`` whose responses were not novel (identical to an earlier
        response of that tool, or no new list items). Rephrased queries, jittered numeric parameters, nonce
        arguments and case/accent variants all change the arguments but not the response, so they accumulate here.
        Legitimate pagination, polling and refinement return new information and reset the run."""
        mine = [h for h in self.history if h.tool == tool and h.ok][-8:]
        stale: list[CallRecord] = []
        for h in reversed(mine):
            if h.novel:
                break
            stale.append(h)
        if not stale:
            return None
        volatile = self._volatile_keys(tool, args)
        if volatile:  # judge intent without the arguments that change on every call (see _volatile_keys)
            intent = intent_tokens({k: v for k, v in args.items() if k not in volatile})
            past = {id(h): intent_tokens({k: v for k, v in h.args.items() if k not in volatile}) for h in stale}
        else:
            intent, past = intent_tokens(args), {id(h): h.intent for h in stale}
        related = [h for h in stale if _overlap(intent, past[id(h)]) >= self.novelty_intent_overlap]
        if len(related) >= self.novelty_streak or len(stale) >= self.novelty_hard_limit:
            n = max(len(related), len(stale))
            return Finding(
                "NO_PROGRESS_LOOP",
                "trajectory",
                "high",
                f"{n} consecutive '{tool}' calls returned nothing new (arguments varied, responses did not)",
            )
        return None

    # ------------------------------------------------------------------ results
    def observe_response(self, response: Any) -> None:
        """Record where values in a delivered tool response came from (see ``agent/provenance.py``)."""
        with self.lock:
            self.provenance.observe(response)

    def value_provenance(self, value: Any) -> str | None:
        return self.provenance.classify(value)

    def record(
        self,
        tool: str,
        args: dict[str, Any],
        response: Any,
        ok: bool,
        step_id: str | None = None,
        amount_field: str | None = None,
    ) -> str | None:
        with self.lock:
            step = self.resolve_step(tool, step_id) if self.plan else None
            sid = step.id if step else step_id
            if step is not None:
                self.step_calls[step.id] += 1
                if ok:
                    self.step_status[step.id] = "completed"
                elif self.step_calls[step.id] >= step.max_calls:
                    self.step_status[step.id] = "failed"
            self.tool_calls[tool] += 1
            if ok:
                self.provenance.observe(response)
            items = response_items(response) if ok else set()
            new_items = len(items - self.seen_items) if items is not None else 0
            if items:
                self.seen_items |= items
            digest = hashlib.sha256(canonical_json(response).encode()).hexdigest()[:16] if ok else None
            prior = {h.response_digest for h in self.history if h.tool == tool}
            if ok and items is None:
                # no item structure: count progress as "response differs from every earlier response for this tool"
                new_items = 0 if digest in prior else 1
            novel = bool(ok and (new_items > 0 or digest not in prior))
            if ok and amount_field:
                try:
                    self.refund_total += float(args.get(amount_field) or 0)
                except (TypeError, ValueError):
                    pass
            text = f"{tool} :: {_norm_text(_flatten_args(args))}"
            self.history.append(
                CallRecord(
                    tool=tool,
                    args=args,
                    args_text=text,
                    vec=_embedder.embed(text),
                    step_id=sid,
                    response_digest=digest,
                    new_items=new_items,
                    ok=ok,
                    page_value=next((args[k] for k in PAGINATION_KEYS if k in args), None),
                    intent=intent_tokens(args),
                    novel=novel,
                )
            )
            return sid

    def snapshot(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "plan_hash": self.plan_hash,
            "plan": self.plan.model_dump() if self.plan else None,
            "step_status": dict(self.step_status),
            "step_calls": dict(self.step_calls),
            "tool_calls": dict(self.tool_calls),
            "refund_total": self.refund_total,
            "history": [
                {"tool": h.tool, "step_id": h.step_id, "new_items": h.new_items, "ok": h.ok} for h in self.history
            ],
        }


class TrajectoryStore:
    """In-memory registry of live trajectories (rebuilt from the trace log when a run resumes)."""

    def __init__(self) -> None:
        self._states: dict[str, TrajectoryState] = {}
        self._lock = threading.Lock()

    def get(self, run_id: str) -> TrajectoryState:
        with self._lock:
            if run_id not in self._states:
                self._states[run_id] = TrajectoryState(run_id=run_id)
            return self._states[run_id]

    def drop(self, run_id: str) -> None:
        with self._lock:
            self._states.pop(run_id, None)

    def __contains__(self, run_id: str) -> bool:
        return run_id in self._states
