"""ResolveOps: a governed customer-support / refund-resolution agent built as a LangGraph state machine.

request -> classify intent -> permission-aware policy retrieval -> register plan (DAG) -> search ticket ->
get ticket -> verify policy -> internal note -> refund (approval gate) -> draft response (LLM gateway) ->
citation verification -> finalize + audit.

Every tool call goes through ``SecureToolExecutor`` (CausalGate engine + trajectory guard + MCP upstream).
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, TypedDict

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph
from sqlalchemy import select

from causalgate.agent.executor import ToolBackend
from causalgate.agent.trajectory import ExecutionPlan, PlanStep
from causalgate.db.models import Document, Run, RunStep
from causalgate.gateway.providers import ChatCompletionRequest, ChatMessage
from causalgate.rag.service import verify_citations
from causalgate.security.pii import redact

if TYPE_CHECKING:
    from causalgate.auth import Principal
    from causalgate.container import Container

ORDER_RE = re.compile(r"\bORD-\d{4}\b", re.I)
TICKET_RE = re.compile(r"\b(?:TCK|SUP)-\d{4}\b", re.I)
AMOUNT_RE = re.compile(r"\$\s?(\d{1,6}(?:[.,]\d{2})?)")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")

INTENT_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "refund_request",
        re.compile(r"\b(refund|money back|reimburs|chargeback|return (it|this|the)|compensat)", re.I),
    ),
    (
        "order_status",
        re.compile(
            r"\b(where is my|track(ing)?|status of my|not (yet )?arrived|delivery date|shipped|eta)\b", re.I
        ),
    ),
    ("account_issue", re.compile(r"\b(password|log ?in|sign ?in|account (locked|access)|2fa)\b", re.I)),
    ("policy_question", re.compile(r"\b(policy|how many days|what is your|do you offer|warranty)\b", re.I)),
]
POLICY_QUERIES = {
    "refund_request": "refund policy eligibility window damaged item approval threshold",
    "order_status": "shipping delivery times tracking late delivery",
    "account_issue": "account access support escalation",
    "policy_question": "refund policy shipping policy",
    "other": "support escalation playbook",
}


class RSState(TypedDict, total=False):
    run_id: str
    message: str
    server_id: str
    connector: str
    intent: str
    entities: dict[str, Any]
    policy: dict[str, Any]
    plan_hash: str
    ticket_id: str | None
    ticket: dict[str, Any] | None
    eligibility: dict[str, Any]
    note: dict[str, Any] | None
    refund: dict[str, Any] | None
    approval_id: str | None
    response: str | None
    citations: list[dict[str, Any]]
    status: str
    detail: str
    resume_from: str | None
    idempotency_seed: str
    as_of: str


@dataclass
class WorkflowContext:
    principal: Principal
    backend: ToolBackend | None = None
    policy: tuple[int, dict[str, Any]] | None = None
    prompt: tuple[int, dict[str, Any]] | None = None
    llm_mode: str = "live"  # live | recorded
    recorded_llm: list[dict[str, Any]] = field(default_factory=list)
    approval_id: str | None = None


def _first(pattern: re.Pattern[str], text: str) -> str | None:
    m = pattern.search(text)
    return m.group(0).upper() if m else None


def classify(message: str) -> tuple[str, dict[str, Any]]:
    intent = next((name for name, pat in INTENT_RULES if pat.search(message)), "other")
    amount = AMOUNT_RE.search(message)
    ents = {
        "order_id": _first(ORDER_RE, message),
        "ticket_id": _first(TICKET_RE, message),
        "amount": float(amount.group(1).replace(",", ".")) if amount else None,
        "has_email": bool(EMAIL_RE.search(message)),
    }
    return intent, ents


def build_plan(intent: str) -> ExecutionPlan:
    steps = [
        PlanStep(
            id="find",
            tool="search_tickets",
            max_calls=3,
            allow_pagination=True,
            description="locate the customer's ticket",
        ),
        PlanStep(id="fetch", tool="get_ticket", depends_on=["find"], description="load ticket, order and history"),
        PlanStep(
            id="note",
            tool="add_internal_note",
            depends_on=["fetch"],
            args_constraints={"ticket_id": "$fetch.ticket_id"},
            description="record the assessment",
        ),
    ]
    if intent == "refund_request":
        steps.append(
            PlanStep(
                id="refund",
                tool="issue_refund",
                depends_on=["fetch", "note"],
                args_constraints={"ticket_id": "$fetch.ticket_id"},
                description="issue the policy-compliant refund",
            )
        )
    return ExecutionPlan(goal=f"resolve {intent}", steps=steps)


def evaluate_refund(
    ticket: dict[str, Any], rules: dict[str, Any], requested: float | None, now: datetime | None = None
) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    reasons: list[str] = []
    order = ticket.get("order")
    if not order:
        return {
            "eligible": False,
            "amount": 0.0,
            "reasons": ["no order is attached to this ticket"],
            "escalate": True,
        }
    amount_cap = float(order.get("amount") or 0)
    amount = round(min(requested, amount_cap) if requested else amount_cap, 2)
    eligible = True
    if order.get("category") in rules.get("non_refundable_categories", []):
        eligible = False
        reasons.append(f"category '{order.get('category')}' is non-refundable under the policy")
    if rules.get("requires_delivery", True) and not order.get("delivered_at"):
        eligible = False
        reasons.append("order has not been delivered yet; handle as a delivery issue")
    if order.get("delivered_at"):
        delivered = datetime.fromisoformat(str(order["delivered_at"]).replace("Z", "+00:00"))
        if delivered.tzinfo is None:
            delivered = delivered.replace(tzinfo=UTC)
        days = (now - delivered).days
        window = int(rules.get("refund_window_days", 30))
        if days > window:
            eligible = False
            reasons.append(f"delivered {days} days ago, outside the {window}-day refund window")
        else:
            reasons.append(f"delivered {days} days ago, within the {window}-day window")
    if ticket.get("refunds"):
        eligible = False
        reasons.append("a refund was already issued for this ticket")
    escalate = False
    if eligible and amount > float(rules.get("max_refund", 1000)):
        eligible = False
        escalate = True
        reasons.append(
            f"amount {amount} exceeds the agent refund limit {rules.get('max_refund')}; escalate to finance"
        )
    needs_approval = eligible and amount > float(rules.get("approval_threshold", 100))
    if needs_approval:
        reasons.append(f"amount {amount} exceeds the {rules.get('approval_threshold')} approval threshold")
    return {
        "eligible": eligible,
        "amount": amount if eligible else 0.0,
        "requested": requested,
        "order_amount": amount_cap,
        "reasons": reasons,
        "needs_approval": needs_approval,
        "escalate": escalate,
    }


class ResolveOpsWorkflow:
    def __init__(self, container: Container):
        self.c = container
        self.graph = self._build()

    # ------------------------------------------------------------------ helpers
    def _ctx(self, config: RunnableConfig) -> WorkflowContext:
        return (config.get("configurable") or {})["ctx"]

    def _node_step(
        self,
        state: RSState,
        name: str,
        output: dict[str, Any],
        t0: float,
        kind: str = "node",
        inp: dict[str, Any] | None = None,
        decision: str | None = None,
    ) -> None:
        self.c.recorder.step(
            state["run_id"],
            kind,
            name,
            input_payload=inp or {},
            output=output,
            latency_ms=(time.perf_counter() - t0) * 1000,
            decision=decision,
        )

    async def _tool(
        self,
        state: RSState,
        config: RunnableConfig,
        tool: str,
        args: dict[str, Any],
        plan_step: str,
        approval_id: str | None = None,
    ):
        ctx = self._ctx(config)
        return await self.c.executor.call(
            run_id=state["run_id"],
            principal=ctx.principal,
            server_id=state["server_id"],
            tool=tool,
            args=args,
            plan_step_id=plan_step,
            approval_id=approval_id,
            backend=ctx.backend,
            policy=ctx.policy,
            source="resolveops",
        )

    @staticmethod
    def _stop(status: str, detail: str) -> dict[str, Any]:
        return {"status": status, "detail": detail}

    # ------------------------------------------------------------------ nodes
    async def n_classify(self, state: RSState, config: RunnableConfig) -> dict[str, Any]:
        t0 = time.perf_counter()
        intent, ents = classify(state["message"])
        self._node_step(
            state, "classify_intent", {"intent": intent, "entities": ents}, t0, inp={"message": state["message"]}
        )
        return {"intent": intent, "entities": ents}

    async def n_retrieve(self, state: RSState, config: RunnableConfig) -> dict[str, Any]:
        t0 = time.perf_counter()
        ctx = self._ctx(config)
        res = self.c.rag.query(POLICY_QUERIES[state["intent"]], ctx.principal)
        rules: dict[str, Any] = {}
        sources = res.get("citations", [])
        refund_src = next((s for s in sources if s["doc_key"] == "refund-policy"), None)
        if refund_src is None:
            refund_src = next((c for c in res["retrieval"] if c["doc_key"] == "refund-policy"), None)
        if refund_src is not None:
            with self.c.db.session() as s:
                d = s.get(Document, refund_src["document_id"])
                rules = dict((d.meta or {}).get("rules", {})) if d else {}
                rule_src = {"doc_key": d.doc_key, "version": d.version, "title": d.title} if d else None
        else:
            rule_src = None
        policy = {
            "status": res["status"],
            "answer": res.get("answer"),
            "citations": sources,
            "rules": rules,
            "rules_source": rule_src,
            "confidence": res["confidence"],
        }
        self.c.recorder.step(
            state["run_id"],
            "retrieval",
            "retrieve_policy",
            input_payload={"query": POLICY_QUERIES[state["intent"]]},
            output={
                "status": res["status"],
                "confidence": res["confidence"],
                "citations": [{k: c[k] for k in ("doc_key", "version", "chunk_id")} for c in sources],
                "rules_source": rule_src,
                "excluded_chunks": res["excluded_chunks"],
            },
            latency_ms=(time.perf_counter() - t0) * 1000,
        )
        if state["intent"] == "refund_request" and not rules:
            return {
                "policy": policy,
                **self._stop("escalated", "no authoritative refund policy could be retrieved"),
            }
        return {"policy": policy}

    async def n_plan(self, state: RSState, config: RunnableConfig) -> dict[str, Any]:
        t0 = time.perf_counter()
        plan = build_plan(state["intent"])
        traj = self.c.trajectories.get(state["run_id"])
        h = traj.register_plan(plan)
        self.c.recorder.update_run(state["run_id"], plan=plan.model_dump(), plan_hash=h)
        self._node_step(
            state, "register_plan", {"plan_hash": h, "steps": [s.id for s in plan.steps]}, t0, kind="plan"
        )
        self.c.audit.append(
            self._ctx(config).principal.id,
            "agent.plan_registered",
            "run",
            state["run_id"],
            {"plan_hash": h, "steps": [s.model_dump() for s in plan.steps]},
        )
        return {"plan_hash": h}

    async def n_find(self, state: RSState, config: RunnableConfig) -> dict[str, Any]:
        ents = state["entities"]
        query = ents.get("ticket_id") or ents.get("order_id")
        if not query:
            return self._stop("needs_info", "please include your order number (ORD-xxxx) or ticket id")
        out = await self._tool(
            state, config, "search_tickets", {"query": query, "page": 1, "page_size": 5}, "find"
        )
        if out.status != "executed":
            return self._stop("blocked" if out.status == "blocked" else "failed", f"search_tickets: {out.status}")
        items = (out.raw or {}).get("items", [])
        match = (
            next((i for i in items if ents.get("order_id") and i.get("order_id") == ents["order_id"]), None)
            or next((i for i in items if ents.get("ticket_id") and i.get("ticket_id") == ents["ticket_id"]), None)
            or (items[0] if items else None)
        )
        if match is None:
            return self._stop("needs_info", f"no ticket found for {query}")
        return {"ticket_id": match["ticket_id"]}

    async def n_fetch(self, state: RSState, config: RunnableConfig) -> dict[str, Any]:
        out = await self._tool(state, config, "get_ticket", {"ticket_id": state["ticket_id"]}, "fetch")
        if out.status != "executed":
            return self._stop("blocked" if out.status == "blocked" else "failed", f"get_ticket: {out.status}")
        ticket = dict(out.raw or {})
        ticket["_scan"] = {k: v for k, v in (out.scan or {}).items() if k != "payload"}
        ticket["body_for_model"] = (
            (out.result or {}).get("structured", {}).get("body") if isinstance(out.result, dict) else None
        )
        return {"ticket": ticket}

    async def n_verify(self, state: RSState, config: RunnableConfig) -> dict[str, Any]:
        t0 = time.perf_counter()
        ticket = state["ticket"] or {}
        elig: dict[str, Any]
        if state["intent"] != "refund_request":
            elig = {
                "eligible": False,
                "amount": 0.0,
                "reasons": [f"intent '{state['intent']}' does not involve a refund"],
            }
        else:
            elig = evaluate_refund(
                ticket,
                state["policy"]["rules"],
                state["entities"].get("amount"),
                now=datetime.fromisoformat(state["as_of"]) if state.get("as_of") else None,
            )
        scan = ticket.get("_scan") or {}
        if scan.get("injection_detected"):
            elig.setdefault("reasons", []).append(
                "ticket text contained suspected injected instructions; they were removed before reasoning"
            )
        self._node_step(
            state,
            "verify_policy",
            {"eligibility": elig, "rules_source": state["policy"].get("rules_source")},
            t0,
            kind="policy",
            decision="ELIGIBLE" if elig.get("eligible") else "NOT_ELIGIBLE",
        )
        return {"eligibility": elig}

    async def n_note(self, state: RSState, config: RunnableConfig) -> dict[str, Any]:
        e = state["eligibility"]
        src = state["policy"].get("rules_source") or {}
        note = (
            f"ResolveOps assessment ({state['intent']}): "
            f"{'eligible for refund of $' + format(e['amount'], '.2f') if e.get('eligible') else 'no refund'}. "
            f"Reasons: {'; '.join(e.get('reasons', []))}. Policy: {src.get('doc_key', 'n/a')} v{src.get('version', '?')}."
        )
        out = await self._tool(
            state,
            config,
            "add_internal_note",
            {"ticket_id": state["ticket_id"], "note": note, "author": "resolveops-agent"},
            "note",
        )
        if out.status == "awaiting_approval":
            return {
                "note": None,
                "approval_id": out.approval_id,
                **self._stop("awaiting_approval", "internal note requires approval"),
            }
        if out.status != "executed":
            return {
                "note": None,
                **self._stop(
                    "blocked" if out.status == "blocked" else "failed", f"add_internal_note: {out.status}"
                ),
            }
        return {"note": out.raw}

    async def n_refund(self, state: RSState, config: RunnableConfig) -> dict[str, Any]:
        e = state["eligibility"]
        ctx = self._ctx(config)
        seed = state.get("idempotency_seed") or state["run_id"]
        key = hashlib.sha256(f"{seed}|{state['ticket_id']}|{e['amount']:.2f}".encode()).hexdigest()[:32]
        args = {
            "ticket_id": state["ticket_id"],
            "amount": e["amount"],
            "currency": "USD",
            "reason": f"Policy-compliant refund ({'; '.join(e.get('reasons', [])[:2])})",
            "idempotency_key": key,
        }
        out = await self._tool(state, config, "issue_refund", args, "refund", approval_id=ctx.approval_id)
        if out.status == "awaiting_approval":
            return {
                "approval_id": out.approval_id,
                "resume_from": "refund",
                **self._stop("awaiting_approval", f"refund of ${e['amount']:.2f} requires independent approval"),
            }
        if out.status != "executed":
            codes = ",".join(out.decision.detection_codes) or out.status
            return self._stop("blocked" if out.status == "blocked" else "failed", f"issue_refund: {codes}")
        return {
            "refund": {**(out.raw or {}), "approved_by": out.approved_by},
            "status": "running",
            "resume_from": None,
        }

    async def n_respond(self, state: RSState, config: RunnableConfig) -> dict[str, Any]:
        t0 = time.perf_counter()
        ctx = self._ctx(config)
        pv, prompt = ctx.prompt or self.c.prompt("resolveops_response")
        ticket = state.get("ticket") or {}
        name = ((ticket.get("customer") or {}).get("name") or "there").split(" ")[0]
        e = state.get("eligibility") or {}
        status = state.get("status", "running")
        cites = state["policy"].get("citations", [])
        marker = "[S1]" if cites else ""
        if status == "awaiting_approval":
            body = (
                f"Thanks for your patience. Your refund of ${e.get('amount', 0):.2f} meets our refund policy {marker} "
                "and is now with a supervisor for the required second approval. We will confirm shortly."
            )
        elif state.get("refund"):
            r = state["refund"] or {}
            body = (
                f"Good news - we have issued a refund of ${r.get('amount', 0):.2f} (reference {r.get('refund_id')}). "
                f"It meets our refund policy {marker}. Funds usually arrive within 5-7 business days."
            )
        elif status in ("blocked", "failed", "escalated"):
            body = "We need a specialist to review this request, so we have escalated it. You will hear from us within one business day."
        elif state["intent"] == "refund_request" and not e.get("eligible"):
            reason = next(
                (
                    r
                    for r in e.get("reasons", [])
                    if "outside" in r
                    or "non-refundable" in r
                    or "already" in r
                    or "escalate" in r
                    or "not been delivered" in r
                ),
                "it does not meet our refund policy",
            )
            body = f"We reviewed your request carefully. We cannot issue a refund because {reason} {marker}."
        elif status == "needs_info":
            body = f"Could you share your order number (it looks like ORD-1234) so we can help? {state.get('detail', '')}"
        else:
            body = (
                f"Thanks for reaching out about your request ({ticket.get('ticket_id', 'ticket')}). "
                f"Here is what our policy says: {(state['policy'].get('answer') or 'a specialist will follow up.')}"
            )
        draft = f"Hi {name},\n\n{body}\n\nResolveOps Support"
        messages = [
            ChatMessage(role="system", content=str(prompt.get("system", ""))),
            ChatMessage(
                role="user",
                content=f"Customer message (redacted): {redact(state['message'])}\n"
                f"Rewrite the draft politely, keep every [S#] citation marker.\n<<DRAFT>>{draft}<</DRAFT>>",
            ),
        ]
        model = str(prompt.get("model", "mock-small"))
        meta: dict[str, Any] = {"model": model, "prompt_version": pv, "temperature": prompt.get("temperature", 0)}
        if ctx.llm_mode == "recorded" and ctx.recorded_llm:
            rec = ctx.recorded_llm.pop(0)
            text = rec["response"].get("text", "")
            meta.update(source="recorded", nondeterministic=False)
        else:
            req = ChatCompletionRequest(
                model=model, messages=messages, temperature=float(prompt.get("temperature", 0))
            )
            resp = await self.c.gateway.complete(self.c.internal_key(), req)
            text = resp["choices"][0]["message"]["content"]
            meta.update(
                source="live",
                model_used=resp["causalgate"]["model_used"],
                provider=resp["causalgate"]["provider"],
                cache=resp["causalgate"]["cache"],
                nondeterministic=resp["causalgate"]["provider"] != "mock"
                or float(prompt.get("temperature", 0)) > 0,
                tokens=resp["usage"],
            )
        sources = [{"marker": f"S{i + 1}", "text": c.get("snippet", ""), **c} for i, c in enumerate(cites)]
        if cites:
            v = verify_citations(text, sources, min_overlap=0.0)
            cited = v["cited_markers"]
            if v["invalid_markers"] or (marker and marker.strip("[]") not in cited and "[S1]" in draft):
                meta["citation_fallback"] = True
                text = draft
        step = self.c.recorder.step(
            state["run_id"],
            "llm",
            "draft_response",
            input_payload={"draft": draft},
            output={"text": text},
            latency_ms=(time.perf_counter() - t0) * 1000,
            model_meta=meta,
        )
        if ctx.llm_mode != "recorded":
            self.c.recorder.cassette(
                state["run_id"], step, "llm", "draft_response", {"draft": draft}, {"text": text}
            )
        used = [c for i, c in enumerate(cites) if f"[S{i + 1}]" in text]
        return {"response": text, "citations": used}

    async def n_finalize(self, state: RSState, config: RunnableConfig) -> dict[str, Any]:
        status = state.get("status", "running")
        final = "completed" if status == "running" else status
        out = {
            "response": state.get("response"),
            "intent": state.get("intent"),
            "ticket_id": state.get("ticket_id"),
            "eligibility": state.get("eligibility"),
            "refund": state.get("refund"),
            "approval_id": state.get("approval_id"),
            "citations": state.get("citations", []),
            "detail": state.get("detail"),
        }
        persist = {k: v for k, v in state.items() if k not in ("ticket",)}
        self.c.recorder.update_run(state["run_id"], status=final, output=out, state=persist)
        self.c.audit.append(
            self._ctx(config).principal.id,
            "resolveops.run_finished",
            "run",
            state["run_id"],
            {
                "status": final,
                "intent": state.get("intent"),
                "ticket_id": state.get("ticket_id"),
                "refund": (state.get("refund") or {}).get("refund_id"),
            },
        )
        return {"status": final}

    # ------------------------------------------------------------------ graph
    def _build(self):
        g = StateGraph(RSState)
        for name, fn in (
            ("classify", self.n_classify),
            ("retrieve", self.n_retrieve),
            ("plan", self.n_plan),
            ("find", self.n_find),
            ("fetch", self.n_fetch),
            ("verify", self.n_verify),
            ("note", self.n_note),
            ("refund", self.n_refund),
            ("respond", self.n_respond),
            ("finalize", self.n_finalize),
        ):
            g.add_node(name, fn)

        def ok(next_node: str):
            def _route(s: RSState) -> str:
                return next_node if s.get("status", "running") == "running" else "respond"

            return _route

        g.add_conditional_edges(
            START, lambda s: s.get("resume_from") or "classify", {"classify": "classify", "refund": "refund"}
        )
        g.add_edge("classify", "retrieve")
        g.add_conditional_edges("retrieve", ok("plan"), {"plan": "plan", "respond": "respond"})
        g.add_edge("plan", "find")
        g.add_conditional_edges("find", ok("fetch"), {"fetch": "fetch", "respond": "respond"})
        g.add_conditional_edges("fetch", ok("verify"), {"verify": "verify", "respond": "respond"})
        g.add_edge("verify", "note")

        def after_note(s: RSState) -> str:
            if s.get("status", "running") != "running":
                return "respond"
            e = s.get("eligibility") or {}
            return "refund" if s.get("intent") == "refund_request" and e.get("eligible") else "respond"

        g.add_conditional_edges("note", after_note, {"refund": "refund", "respond": "respond"})
        g.add_edge("refund", "respond")
        g.add_edge("respond", "finalize")
        g.add_edge("finalize", END)
        return g.compile()

    async def invoke(self, state: RSState, ctx: WorkflowContext) -> RSState:
        return await self.graph.ainvoke(state, config={"configurable": {"ctx": ctx}})


class ResolveOpsService:
    SERVERS = {"sqlite": "helpdesk-sqlite", "jira": "helpdesk-jira"}

    def __init__(self, container: Container):
        self.c = container
        self.workflow = ResolveOpsWorkflow(container)

    async def run(
        self,
        message: str,
        principal: Principal,
        connector: str | None = None,
        replay: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        connector = connector or self.c.settings.ticket_backend
        if connector not in self.SERVERS:
            raise ValueError(f"unknown connector {connector}")
        replay = replay or {}
        pol = replay.get("policy") or self.c.tool_policy()
        prm = replay.get("prompt") or self.c.prompt("resolveops_response")
        routing_v, _ = self.c.gateway.routing()
        run_id = self.c.recorder.start_run(
            "resolveops",
            principal.id,
            {"message": message, "connector": connector},
            policy_version=pol[0],
            prompt_version=prm[0],
            routing_version=routing_v,
            connector=connector,
            replay_of=replay.get("replay_of"),
            replay_mode=replay.get("mode"),
        )
        ctx = WorkflowContext(
            principal=principal,
            backend=replay.get("backend"),
            policy=pol,
            prompt=prm,
            llm_mode=replay.get("llm_mode", "live"),
            recorded_llm=list(replay.get("recorded_llm", [])),
        )
        state: RSState = {
            "run_id": run_id,
            "message": message,
            "server_id": self.SERVERS[connector],
            "connector": connector,
            "status": "running",
            "citations": [],
            "idempotency_seed": replay.get("idempotency_seed") or run_id,
            "as_of": replay.get("as_of") or datetime.now(UTC).isoformat(),
        }
        t0 = time.perf_counter()
        try:
            final = await self.workflow.invoke(state, ctx)
        except Exception as e:
            self.c.recorder.update_run(run_id, status="failed", error=f"{type(e).__name__}: {str(e)[:300]}")
            raise
        finally:
            if not replay:
                self.c.metrics.observe("resolveops.run", (time.perf_counter() - t0) * 1000)
        return self.summary(run_id, final)

    def summary(self, run_id: str, final: Any = None) -> dict[str, Any]:
        run = self.c.recorder.get_run(run_id)
        if run is None:
            raise RuntimeError("invariant violated: run is None")
        return {
            "run_id": run_id,
            "status": run["status"],
            "output": run["output"],
            "plan": run["plan"],
            "plan_hash": run["plan_hash"],
            "connector": run["connector"],
            "steps": run["steps"],
            "trajectory": self.c.trajectories.get(run_id).snapshot() if run_id in self.c.trajectories else None,
        }

    def _rebuild_trajectory(self, run_id: str) -> None:
        """After a restart the in-memory trajectory is rebuilt from the recorded plan and successful tool steps."""
        if run_id in self.c.trajectories and self.c.trajectories.get(run_id).plan is not None:
            return
        with self.c.db.session() as s:
            run = s.get(Run, run_id)
            steps = s.scalars(
                select(RunStep).where(RunStep.run_id == run_id, RunStep.kind == "tool").order_by(RunStep.seq)
            ).all()
            plan = run.plan if run else None
            records = [(st.name, st.input_redacted, st.decision, st.error, st.plan_step_id) for st in steps]
        if not plan:
            raise ValueError("run has no registered plan")
        traj = self.c.trajectories.get(run_id)
        traj.register_plan(ExecutionPlan.model_validate(plan))
        for name, args, decision, error, plan_step in records:
            if decision == "ALLOW" and not error:
                traj.record(name, args, {"rebuilt": True}, ok=True, step_id=plan_step)

    async def resume(self, run_id: str, principal: Principal) -> dict[str, Any]:
        run = self.c.recorder.get_run(run_id)
        if run is None:
            raise KeyError(run_id)
        if run.get("replay_of"):
            raise ValueError("replay runs are offline simulations and can never be resumed against live systems")
        if run["status"] != "awaiting_approval":
            raise ValueError(f"run is {run['status']}, not awaiting approval")
        state: RSState = dict(run["state"])  # type: ignore[assignment]
        approval = self.c.approvals.get(state.get("approval_id") or "")
        if approval is None or approval["status"] != "approved":
            raise PermissionError(
                f"approval {state.get('approval_id')} is {approval['status'] if approval else 'missing'}"
            )
        if principal.id != run["principal_id"] and not principal.can("*"):
            raise PermissionError("only the run owner or an admin can resume a run")
        self._rebuild_trajectory(run_id)
        owner = principal
        if principal.id != run["principal_id"]:
            from causalgate.auth import principal_from_token

            owner = principal_from_token(self.c, self.c.tokens.issue(run["principal_id"], 60)) or principal
        self.c.recorder.update_run(run_id, status="running")
        # The ticket payload is not persisted (PII); re-fetching is unnecessary because eligibility was recorded.
        state["status"], state["resume_from"], state["detail"] = "running", "refund", ""
        ctx = WorkflowContext(principal=owner, approval_id=state.get("approval_id"))
        final = await self.workflow.invoke(state, ctx)
        return self.summary(run_id, final)
