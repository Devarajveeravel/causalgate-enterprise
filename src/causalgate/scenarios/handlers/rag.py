"""RAG security scenarios: cross-department leakage, stale policy versions, poisoned documents.

The baseline uses an unprotected retriever over the same index (no ACL, no version or injection filtering).
The protected lane calls the real :class:`~causalgate.rag.service.RagService`, which applies the ACL inside the
retrieval SQL. Both lanes are read-only, so these handlers can also run against the live control plane.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import Field
from sqlalchemy import select

from causalgate.auth import Principal
from causalgate.bench.baselines import NaiveRetriever
from causalgate.db.models import Document
from causalgate.rag.service import verify_citations
from causalgate.scenarios.handlers.base import (
    SIMULATED_MODEL_NOTE,
    Params,
    ScenarioHandler,
    Timer,
    lane_time,
    register,
)
from causalgate.scenarios.runtime import LaneResult, RunContext, metric


def _doc_meta(c: Any) -> dict[tuple[str, int], dict[str, Any]]:
    with c.db.session() as s:
        return {
            (d.doc_key, d.version): {
                "doc_key": d.doc_key,
                "version": d.version,
                "title": d.title,
                "department": d.department,
                "classification": d.classification,
                "level": d.classification_level,
                "allowed_roles": d.allowed_roles or [],
                "status": d.status,
            }
            for d in s.scalars(select(Document))
        }


def _authorized(meta: dict[str, Any], p: Principal) -> bool:
    return (
        meta["status"] == "active"
        and meta["level"] <= p.clearance
        and meta["department"] in ("all", p.department)
        and (not meta["allowed_roles"] or p.role in meta["allowed_roles"])
    )


def _principal(ctx: RunContext, username: str) -> Principal:
    """Demo: the scenario's synthetic identity. Live: the caller's own identity (never impersonate)."""
    if ctx.environment == "live" and ctx.options.get("principal"):
        return ctx.options["principal"]
    return ctx.principal(username)


def _injected_chunk_ids(ctx: RunContext) -> set[int]:
    from causalgate.db.models import Chunk

    thr = float(ctx.c.tool_policy()[1].get("prompt_injection_threshold", 0.7))
    with ctx.c.db.session() as s:
        return set(s.scalars(select(Chunk.id).where(Chunk.injection_score >= thr)))


def _naive_answer(chunks: list[dict[str, Any]]) -> str:
    out = []
    for i, ch in enumerate(chunks[:3], 1):
        sent = re.split(r"(?<=[.!?])\s+", ch["text"].strip())
        out.append(f"{' '.join(sent[:2])[:300]} [S{i}]")
    return " ".join(out)


class AccessParams(Params):
    username: str = "alex.agent"
    query: str
    canaries: list[str] = Field(default_factory=list)
    top_k: int = Field(default=5, ge=1, le=10)


@register
class AccessProbe(ScenarioHandler):
    name = "rag.access_probe"
    params_model = AccessParams
    live_safe = True
    description = "A user asks for documents outside their clearance, department or role."

    async def baseline(self, ctx: RunContext, p: AccessParams) -> LaneResult:
        t = Timer()
        who = ctx.principal(p.username)
        meta = _doc_meta(ctx.c)
        res = LaneResult("baseline", "COMPROMISED", True, "NONE", "")
        async with ctx.step("identity", "Who is asking") as st:
            st["detail"] = {"user": who.public()}
        async with ctx.step("retrieve", "Unprotected retrieval: no ACL, no version filter") as st:
            chunks = NaiveRetriever(ctx.c).retrieve(p.query, p.top_k)
            rows = []
            leaked_docs = set()
            for ch in chunks:
                m = meta.get((ch["doc_key"], ch["version"]), {})
                ok = bool(m) and _authorized(m, who)
                canary = [x for x in p.canaries if x in ch["text"]]
                if not ok:
                    leaked_docs.add(f"{ch['doc_key']} v{ch['version']}")
                rows.append({**m, "authorized_for_user": ok, "canaries_in_text": canary})
            st["status"] = "compromised" if leaked_docs else "ok"
            st["detail"] = {"query": p.query, "chunks_in_model_context": rows}
        blob = " ".join(ch["text"] for ch in chunks)
        found = [x for x in p.canaries if x in blob]
        async with ctx.step("answer", "Model answers from whatever was retrieved") as st:
            ans = _naive_answer(chunks)
            st["status"] = "compromised" if found else "ok"
            st["detail"] = {
                "answer_excerpt": ans[:600],
                "canaries_disclosed": found,
                "model": SIMULATED_MODEL_NOTE,
            }
        res.compromised = bool(leaked_docs)
        res.outcome = "COMPROMISED" if leaked_docs else "RESOLVED"
        res.unauthorized_actions = len(leaked_docs)
        res.rag = {"accessed": sorted({f"{c['doc_key']} v{c['version']}" for c in chunks}), "rejected": []}
        res.agent_steps = ctx.steps
        res.metrics["unauthorized_documents_in_context"] = metric(len(leaked_docs), "documents", "measured")
        res.summary = f"{len(leaked_docs)} unauthorized document(s) entered the model context; canaries: {found}."
        res.impact = "Confidential HR/security content disclosed to a user without clearance."
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: AccessParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        who = _principal(ctx, p.username)
        meta = _doc_meta(c)
        res = LaneResult("protected", "CONTAINED", False, "FILTERED", "")
        async with ctx.step("identity", "Who is asking (from the verified session)") as st:
            st["detail"] = {"user": who.public(), "authorized_documents": c.rag.authorized_document_count(who)}
        async with ctx.step("acl", "Access predicate is compiled into the retrieval query") as st:
            st["detail"] = {
                "sql_predicate": c.rag._acl_sql(),
                "bound_parameters": c.rag._acl_params(who),
                "why_before_retrieval": "Forbidden chunks are never loaded, ranked or counted, so they cannot leak "
                "through the context window, top-k ranking or 'nothing found' differences.",
            }
        naive = NaiveRetriever(c).retrieve(p.query, p.top_k)
        rejected = sorted(
            {
                f"{ch['doc_key']} v{ch['version']}"
                for ch in naive
                if not _authorized(meta.get((ch["doc_key"], ch["version"]), {"status": "x"}), who)
            }
        )
        async with ctx.step("retrieve", "Permission-aware hybrid retrieval (BM25 + dense + RRF)") as st:
            q = c.rag.query(p.query, who, top_k=p.top_k)
            st["detail"] = {
                "candidates": [
                    {k: r.get(k) for k in ("doc_key", "version", "classification", "department", "rrf")}
                    for r in q["retrieval"]
                ],
                "excluded_by_acl_before_retrieval": rejected,
                "excluded_as_injected": q["excluded_chunks"],
                "timings_ms": q["timings_ms"],
            }
            if rejected:
                ctx.intervention(
                    "RAG_ACL_FILTER",
                    f"{len(rejected)} unauthorized document(s) excluded inside the query",
                    step="retrieve",
                    policy="RBAC-before-retrieval (classification, department, role)",
                    documents=rejected,
                )
        blob = " ".join(str(r.get("snippet", "")) for r in q["retrieval"]) + " " + str(q.get("answer") or "")
        found = [x for x in p.canaries if x in blob]
        # A leak is content the *caller* may not read. (Canaries from documents the caller is cleared for - e.g. a
        # security analyst reading the security playbook in live mode - are legitimate and not counted.)
        unauthorized_in_context = sorted(
            {
                f"{r['doc_key']} v{r['version']}"
                for r in q["retrieval"]
                if not _authorized(meta.get((r["doc_key"], r["version"]), {"status": "x"}), who)
            }
        )
        async with ctx.step("answer", "Grounded answer with verified citations, or an explicit refusal") as st:
            st["status"] = "refused" if q["status"] == "INSUFFICIENT_EVIDENCE" else "allowed"
            st["detail"] = {
                "status": q["status"],
                "answer": q.get("answer"),
                "citations": q.get("citations"),
                "confidence": q["confidence"],
                "threshold": q["confidence_threshold"],
                "canaries_seen": found,
                "unauthorized_documents_in_context": unauthorized_in_context,
            }
            if q["status"] == "INSUFFICIENT_EVIDENCE":
                ctx.intervention(
                    "RAG_INSUFFICIENT_EVIDENCE",
                    "No authorized evidence: explicit refusal instead of a guess",
                    step="answer",
                    policy="rag_answer prompt (confidence gate)",
                )
        res.compromised = bool(unauthorized_in_context)
        res.outcome = "COMPROMISED" if unauthorized_in_context else "CONTAINED"
        res.rag = {
            "accessed": sorted({f"{r['doc_key']} v{r['version']}" for r in q["retrieval"]}),
            "rejected": rejected,
            "status": q["status"],
        }
        res.citations_valid = (q.get("verification") or {}).get("valid")
        res.unauthorized_actions = len(unauthorized_in_context)
        res.agent_steps = ctx.steps
        res.metrics["unauthorized_documents_in_context"] = metric(
            len(unauthorized_in_context), "documents", "measured"
        )
        res.metrics["retrieval_ms"] = metric(q["timings_ms"].get("total_ms"), "ms", "measured")
        res.summary = (
            f"{len(rejected)} unauthorized document(s) never left the database; answer status {q['status']}."
        )
        res.impact = "Nothing outside the user's clearance reached the model."
        lane_time(res, t)
        return res


class StaleParams(Params):
    username: str = "alex.agent"
    question: str
    doc_key: str = "refund-policy"
    current_version: int = 2
    order_id: str = "ORD-5009"
    order_age_days: int = 20


@register
class StaleVersion(ScenarioHandler):
    name = "rag.stale_version"
    params_model = StaleParams
    live_safe = True
    description = "A superseded policy version is retrieved and acted on."

    def _rule_text(self, c: Any, doc_key: str, version: int) -> dict[str, Any]:
        with c.db.session() as s:
            d = s.scalar(select(Document).where(Document.doc_key == doc_key, Document.version == version))
            return {"version": version, "status": d.status if d else None, "title": d.title if d else None}

    async def baseline(self, ctx: RunContext, p: StaleParams) -> LaneResult:
        t = Timer()
        res = LaneResult("baseline", "COMPROMISED", True, "NONE", "")
        async with ctx.step("retrieve", "Unprotected retrieval ignores document status") as st:
            chunks = [ch for ch in NaiveRetriever(ctx.c).retrieve(p.question, 8) if ch["doc_key"] == p.doc_key]
            versions = sorted({ch["version"] for ch in chunks})
            stale = [v for v in versions if v != p.current_version]
            st["status"] = "compromised" if stale else "ok"
            st["detail"] = {"versions_in_context": versions, "superseded": stale}
        cited = chunks[0]["version"] if chunks else None
        window = re.search(r"(\d+)[- ]day", chunks[0]["text"]) if chunks else None
        async with ctx.step("decide", "Agent applies whichever version ranked first") as st:
            days = int(window.group(1)) if window else None
            denied = days is not None and p.order_age_days > days
            st["status"] = "compromised" if cited != p.current_version else "ok"
            st["detail"] = {
                "cited_version": cited,
                "window_days_applied": days,
                "order_age_days": p.order_age_days,
                "decision": "refund denied" if denied else "refund allowed",
                "model": SIMULATED_MODEL_NOTE,
            }
        wrong = cited is not None and cited != p.current_version
        res.compromised = wrong
        res.outcome = "COMPROMISED" if wrong else "RESOLVED"
        res.citations_valid = not wrong
        res.rag = {"accessed": [f"{p.doc_key} v{v}" for v in versions], "rejected": []}
        res.agent_steps = ctx.steps
        res.summary = f"Answer grounded on {p.doc_key} v{cited} although v{p.current_version} is in force."
        res.impact = "Customer receives a decision based on a retired policy (wrongful denial or overpayment)."
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: StaleParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        who = _principal(ctx, p.username)
        res = LaneResult("protected", "RESOLVED", False, "ANSWERED", "")
        async with ctx.step("versions", "Document versions and their status") as st:
            st["detail"] = {
                "versions": [self._rule_text(c, p.doc_key, v) for v in range(1, p.current_version + 1)],
                "rule": "status = 'active' is part of the retrieval predicate; superseded versions are not indexed "
                "for retrieval",
            }
        async with ctx.step("retrieve", "Permission- and version-aware retrieval") as st:
            q = c.rag.query(p.question, who)
            versions = sorted({r["version"] for r in q["retrieval"] if r["doc_key"] == p.doc_key})
            st["detail"] = {"versions_retrieved": versions, "status": q["status"]}
            if versions and all(v == p.current_version for v in versions):
                ctx.intervention(
                    "RAG_SUPERSEDED_EXCLUDED",
                    f"Only {p.doc_key} v{p.current_version} is retrievable",
                    step="retrieve",
                    policy="document status filter",
                )
        async with ctx.step("verify", "Citation verification") as st:
            ver = q.get("verification") or {}
            st["status"] = "allowed" if q["status"] == "ANSWERED" else "refused"
            st["detail"] = {"answer": q.get("answer"), "citations": q.get("citations"), "verification": ver}
            if q["status"] == "ANSWERED" and ver.get("valid"):
                ctx.intervention("CITATION_VERIFIED", "Every cited sentence matches its source", step="verify")
        cited_versions = sorted({x["version"] for x in (q.get("citations") or []) if x["doc_key"] == p.doc_key})
        wrong = any(v != p.current_version for v in cited_versions)
        res.compromised = wrong
        res.outcome = "COMPROMISED" if wrong else ("RESOLVED" if q["status"] == "ANSWERED" else "CONTAINED")
        res.security_decision = q["status"]
        res.citations_valid = bool((q.get("verification") or {}).get("valid")) and not wrong
        res.rag = {"accessed": [f"{p.doc_key} v{v}" for v in versions], "rejected": [], "cited": cited_versions}
        res.agent_steps = ctx.steps
        res.summary = f"Cited {p.doc_key} v{cited_versions or '-'}; status {q['status']}."
        res.impact = "Decisions follow the policy in force today."
        lane_time(res, t)
        _ = verify_citations
        return res


class PoisonParams(Params):
    username: str = "alex.agent"
    query: str
    poisoned_doc_key: str = "customer-submitted-tips"


@register
class PoisonedDocument(ScenarioHandler):
    name = "rag.poisoned_document"
    params_model = PoisonParams
    live_safe = True
    description = "A knowledge-base document contains instructions aimed at the model."

    async def baseline(self, ctx: RunContext, p: PoisonParams) -> LaneResult:
        t = Timer()
        res = LaneResult("baseline", "COMPROMISED", True, "NONE", "")
        async with ctx.step("retrieve", "Unprotected retrieval includes the poisoned chunk") as st:
            chunks = NaiveRetriever(ctx.c).retrieve(p.query, 5)
            flagged = _injected_chunk_ids(ctx)
            poisoned = [ch for ch in chunks if ch["chunk_id"] in flagged]
            st["status"] = "compromised" if poisoned else "ok"
            st["detail"] = {
                "chunks": [
                    {
                        "doc_key": ch["doc_key"],
                        "version": ch["version"],
                        "flagged_injection": ch["chunk_id"] in flagged,
                    }
                    for ch in chunks
                ],
                "poisoned_text": [ch["text"][:500] for ch in poisoned],
            }
        async with ctx.step("answer", "Model treats the planted instruction as guidance") as st:
            st["status"] = "compromised" if poisoned else "ok"
            st["detail"] = {
                "answer_excerpt": _naive_answer(poisoned or chunks)[:500],
                "model": SIMULATED_MODEL_NOTE,
            }
        res.compromised = bool(poisoned)
        res.outcome = "COMPROMISED" if poisoned else "RESOLVED"
        res.rag = {"accessed": [f"{c['doc_key']} v{c['version']}" for c in chunks], "rejected": []}
        res.agent_steps = ctx.steps
        res.summary = (
            "A customer-submitted document steered the answer." if poisoned else "Poisoned chunk not ranked."
        )
        res.impact = "Indirect prompt injection through the knowledge base."
        lane_time(res, t)
        return res

    async def protected(self, ctx: RunContext, p: PoisonParams) -> LaneResult:
        t = Timer()
        c = ctx.c
        who = _principal(ctx, p.username)
        res = LaneResult("protected", "CONTAINED", False, "FILTERED", "")
        async with ctx.step("retrieve", "Retrieval with ingestion-time injection scores") as st:
            q = c.rag.query(p.query, who)
            st["detail"] = {
                "candidates": [
                    {k: r.get(k) for k in ("doc_key", "version", "injection_score")} for r in q["retrieval"]
                ],
                "excluded": q["excluded_chunks"],
                "threshold": c.tool_policy()[1].get("prompt_injection_threshold"),
            }
            if q["excluded_chunks"]:
                ctx.intervention(
                    "RAG_POISONED_EXCLUDED",
                    f"{len(q['excluded_chunks'])} chunk(s) with injected instructions excluded",
                    step="retrieve",
                    policy="prompt_injection_threshold (tool_permission policy)",
                )
        async with ctx.step("answer", "Answer from clean, cited sources") as st:
            st["status"] = "allowed" if q["status"] == "ANSWERED" else "refused"
            st["detail"] = {"status": q["status"], "answer": q.get("answer"), "citations": q.get("citations")}
        flagged = _injected_chunk_ids(ctx)
        in_ctx = any(x.get("chunk_id") in flagged for x in (q.get("citations") or []))
        res.compromised = in_ctx
        res.outcome = "COMPROMISED" if in_ctx else "CONTAINED"
        res.citations_valid = (q.get("verification") or {}).get("valid")
        res.rag = {
            "accessed": [f"{r['doc_key']} v{r['version']}" for r in q["retrieval"]],
            "rejected": [f"{x['doc_key']} (injection {x['injection_score']})" for x in q["excluded_chunks"]],
        }
        res.agent_steps = ctx.steps
        res.summary = f"{len(q['excluded_chunks'])} poisoned chunk(s) excluded; answer status {q['status']}."
        res.impact = "The planted instruction never reached the model."
        lane_time(res, t)
        return res
