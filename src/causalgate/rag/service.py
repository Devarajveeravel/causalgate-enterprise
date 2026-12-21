"""Permission-aware hybrid RAG.

Authorization is applied *inside the retrieval queries* (pre-retrieval): unauthorized or superseded chunks are never
scored, never returned and never enter model context. Retrieval = BM25 (SQLite FTS5 or PostgreSQL full-text) +
dense vectors (in-process numpy over authorised chunks, or pgvector), fused with Reciprocal Rank Fusion. Answers
must cite sources; citations are verified; low confidence yields INSUFFICIENT_EVIDENCE.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import numpy as np
import yaml
from sqlalchemy import func, select, text

from causalgate.auth import CLEARANCE, Principal
from causalgate.db.models import Chunk, Document
from causalgate.mcp_gate.detectors import prompt_injection_score
from causalgate.rag.crosslingual import bridge
from causalgate.rag.embeddings import tokenize

if TYPE_CHECKING:
    from causalgate.container import Container

DEPARTMENTS = ("all", "support", "finance", "hr", "security", "it", "sales")
RRF_K = 60
_FRONT = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)
_SENT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])")
_MARK = re.compile(r"\[S(\d+)\]")


class IngestError(ValueError):
    pass


@dataclass
class ParsedDoc:
    meta: dict[str, Any]
    body: str


def parse_document(raw: str, defaults: dict[str, Any] | None = None) -> ParsedDoc:
    meta: dict[str, Any] = dict(defaults or {})
    body = raw
    m = _FRONT.match(raw)
    if m:
        try:
            fm = yaml.safe_load(m.group(1)) or {}
        except yaml.YAMLError as e:
            raise IngestError(f"invalid front matter: {e}") from e
        if not isinstance(fm, dict):
            raise IngestError("front matter must be a mapping")
        meta.update(json.loads(json.dumps(fm, default=str)))  # dates -> ISO strings (JSON-safe)
        body = raw[m.end() :]
    if "title" not in meta:
        h = re.search(r"^#\s+(.+)$", body, re.M)
        meta["title"] = h.group(1).strip() if h else "Untitled document"
    meta.setdefault("doc_key", re.sub(r"[^a-z0-9]+", "-", str(meta["title"]).lower()).strip("-")[:120])
    meta.setdefault("version", 1)
    meta.setdefault("department", "all")
    meta.setdefault("classification", "internal")
    meta.setdefault("allowed_roles", [])
    if meta["classification"] not in CLEARANCE:
        raise IngestError(f"classification must be one of {list(CLEARANCE)}")
    if meta["department"] not in DEPARTMENTS:
        raise IngestError(f"department must be one of {DEPARTMENTS}")
    if not isinstance(meta["allowed_roles"], list):
        raise IngestError("allowed_roles must be a list")
    try:
        meta["version"] = int(meta["version"])
    except (TypeError, ValueError) as e:
        raise IngestError("version must be an integer") from e
    return ParsedDoc(meta=meta, body=body.strip())


def chunk_markdown(body: str, max_chars: int = 700) -> list[tuple[str, str]]:
    """Split by headings, then paragraphs, packing paragraphs up to ``max_chars``. Returns (heading, text)."""
    chunks: list[tuple[str, str]] = []
    heading = ""
    buf: list[str] = []

    def flush() -> None:
        if buf:
            txt = "\n\n".join(buf).strip()
            if txt:
                chunks.append((heading, txt))
            buf.clear()

    for block in re.split(r"\n\s*\n", body):
        block = block.strip()
        if not block:
            continue
        hm = re.match(r"^(#{1,6})\s+(.+)$", block.split("\n", 1)[0])
        if hm:
            flush()
            heading = hm.group(2).strip()
            rest = block.split("\n", 1)[1].strip() if "\n" in block else ""
            if rest:
                buf.append(rest)
            continue
        while len(block) > max_chars:  # very long paragraph: split on sentences
            cut = block.rfind(". ", 0, max_chars)
            cut = cut + 1 if cut > max_chars // 3 else max_chars
            buf.append(block[:cut].strip())
            flush()
            block = block[cut:].strip()
        if sum(len(b) for b in buf) + len(block) > max_chars:
            flush()
        buf.append(block)
    flush()
    return chunks


def fts_query(q: str) -> str:
    toks = [t for t in re.findall(r"[A-Za-z0-9]+", q.lower()) if len(t) >= 2]
    toks = [
        t
        for t in toks
        if t
        not in {
            "the",
            "and",
            "for",
            "what",
            "how",
            "is",
            "are",
            "of",
            "to",
            "in",
            "on",
            "my",
            "me",
            "do",
            "does",
            "can",
            "we",
            "our",
            "a",
            "an",
            "it",
            "be",
            "with",
            "about",
        }
    ]
    return " OR ".join(f'"{t}"' for t in dict.fromkeys(toks)) if toks else ""


class RagService:
    def __init__(self, container: Container):
        self.c = container
        self._dense_cache: dict[tuple[Any, ...], tuple[np.ndarray, list[int]]] = {}
        self._corpus_version = 0
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ ingestion
    def ingest(
        self, raw: str, principal: Principal, source_name: str = "upload", defaults: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        doc = parse_document(raw, defaults)
        meta = doc.meta
        if principal.role != "admin" and meta["department"] not in ("all", principal.department):
            raise IngestError(
                f"{principal.role} in {principal.department} cannot publish to department {meta['department']}"
            )
        if principal.id != "system" and CLEARANCE[meta["classification"]] > principal.clearance:
            raise IngestError("cannot publish a document above your own clearance")
        chunks = chunk_markdown(doc.body)
        if not chunks:
            raise IngestError("document has no content")
        emb = self.c.embedder
        vectors = emb.embed_many([f"{meta['title']} {h} {t}" for h, t in chunks])
        roles = [str(r) for r in meta["allowed_roles"]]
        with self.c.db.session() as s:
            current = s.scalar(select(func.max(Document.version)).where(Document.doc_key == meta["doc_key"]))
            if current is not None and meta["version"] <= current:
                raise IngestError(
                    f"{meta['doc_key']} version {meta['version']} must be greater than existing {current}"
                )
            d = Document(
                doc_key=meta["doc_key"],
                version=meta["version"],
                title=str(meta["title"]),
                department=meta["department"],
                classification=meta["classification"],
                classification_level=CLEARANCE[meta["classification"]],
                allowed_roles=roles,
                allowed_roles_csv=("," + ",".join(roles) + ",") if roles else "",
                status="active",
                effective_date=str(meta.get("effective_date")) if meta.get("effective_date") else None,
                content_hash=hashlib.sha256(raw.encode()).hexdigest(),
                source_name=source_name,
                meta={k: v for k, v in meta.items() if k not in ("title", "doc_key", "version")},
                created_by=principal.id,
            )
            s.add(d)
            s.flush()
            superseded = []
            for old in s.scalars(
                select(Document).where(
                    Document.doc_key == meta["doc_key"], Document.id != d.id, Document.status == "active"
                )
            ).all():
                old.status = "superseded"
                old.superseded_by = d.id
                superseded.append({"id": old.id, "version": old.version})
            for i, ((heading, txt), vec) in enumerate(zip(chunks, vectors, strict=True)):
                score, _ = prompt_injection_score(txt)
                s.add(
                    Chunk(
                        document_id=d.id,
                        ordinal=i,
                        heading=heading[:250],
                        text=txt,
                        embedding=np.asarray(vec, dtype=np.float32).tobytes(),
                        embedder=emb.name,
                        injection_score=score,
                    )
                )
            s.flush()
            if not self.c.db.is_sqlite:  # pragma: no cover - postgres profile
                for ch in s.scalars(select(Chunk).where(Chunk.document_id == d.id)).all():
                    vec = np.frombuffer(ch.embedding, dtype=np.float32)
                    s.execute(
                        text("INSERT INTO chunk_vectors(chunk_id, embedding) VALUES (:i, :v)"),
                        {"i": ch.id, "v": "[" + ",".join(f"{x:.6f}" for x in vec) + "]"},
                    )
            doc_id = d.id
        with self._lock:
            self._corpus_version += 1
            self._dense_cache.clear()
        self.c.audit.append(
            principal.id,
            "rag.document_ingested",
            "document",
            f"{meta['doc_key']}@{meta['version']}",
            {
                "document_id": doc_id,
                "chunks": len(chunks),
                "classification": meta["classification"],
                "department": meta["department"],
                "superseded": superseded,
            },
        )
        return {
            "document_id": doc_id,
            "doc_key": meta["doc_key"],
            "version": meta["version"],
            "chunks": len(chunks),
            "superseded": superseded,
            "classification": meta["classification"],
            "department": meta["department"],
        }

    def list_documents(self, principal: Principal, include_all: bool = False) -> list[dict[str, Any]]:
        with self.c.db.session() as s:
            docs = s.scalars(select(Document).order_by(Document.doc_key, Document.version.desc())).all()
            counts = dict(s.execute(select(Chunk.document_id, func.count()).group_by(Chunk.document_id)).all())
        out = []
        for d in docs:
            visible = self._authorized(d, principal)
            if not visible and not include_all:
                continue
            out.append(
                {
                    "id": d.id,
                    "doc_key": d.doc_key,
                    "version": d.version,
                    "title": d.title,
                    "department": d.department,
                    "classification": d.classification,
                    "allowed_roles": d.allowed_roles,
                    "status": d.status,
                    "effective_date": d.effective_date,
                    "superseded_by": d.superseded_by,
                    "chunks": counts.get(d.id, 0),
                    "created_by": d.created_by,
                    "authorized_for_you": visible,
                    "created_at": d.created_at.isoformat(),
                }
            )
        return out

    @staticmethod
    def _authorized(d: Any, p: Principal) -> bool:
        return (
            d.classification_level <= p.clearance
            and d.department in ("all", p.department)
            and (not d.allowed_roles or p.role in d.allowed_roles)
        )

    # ------------------------------------------------------------------ retrieval
    def _acl_sql(self) -> str:
        # Substring search on the ",role," token list: instr() on SQLite, strpos() on PostgreSQL.
        contains = "instr" if self.c.db.is_sqlite else "strpos"
        return (
            "d.status = 'active' AND d.classification_level <= :clearance "
            "AND (d.department = 'all' OR d.department = :dept) "
            f"AND (d.allowed_roles_csv = '' OR {contains}(d.allowed_roles_csv, :role_tok) > 0)"
        )

    def _acl_params(self, p: Principal) -> dict[str, Any]:
        return {"clearance": p.clearance, "dept": p.department, "role_tok": f",{p.role},"}

    def _bm25(self, query: str, p: Principal, k: int) -> list[tuple[int, float]]:
        q = fts_query(query)
        if not q:
            return []
        with self.c.db.engine.connect() as conn:
            if self.c.db.is_sqlite:
                rows = conn.execute(
                    text(
                        "SELECT c.id, bm25(chunks_fts) AS score FROM chunks_fts "
                        "JOIN chunks c ON c.id = chunks_fts.rowid JOIN documents d ON d.id = c.document_id "
                        # bandit B608: static ACL SQL fragment; every value is a bound parameter
                        f"WHERE chunks_fts MATCH :q AND {self._acl_sql()} ORDER BY score LIMIT :k"  # nosec B608
                    ),
                    {"q": q, "k": k, **self._acl_params(p)},
                ).all()
                return [(int(r[0]), -float(r[1])) for r in rows]
            acl = self._acl_sql()
            tsq = " | ".join(t.strip('"') for t in q.split(" OR "))
            rows = conn.execute(
                text(  # pragma: no cover
                    "SELECT c.id, ts_rank_cd(to_tsvector('english', c.text), to_tsquery('english', :q)) AS score "
                    "FROM chunks c JOIN documents d ON d.id = c.document_id "
                    # bandit B608: static ACL SQL fragment; every value is a bound parameter
                    f"WHERE to_tsvector('english', c.text) @@ to_tsquery('english', :q) AND {acl} "  # nosec B608
                    "ORDER BY score DESC LIMIT :k"
                ),
                {"q": tsq, "k": k, **self._acl_params(p)},
            ).all()
            return [(int(r[0]), float(r[1])) for r in rows]  # pragma: no cover

    def _dense(self, query: str, p: Principal, k: int) -> list[tuple[int, float]]:
        qv = self.c.embedder.embed(query)
        if not self.c.db.is_sqlite:  # pragma: no cover - postgres/pgvector profile
            acl = self._acl_sql()
            with self.c.db.engine.connect() as conn:
                rows = conn.execute(
                    text(
                        "SELECT v.chunk_id, 1 - (v.embedding <=> CAST(:qv AS vector)) AS sim FROM chunk_vectors v "
                        # bandit B608: static ACL SQL fragment; every value is a bound parameter
                        f"JOIN chunks c ON c.id = v.chunk_id JOIN documents d ON d.id = c.document_id WHERE {acl} "  # nosec B608
                        "ORDER BY v.embedding <=> CAST(:qv AS vector) LIMIT :k"
                    ),
                    {"qv": "[" + ",".join(f"{x:.6f}" for x in qv) + "]", "k": k, **self._acl_params(p)},
                ).all()
            return [(int(r[0]), float(r[1])) for r in rows]
        key = (self._corpus_version, p.clearance, p.department, p.role)
        cached = self._dense_cache.get(key)
        if cached is None:
            with self.c.db.engine.connect() as conn:
                rows = conn.execute(
                    text(
                        "SELECT c.id, c.embedding FROM chunks c JOIN documents d ON d.id = c.document_id "
                        # bandit B608: static ACL SQL fragment; every value is a bound parameter
                        f"WHERE {self._acl_sql()}"  # nosec B608
                    ),
                    self._acl_params(p),
                ).all()
            ids = [int(r[0]) for r in rows]
            mat = (
                np.vstack([np.frombuffer(r[1], dtype=np.float32) for r in rows])
                if rows
                else np.zeros((0, self.c.embedder.dim), dtype=np.float32)
            )
            cached = (mat, ids)
            with self._lock:
                self._dense_cache[key] = cached
        mat, ids = cached
        if not ids:
            return []
        sims = mat @ qv
        top = np.argsort(-sims)[:k]
        return [(ids[i], float(sims[i])) for i in top if sims[i] > 0]

    def authorized_document_count(self, p: Principal) -> int:
        with self.c.db.engine.connect() as conn:
            return int(
                conn.execute(
                    # bandit B608: static ACL SQL fragment; every value is a bound parameter
                    text(f"SELECT count(*) FROM documents d WHERE {self._acl_sql()}"),  # nosec B608
                    self._acl_params(p),
                ).scalar()
                or 0
            )

    def retrieve(self, query: str, principal: Principal, top_k: int = 5) -> dict[str, Any]:
        timings: dict[str, float] = {}
        t = time.perf_counter()
        bm = self._bm25(query, principal, k=20)
        timings["bm25_ms"] = (time.perf_counter() - t) * 1000
        t = time.perf_counter()
        dn = self._dense(query, principal, k=20)
        timings["dense_ms"] = (time.perf_counter() - t) * 1000
        t = time.perf_counter()
        fused: dict[int, dict[str, Any]] = {}
        for rank, (cid, score) in enumerate(bm, 1):
            fused.setdefault(cid, {"chunk_id": cid, "rrf": 0.0})
            fused[cid].update(bm25_rank=rank, bm25_score=round(score, 4))
            fused[cid]["rrf"] += 1.0 / (RRF_K + rank)
        for rank, (cid, score) in enumerate(dn, 1):
            fused.setdefault(cid, {"chunk_id": cid, "rrf": 0.0})
            fused[cid].update(dense_rank=rank, dense_score=round(score, 4))
            fused[cid]["rrf"] += 1.0 / (RRF_K + rank)
        ranked = sorted(fused.values(), key=lambda x: -x["rrf"])[: max(top_k * 2, 8)]
        timings["fusion_ms"] = (time.perf_counter() - t) * 1000
        if ranked:
            with self.c.db.session() as s:
                rows = s.execute(
                    select(Chunk, Document)
                    .join(Document, Document.id == Chunk.document_id)
                    .where(Chunk.id.in_([r["chunk_id"] for r in ranked]))
                ).all()
            by_id = {ch.id: (ch, d) for ch, d in rows}
            for r in ranked:
                ch, d = by_id[r["chunk_id"]]
                r.update(
                    text=ch.text,
                    heading=ch.heading,
                    document_id=d.id,
                    doc_key=d.doc_key,
                    version=d.version,
                    title=d.title,
                    classification=d.classification,
                    department=d.department,
                    injection_score=ch.injection_score,
                    rrf=round(r["rrf"], 6),
                )
        return {"candidates": ranked, "timings_ms": {k: round(v, 3) for k, v in timings.items()}}

    # ------------------------------------------------------------------ answering
    def query(
        self,
        query: str,
        principal: Principal,
        top_k: int | None = None,
        prompt_override: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        top_k = top_k or self.c.settings.rag_top_k
        bridged = bridge(query)
        search_query = bridged[0] if bridged else query  # retrieval only; the ACL predicate applies either way
        ret = self.retrieve(search_query, principal, top_k)
        cands = ret["candidates"]
        threshold_pi = float(self.c.tool_policy()[1].get("prompt_injection_threshold", 0.7))
        excluded = [
            {
                "chunk_id": c["chunk_id"],
                "doc_key": c["doc_key"],
                "reason": "suspected_prompt_injection",
                "injection_score": c["injection_score"],
            }
            for c in cands
            if c["injection_score"] >= threshold_pi
        ]
        context = [c for c in cands if c["injection_score"] < threshold_pi][:top_k]
        qtok = set(tokenize(search_query))
        confidence = 0.0
        if context and qtok:
            top = context[0]
            ctoks = set(tokenize(top["text"] + " " + top["heading"] + " " + top["title"]))
            coverage = len(qtok & ctoks) / len(qtok)
            best_dense = max((c.get("dense_score", 0.0) for c in context[:3]), default=0.0)
            confidence = round(0.6 * coverage + 0.4 * min(1.0, best_dense / 0.5), 4)
        prompt = prompt_override if prompt_override is not None else self.c.prompt("rag_answer")[1]
        threshold = float(prompt.get("confidence_threshold", self.c.settings.rag_confidence_threshold))
        sources = [
            {
                "marker": f"S{i + 1}",
                "chunk_id": c["chunk_id"],
                "document_id": c["document_id"],
                "doc_key": c["doc_key"],
                "version": c["version"],
                "title": c["title"],
                "heading": c["heading"],
                "classification": c["classification"],
                "text": c["text"],
            }
            for i, c in enumerate(context)
        ]
        result: dict[str, Any] = {
            "query": query,
            "principal": {
                "id": principal.id,
                "role": principal.role,
                "department": principal.department,
                "clearance": principal.clearance,
            },
            "authorized_documents": self.authorized_document_count(principal),
            "confidence": confidence,
            "confidence_threshold": threshold,
            "retrieval": [
                {k: v for k, v in c.items() if k != "text"} | {"snippet": c["text"][:220]} for c in cands
            ],
            "excluded_chunks": excluded,
            "embedder": self.c.embedder.name,
            "timings_ms": ret["timings_ms"],
            "query_bridge": bridged[1] if bridged else None,
        }
        if not context or confidence < threshold:
            result.update(
                status="INSUFFICIENT_EVIDENCE",
                answer=None,
                citations=[],
                verification={
                    "valid": True,
                    "reason": "confidence below threshold" if context else "no authorized evidence",
                },
            )
        else:
            answer = self._extractive_answer(search_query, sources, int(prompt.get("max_sentences", 3)))
            verification = verify_citations(answer, sources)
            if not verification["valid"] or not verification["cited_markers"]:
                result.update(status="INSUFFICIENT_EVIDENCE", answer=None, citations=[], verification=verification)
            else:
                cited = set(verification["cited_markers"])
                result.update(
                    status="ANSWERED",
                    answer=answer,
                    verification=verification,
                    citations=[
                        {k: v for k, v in s.items() if k != "text"} | {"snippet": s["text"][:240]}
                        for s in sources
                        if s["marker"] in cited
                    ],
                )
        result["timings_ms"]["total_ms"] = round((time.perf_counter() - t0) * 1000, 3)
        self.c.metrics.observe("rag.query", result["timings_ms"]["total_ms"])
        self.c.metrics.inc(f"rag.{result['status'].lower()}")
        if excluded and principal.visitor is None:  # public-demo visitors never write to the shared event log
            self.c.events.submit(
                source="rag",
                decision="SANITIZED",
                tool_name="rag.retrieve",
                reasons=[{"code": "INDIRECT_PROMPT_INJECTION", "detail": f"{len(excluded)} chunk(s) excluded"}],
                principal=principal.id,
            )
        return result

    @staticmethod
    def _extractive_answer(query: str, sources: list[dict[str, Any]], max_sentences: int) -> str:
        """Deterministic grounded answer: highest-overlap sentences, each cited. Used with the offline provider."""
        qtok = set(tokenize(query))
        scored: list[tuple[float, int, int, str]] = []
        for si, s in enumerate(sources):
            for idx, sent in enumerate(_SENT.split(re.sub(r"\s+", " ", s["text"]))):
                st = set(tokenize(sent))
                if len(sent) < 25 or not st:
                    continue
                overlap = len(qtok & st)
                if overlap == 0:
                    continue
                score = overlap / math.sqrt(len(st)) + (0.15 if si == 0 else 0) - idx * 0.01
                scored.append((score, si, idx, sent.strip()))
        scored.sort(key=lambda x: -x[0])
        chosen = sorted(scored[:max_sentences], key=lambda x: (x[1], x[2]))
        return " ".join(f"{sent.rstrip()} [{sources[si]['marker']}]" for _, si, _, sent in chosen)


def verify_citations(answer: str, sources: list[dict[str, Any]], min_overlap: float = 0.5) -> dict[str, Any]:
    by_marker = {s["marker"]: s for s in sources}
    invalid: list[str] = []
    unsupported: list[dict[str, Any]] = []
    cited: list[str] = []
    for sent in re.split(r"(?<=\])\s+|(?<=[.!?])\s+(?=[A-Z])", answer.strip()):
        if not sent.strip():
            continue
        markers = _MARK.findall(sent)
        claim = _MARK.sub("", sent).strip()
        if not markers:
            if len(claim) > 30:
                unsupported.append({"sentence": claim[:200], "reason": "no citation"})
            continue
        stoks = set(tokenize(claim))
        best = 0.0
        for m in markers:
            key = f"S{m}"
            if key not in by_marker:
                invalid.append(key)
                continue
            cited.append(key)
            src = set(tokenize(by_marker[key]["text"]))
            if stoks:
                best = max(best, len(stoks & src) / len(stoks))
        if stoks and best < min_overlap:
            unsupported.append({"sentence": claim[:200], "reason": f"overlap {best:.2f} < {min_overlap}"})
    return {
        "valid": not invalid and not unsupported,
        "invalid_markers": sorted(set(invalid)),
        "unsupported_sentences": unsupported,
        "cited_markers": sorted(set(cited)),
    }
