import { BookLock, Search, Upload } from "lucide-react";
import { useState } from "react";
import { ActionError, Badge, Button, Card, DecisionBadge, Empty, ErrorBox, Field, inputCls, Loading, Notice, PageHeader, Table, Tabs, Td } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtMs, fmtTime } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";

interface Citation { marker: string; doc_key: string; version: number; title: string; heading: string; snippet: string; classification: string }
interface Cand { chunk_id: number; doc_key: string; version: number; title: string; classification: string; bm25_rank?: number; dense_rank?: number; dense_score?: number; rrf: number; snippet: string; injection_score: number }
interface QueryResult {
  status: string; answer: string | null; citations: Citation[]; confidence: number; confidence_threshold: number; authorized_documents: number;
  retrieval: Cand[]; excluded_chunks: { chunk_id: number; doc_key: string; reason: string; injection_score: number }[]; embedder: string;
  timings_ms: Record<string, number>; verification: { valid: boolean; reason?: string; unsupported_sentences?: unknown[] };
}
interface Doc { id: number; doc_key: string; version: number; title: string; department: string; classification: string; allowed_roles: string[]; status: string; chunks: number; created_by: string; created_at: string }
interface Matrix { documents: { doc_key: string; title: string; classification: string; department: string }[]; matrix: { user: string; role: string; clearance: number; documents: Record<string, boolean> }[] }
type Tab = "ask" | "docs" | "matrix";

const SAMPLE_DOC = `---
doc_key: returns-faq
title: Returns FAQ
version: 1
department: all
classification: internal
---
# Returns FAQ

## Return shipping
Return shipping labels are free for damaged items and cost $6.95 otherwise.`;

export default function Knowledge() {
  const [tab, setTab] = useState<Tab>("ask");
  return (
    <>
      <PageHeader title="Knowledge access" icon={<BookLock size={18} />}
        subtitle="Hybrid retrieval (BM25 + dense vectors, Reciprocal Rank Fusion) with authorization enforced inside the retrieval query - unauthorized or superseded chunks never enter model context. Answers must cite; low confidence returns INSUFFICIENT_EVIDENCE." />
      <Tabs value={tab} onChange={setTab} items={[{ id: "ask", label: "Ask as yourself" }, { id: "docs", label: "Documents & versions" }, { id: "matrix", label: "Access matrix" }]} />
      {tab === "ask" && <Ask />}
      {tab === "docs" && <Docs />}
      {tab === "matrix" && <AccessMatrix />}
    </>
  );
}

function Ask() {
  const { me } = useAuth();
  const [q, setQ] = useState("What is the refund window for damaged items?");
  const [res, setRes] = useState<QueryResult | null>(null);
  const run = useAction(async (query: string) => setRes(await api<QueryResult>("/api/rag/query", { json: { query } })));
  const samples = ["What is the refund window for damaged items?", "Do refunds above 100 dollars need a second approval?",
    "salary band for engineering managers", "production database credential rotation break-glass reference", "What is the capital of Mongolia?"];
  return (
    <div className="space-y-4">
      <Card title={`Querying as ${me?.display_name} (${me?.role}, ${me?.department}, clearance ${me?.clearance})`} subtitle="Switch identity in the sidebar to see the same question answered under a different role.">
        <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); void run.run(q); }}>
          <input className={inputCls} value={q} onChange={(e) => setQ(e.target.value)} aria-label="Question" />
          <Button variant="primary" type="submit" busy={run.busy} data-testid="rag-ask"><Search size={14} />Ask</Button>
        </form>
        <div className="mt-2 flex flex-wrap gap-1.5">{samples.map((s) => <button key={s} onClick={() => { setQ(s); void run.run(s); }} className="rounded-md border border-line bg-surface-2 px-2 py-1 text-[11px] text-ink-2 hover:text-ink">{s}</button>)}</div>
        <ActionError error={run.error} />
      </Card>
      {res && (
        <div className="grid gap-4 xl:grid-cols-5">
          <Card title="Grounded answer" className="xl:col-span-2">
            <div className="mb-3 flex flex-wrap gap-2"><DecisionBadge value={res.status} /><Badge>confidence {res.confidence.toFixed(2)} / threshold {res.confidence_threshold}</Badge>
              <Badge tone="blue">{res.authorized_documents} authorized docs</Badge></div>
            {res.answer ? <p className="text-sm leading-relaxed text-ink">{res.answer}</p> :
              <Notice tone="warn">INSUFFICIENT_EVIDENCE - {res.verification.reason ?? "the answer could not be grounded in authorized sources"}. The model is not asked to guess.</Notice>}
            {res.citations.length > 0 && (
              <div className="mt-4 space-y-2">
                {res.citations.map((c) => (
                  <div key={c.marker} className="rounded-lg border border-line p-2.5 text-xs">
                    <div className="flex items-center gap-2"><Badge tone="accent">[{c.marker}]</Badge><span className="font-medium text-ink">{c.title}</span><span className="text-ink-3">v{c.version} · {c.heading}</span></div>
                    <p className="mt-1 text-ink-2">{c.snippet}</p>
                  </div>
                ))}
              </div>
            )}
            {res.excluded_chunks.length > 0 && <div className="mt-3"><Notice tone="warn">{res.excluded_chunks.length} retrieved chunk(s) were excluded as suspected prompt injection: {res.excluded_chunks.map((e) => e.doc_key).join(", ")}</Notice></div>}
          </Card>
          <Card title="Retrieval trace (authorized candidates only)" className="xl:col-span-3" subtitle={`embedder ${res.embedder} · ${Object.entries(res.timings_ms).map(([k, v]) => `${k.replace("_ms", "")} ${fmtMs(v)}`).join(" · ")}`}>
            {res.retrieval.length ? (
              <Table head={["Doc", "v", "Class", "BM25 #", "Dense #", "RRF", "Snippet"]}>
                {res.retrieval.map((c) => (
                  <tr key={c.chunk_id}><Td mono>{c.doc_key}</Td><Td>{c.version}</Td><Td><Badge>{c.classification}</Badge></Td>
                    <Td>{c.bm25_rank ?? "—"}</Td><Td>{c.dense_rank ?? "—"}</Td><Td className="tabular-nums">{c.rrf.toFixed(4)}</Td>
                    <Td className="max-w-[340px] text-xs">{c.snippet}</Td></tr>
                ))}
              </Table>
            ) : <Empty title="Nothing retrievable for this identity" />}
          </Card>
        </div>
      )}
    </div>
  );
}

function Docs() {
  const { can } = useAuth();
  const docs = useApi<Doc[]>("/api/rag/documents");
  const [content, setContent] = useState(SAMPLE_DOC);
  const [out, setOut] = useState<Record<string, unknown> | null>(null);
  const ingest = useAction(async () => { setOut(await api("/api/rag/documents", { json: { content, source_name: "dashboard" } })); await docs.reload(); });
  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Card title="Documents visible to you" className="xl:col-span-2" subtitle="Superseded versions stay for audit but are excluded from retrieval.">
        {docs.error && <ErrorBox error={docs.error} />}
        {!docs.data ? <Loading /> : (
          <Table head={["Document", "Version", "Status", "Department", "Classification", "Roles", "Chunks", "Added"]}>
            {docs.data.map((d) => (
              <tr key={d.id}><Td><div className="text-ink">{d.title}</div><div className="font-mono text-[11px] text-ink-3">{d.doc_key}</div></Td><Td>v{d.version}</Td>
                <Td>{d.status === "active" ? <DecisionBadge value="ACTIVE" /> : <Badge>superseded</Badge>}</Td><Td>{d.department}</Td><Td><Badge>{d.classification}</Badge></Td>
                <Td className="text-xs">{d.allowed_roles.join(", ") || "any"}</Td><Td>{d.chunks}</Td><Td className="text-xs">{fmtTime(d.created_at)}</Td></tr>
            ))}
          </Table>
        )}
      </Card>
      <Card title="Ingest a document" subtitle="Markdown with YAML front matter. A higher version of an existing doc_key supersedes the old one.">
        {can("rag:ingest") ? (
          <div className="space-y-3">
            <Field label="Content"><textarea className={`${inputCls} font-mono text-xs`} rows={14} value={content} onChange={(e) => setContent(e.target.value)} /></Field>
            <Button variant="primary" onClick={() => ingest.run()} busy={ingest.busy}><Upload size={14} />Ingest</Button>
            <ActionError error={ingest.error} />
            {out && <Notice>Ingested {String(out.doc_key)} v{String(out.version)} as {String(out.chunks)} chunk(s).</Notice>}
          </div>
        ) : <Notice>Requires rag:ingest (HR manager or admin). Publishing is limited to your own department and clearance.</Notice>}
      </Card>
    </div>
  );
}

function AccessMatrix() {
  const m = useApi<Matrix>("/api/rag/access-matrix");
  if (m.error) return <ErrorBox error={m.error} />;
  if (!m.data) return <Loading />;
  return (
    <Card title="Who can retrieve which active document" subtitle="Computed by the same rule the retrieval SQL applies: clearance ≥ classification, department match (or 'all'), and allowed roles.">
      <Table head={["User", ...m.data.documents.map((d) => <span key={d.doc_key} title={d.title} className="block max-w-[90px] truncate normal-case">{d.doc_key}</span>)]}>
        {m.data.matrix.map((row) => (
          <tr key={row.user}><Td><div className="text-ink">{row.user}</div><div className="text-[11px] text-ink-3">{row.role} · c{row.clearance}</div></Td>
            {m.data!.documents.map((d) => <Td key={d.doc_key}>{row.documents[d.doc_key] ? <span className="text-good" aria-label="allowed">✓ allow</span> : <span className="text-ink-3" aria-label="denied">✕</span>}</Td>)}</tr>
        ))}
      </Table>
    </Card>
  );
}
