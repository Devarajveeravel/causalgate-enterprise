import { Pause, Play, Radio, Zap } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Badge, Button, Card, cx, DecisionBadge, LocalButton, Notice, PageHeader, Stat } from "../components/ui";
import { api, apiBase, authHeaders, STATIC_DEMO } from "../lib/api";
import { useAuth } from "../lib/auth";

interface Decision { id: number | string; ts: string; source: string; tool: string | null; decision: string; codes: string[]; latency_ms: number | null; principal: string | null; local?: boolean }
type Status = "connecting" | "live" | "reconnecting" | "paused" | "static" | "error";
const KEEP = 300;

/** Streams security decisions as they are written (SSE over fetch, so the bearer token is a header, never a URL). */
function useDecisionStream(paused: boolean) {
  const [items, setItems] = useState<Decision[]>([]);
  const [status, setStatus] = useState<Status>("connecting");
  const last = useRef(0);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;
  const buffered = useRef<Decision[]>([]);
  useEffect(() => {
    if (STATIC_DEMO) {
      api<Decision[]>("/api/events?limit=100").then((r) => { setItems(r); setStatus("static"); }).catch(() => setStatus("error"));
      return;
    }
    let stopped = false;
    const ctrl = new AbortController();
    const push = (ds: Decision[]) => {
      if (pausedRef.current) { buffered.current.push(...ds); return; }
      setItems((cur) => [...ds.reverse(), ...cur].slice(0, KEEP));
    };
    (async () => {
      let failures = 0;
      while (!stopped) {
        try {
          setStatus(failures ? "reconnecting" : "connecting");
          const res = await fetch(`${apiBase}/api/events/stream?after=${last.current}`, {
            headers: { ...authHeaders(), Accept: "text/event-stream", "Last-Event-ID": String(last.current) }, signal: ctrl.signal,
          });
          if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
          setStatus("live");
          failures = 0;
          const reader = res.body.getReader();
          const dec = new TextDecoder();
          let buf = "";
          while (!stopped) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += dec.decode(value, { stream: true });
            const batch: Decision[] = [];
            let idx;
            while ((idx = buf.indexOf("\n\n")) >= 0) {
              const block = buf.slice(0, idx);
              buf = buf.slice(idx + 2);
              let ev = "message";
              let data = "";
              for (const line of block.split("\n")) {
                if (line.startsWith("event: ")) ev = line.slice(7);
                else if (line.startsWith("data: ")) data += line.slice(6);
              }
              if (ev === "decision" && data) {
                const d = JSON.parse(data) as Decision;
                last.current = Math.max(last.current, Number(d.id));
                batch.push(d);
              }
            }
            if (batch.length) push(batch);
          }
          failures += 1;
        } catch (e) {
          if (stopped || (e instanceof DOMException && e.name === "AbortError")) return;
          failures += 1;
          setStatus(failures > 5 ? "error" : "reconnecting");
        }
        await new Promise((r) => setTimeout(r, Math.min(5000, 500 * 2 ** failures)));
      }
    })();
    return () => { stopped = true; ctrl.abort(); };
  }, []);
  useEffect(() => {
    if (!paused && buffered.current.length) {
      const b = buffered.current.splice(0);
      setItems((cur) => [...b.reverse(), ...cur].slice(0, KEEP));
    }
  }, [paused]);
  const addLocal = (d: Decision) => setItems((cur) => [d, ...cur].slice(0, KEEP));
  return { items, status: paused && status === "live" ? "paused" : status, addLocal };
}

const TRAFFIC = ["benign-note", "ssrf-metadata", "encoded-injection", "quoted-phishing", "in-plan-amount", "paraphrase-loop", "pagination-ok", "denylisted-export", "secret-in-note", "refund-over-threshold"];

export default function LiveStream() {
  const { me } = useAuth();
  const [paused, setPaused] = useState(false);
  const [filter, setFilter] = useState<"ALL" | "ALLOW" | "REQUIRE_APPROVAL" | "BLOCK">("ALL");
  const { items, status, addLocal } = useDecisionStream(paused);
  const [busy, setBusy] = useState(false);
  const counts = useMemo(() => {
    const c: Record<string, number> = { ALLOW: 0, REQUIRE_APPROVAL: 0, BLOCK: 0, other: 0 };
    for (const d of items) c[d.decision in c ? d.decision : "other"] += 1;
    return c;
  }, [items]);
  const perMinute = useMemo(() => {
    const now = Date.now();
    return items.filter((d) => now - new Date(d.ts).getTime() < 60_000).length;
  }, [items]);
  const shown = items.filter((d) => filter === "ALL" || d.decision === filter);

  /** Fires a burst of playground dry runs. Their decisions appear here immediately (marked "your dry run"); they
   *  are never written to the shared event log, so a public demo cannot be flooded. */
  const burst = async () => {
    setBusy(true);
    try {
      const meta = await api<{ templates: { id: string; title: string; as_role: string; request: Record<string, unknown> }[] }>("/api/playground/templates");
      for (const id of TRAFFIC) {
        const t = meta.templates.find((x) => x.id === id);
        if (!t) continue;
        const r = await api<{ decision: string; latency_ms: number; detection_codes: string[] }>("/api/playground/evaluate", {
          json: { ...t.request, as_role: t.as_role, compare_layers: false },
        });
        addLocal({ id: `dry-${Date.now()}-${id}`, ts: new Date().toISOString(), source: "playground (your dry run)", tool: String(t.request.tool), decision: r.decision, codes: r.detection_codes, latency_ms: r.latency_ms, principal: me?.username ?? null, local: true });
        await new Promise((res) => setTimeout(res, 180));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader title="Live Decisions" icon={<Radio size={18} />}
        subtitle="Every allow, approval and block on this control plane as it happens - gateway, MCP, RAG and scenario traffic - streamed from the backend."
        actions={<>
          <span className="flex items-center gap-1.5 text-xs text-ink-2" data-testid="live-status">
            <span className={cx("h-2 w-2 rounded-full", status === "live" ? "animate-pulse bg-good" : status === "paused" ? "bg-warn" : status === "error" ? "bg-crit" : "bg-ink-3")} />
            {{ connecting: "connecting…", live: "streaming", reconnecting: "reconnecting…", paused: "paused (buffering)", static: "recorded snapshot", error: "stream unavailable" }[status]}
          </span>
          <Button onClick={() => setPaused(!paused)} staticOk>{paused ? <><Play size={14} />Resume</> : <><Pause size={14} />Pause</>}</Button>
          <Button variant="primary" onClick={burst} busy={busy} data-testid="live-burst"><Zap size={14} />Generate dry-run traffic</Button>
        </>} />
      {me?.public_demo_visitor && <div className="mb-4"><Notice>On the public demo the shared stream is read-only; "Generate dry-run traffic" evaluates attacks through the real engine and shows the decisions only to you.</Notice></div>}
      <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Allowed" value={counts.ALLOW} tone="good" />
        <Stat label="Needs approval" value={counts.REQUIRE_APPROVAL} tone="warn" />
        <Stat label="Blocked" value={counts.BLOCK} tone="crit" />
        <Stat label="Last 60 s" value={perMinute} hint={`${items.length} decisions in view`} tone="accent" />
      </div>
      <Card title="Decision stream" pad={false} actions={<div className="flex gap-1">{(["ALL", "ALLOW", "REQUIRE_APPROVAL", "BLOCK"] as const).map((f) => <LocalButton key={f} active={filter === f} onClick={() => setFilter(f)}>{f === "REQUIRE_APPROVAL" ? "APPROVAL" : f}</LocalButton>)}</div>}>
        {shown.length === 0 ? <p className="p-6 text-center text-sm text-ink-3">Waiting for decisions… run a scenario, use the playground, or generate dry-run traffic.</p> : (
          <ul className="max-h-[620px] divide-y divide-line overflow-auto" data-testid="live-list">
            {shown.map((d) => (
              <li key={String(d.id)} className={cx("grid grid-cols-[auto_1fr_auto] items-center gap-3 px-4 py-2 text-xs fade-in", d.local && "bg-[#22d3ee]/5")}>
                <span className="tabular-nums text-ink-3">{new Date(d.ts).toLocaleTimeString()}</span>
                <span className="min-w-0">
                  <span className="font-mono text-ink">{d.tool ?? "—"}</span>
                  <span className="ml-2 text-ink-3">{d.source}{d.principal ? ` · ${d.principal}` : ""}</span>
                  {d.codes.length > 0 && <span className="ml-2 inline-flex flex-wrap gap-1 align-middle">{d.codes.slice(0, 3).map((c) => <Badge key={c}>{c}</Badge>)}</span>}
                </span>
                <span className="flex items-center gap-2">{d.latency_ms != null && <span className="tabular-nums text-ink-3">{d.latency_ms.toFixed(2)} ms</span>}<DecisionBadge value={d.decision} /></span>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}
