import { Bot, RefreshCw } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { RunView, type Run } from "../components/RunView";
import { Card, DecisionBadge, Empty, ErrorBox, LocalButton, Loading, PageHeader } from "../components/ui";
import { ago } from "../lib/format";
import { useApi } from "../lib/hooks";

interface RunRow { id: string; workflow: string; status: string; created_at: string; step_count: number; connector: string | null; replay_of: string | null }

export default function AgentMonitor() {
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "";
  const runId = params.get("run");
  const runs = useApi<RunRow[]>(`/api/runs?limit=60${status ? `&status=${status}` : ""}`, [status], 8000);
  const run = useApi<Run>(runId ? `/api/runs/${runId}` : null, [runId], 5000);
  const set = (k: string, v: string | null) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); setParams(p); };
  return (
    <>
      <PageHeader title="Agent runs" icon={<Bot size={18} />}
        subtitle="Live view of agent executions: the registered plan DAG, each tool call's policy verdict, approvals and errors." />
      <div className="grid gap-4 xl:grid-cols-[320px_1fr]">
        <Card title="Executions" actions={<button onClick={() => runs.reload()} aria-label="Refresh"><RefreshCw size={14} className="text-ink-3" /></button>} pad={false}>
          <div className="flex flex-wrap gap-1 border-b border-line p-3">
            {["", "completed", "awaiting_approval", "blocked", "escalated", "failed"].map((s) => (
              <LocalButton key={s} active={status === s} onClick={() => set("status", s || null)}>{s || "all"}</LocalButton>
            ))}
          </div>
          {runs.error && <div className="p-3"><ErrorBox error={runs.error} /></div>}
          {!runs.data ? <div className="p-3"><Loading /></div> : runs.data.length === 0 ? <Empty title="No executions" hint="Run a request with the Support agent." /> : (
            <ul className="max-h-[70vh] divide-y divide-line overflow-y-auto">
              {runs.data.map((r) => (
                <li key={r.id}>
                  <button onClick={() => set("run", r.id)} className={`w-full px-3 py-2.5 text-left hover:bg-surface-2 ${runId === r.id ? "bg-accent/5" : ""}`} data-testid="run-row">
                    <div className="flex items-center justify-between gap-2"><span className="font-mono text-xs">{r.id}</span><DecisionBadge value={r.status} /></div>
                    <div className="mt-0.5 text-[11px] text-ink-3">{r.workflow}{r.connector ? ` · ${r.connector}` : ""} · {r.step_count} steps · {ago(r.created_at)}{r.replay_of ? " · replay" : ""}</div>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <div className="min-w-0">
          {!runId ? <Card><Empty title="Select an execution" hint="Its DAG, trace and verdicts appear here and refresh live." icon={<Bot size={18} />} /></Card>
            : run.error ? <ErrorBox error={run.error} /> : !run.data ? <Loading rows={6} /> : <RunView run={run.data} />}
        </div>
      </div>
    </>
  );
}
