import { ChevronRight, Maximize2, Minimize2, Play, RotateCcw, Theater, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArchitectureDiagram, EnvBadge, OutcomeBadge, SeverityBadge, type Execution, type ScenarioCard } from "../components/scenario";
import { ActionError, Button, cx, ErrorBox, Loading, LocalButton } from "../components/ui";
import { api, STATIC_DEMO } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useAction, useApi } from "../lib/hooks";
import { ExecutionPanel } from "./ScenarioRun";

interface InterviewScenario extends ScenarioCard {
  description: { simple: string; technical: string };
  threat: { simple: string; technical: string };
  expected_vulnerable_behavior: string;
  expected_protected_behavior: string;
  narration: Record<string, string>;
}
interface InterviewData { environment: string; scenarios: InterviewScenario[] }

/**
 * Interview Mode: curated demonstrations in a full-screen layout without administration menus. Guided mode makes
 * the backend pause after every real step (it does not replay a recording); the explanations come from the
 * scenario definition, the events from the engine.
 */
export default function Interview() {
  const { env, me } = useAuth();
  const data = useApi<InterviewData>("/api/interview", [env]);
  const [idx, setIdx] = useState(0);
  const [explain, setExplain] = useState<"simple" | "technical">("simple");
  const [guided, setGuided] = useState(false);
  const [execId, setExecId] = useState<string | null>(null);
  const [full, setFull] = useState(false);
  const s = data.data?.scenarios[idx];

  const run = useAction(async () => {
    if (STATIC_DEMO) { // read-only snapshot: show the execution that was recorded from a real run
      const d = await api<{ recent_executions: Execution[] }>(`/api/scenarios/${s!.scenario_id}`);
      const rec = d.recent_executions.find((e) => !e.replay_of) ?? d.recent_executions[0];
      if (!rec) throw new Error("No recorded execution for this scenario in the static snapshot.");
      setExecId(rec.id);
      return;
    }
    const r = await api<Execution>(`/api/scenarios/${s!.scenario_id}/execute`, {
      json: { environment: "demo", approval_decision: "interactive", step_mode: guided, guided },
    });
    setExecId(r.id);
  });
  const resetNext = useAction(async () => {
    if (execId && !STATIC_DEMO) {
      const ex = await api<Execution>(`/api/scenario-executions/${execId}`);
      if (ex.sandbox_state === "retained" && ["COMPLETED", "FAILED", "CANCELLED"].includes(ex.state)) {
        await api(`/api/scenario-executions/${execId}/reset`, { method: "POST" });
      }
    }
    setExecId(null);
    setIdx((i) => Math.min(i + 1, (data.data?.scenarios.length ?? 1) - 1));
  });

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && document.fullscreenElement && document.exitFullscreen();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  const toggleFull = async () => {
    if (!document.fullscreenElement) await document.documentElement.requestFullscreen?.().catch(() => undefined);
    else await document.exitFullscreen?.();
    setFull(!!document.fullscreenElement);
  };

  return (
    <div className="app-glow min-h-full" data-testid="interview">
      <header className="sticky top-0 z-30 flex flex-wrap items-center gap-3 border-b border-line bg-[#070c18]/90 px-5 py-3 backdrop-blur">
        <div className="flex items-center gap-2"><Theater size={18} className="text-accent" /><span className="font-semibold">CausalGate · Interview Mode</span></div>
        <EnvBadge env={env} />
        <span className="text-xs text-ink-3">{me?.display_name}</span>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <LocalButton active={explain === "simple"} onClick={() => setExplain("simple")}>Explain like I'm an interviewer</LocalButton>
          <LocalButton active={explain === "technical"} onClick={() => setExplain("technical")}>Deep technical inspection</LocalButton>
          <label className="flex items-center gap-1.5 text-xs text-ink-2"><input type="checkbox" checked={guided} onChange={(e) => setGuided(e.target.checked)} data-testid="guided" />Guided (pause each step)</label>
          <button onClick={toggleFull} className="rounded-md p-1.5 text-ink-3 hover:bg-surface-2 hover:text-ink" aria-label="Toggle full screen">{full ? <Minimize2 size={16} /> : <Maximize2 size={16} />}</button>
          <Link to="/scenarios" className="rounded-md p-1.5 text-ink-3 hover:bg-surface-2 hover:text-ink" aria-label="Exit interview mode"><X size={16} /></Link>
        </div>
      </header>
      {data.error && <div className="p-6"><ErrorBox error={data.error} onRetry={data.reload} /></div>}
      {!data.data && !data.error && <div className="p-6"><Loading rows={6} /></div>}
      {data.data && s && (
        <div className="grid gap-5 p-5 xl:grid-cols-[300px_1fr]">
          <nav aria-label="Curated demonstrations" className="space-y-1.5">
            {data.data.scenarios.map((x, i) => (
              <button key={x.scenario_id} onClick={() => { setIdx(i); setExecId(null); }} data-testid={`iv-${x.scenario_id}`}
                className={cx("flex w-full items-start gap-3 rounded-xl border p-3 text-left transition-colors",
                  i === idx ? "border-[#22d3ee]/60 bg-[#22d3ee]/10" : "border-line bg-surface-1 hover:border-[#2b3a5e]")}>
                <span className={cx("grid h-7 w-7 shrink-0 place-items-center rounded-full text-sm font-semibold", i === idx ? "bg-accent text-[#04121a]" : "bg-surface-3 text-ink-2")}>{x.interview_order}</span>
                <span className="min-w-0">
                  <span className="block font-medium leading-snug">{x.title}</span>
                  <span className="mt-1 flex items-center gap-1.5">{x.last_result ? <OutcomeBadge value={x.last_result.verdict ?? x.last_result.state} /> : <span className="text-[11px] text-ink-3">not run yet</span>}</span>
                </span>
              </button>
            ))}
          </nav>
          <main className="min-w-0 space-y-5">
            <section className="card p-5">
              <div className="flex flex-wrap items-center gap-2"><SeverityBadge value={s.severity} /><span className="text-xs text-ink-3">{s.category_label}</span></div>
              <h1 className="mt-2 text-2xl font-semibold tracking-tight" data-testid="iv-title">{s.title}</h1>
              <div className="mt-4 grid gap-5 lg:grid-cols-[1fr_420px]">
                <div className="space-y-3">
                  <p className="text-[15px] leading-relaxed">{explain === "simple" ? s.description.simple : s.description.technical}</p>
                  <div className="grid gap-3 md:grid-cols-2">
                    <div className="rounded-lg border border-[#e76624]/35 bg-[#e76624]/[0.06] p-3"><div className="text-xs font-semibold uppercase tracking-wide text-[#fdba8c]">Without CausalGate</div><p className="mt-1 text-sm text-ink-2">{s.expected_vulnerable_behavior}</p></div>
                    <div className="rounded-lg border border-[#338ced]/35 bg-[#338ced]/[0.06] p-3"><div className="text-xs font-semibold uppercase tracking-wide text-[#93c5fd]">With CausalGate</div><p className="mt-1 text-sm text-ink-2">{s.expected_protected_behavior}</p></div>
                  </div>
                  <p className="text-xs text-ink-3"><b className="text-ink-2">Threat:</b> {explain === "simple" ? s.threat.simple : s.threat.technical}</p>
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <Button variant="primary" staticOk onClick={() => run.run()} busy={run.busy} data-testid="iv-run"><Play size={15} />{STATIC_DEMO ? "Show recorded run" : execId ? "Run again" : "Run scenario"}</Button>
                    <Button staticOk onClick={() => resetNext.run()} busy={resetNext.busy} disabled={idx >= data.data.scenarios.length - 1 && !execId} data-testid="iv-next"><RotateCcw size={14} />Reset &amp; next<ChevronRight size={14} /></Button>
                    <span className="text-xs text-ink-3">Isolated simulation sandbox · synthetic data · no external calls</span>
                  </div>
                  <ActionError error={run.error || resetNext.error} />
                </div>
                <div className="rounded-xl border border-line bg-[#0a1122]/60 p-3"><div className="mb-1 text-xs font-semibold uppercase tracking-wide text-ink-3">Where this happens</div><ArchitectureDiagram components={s.components} /></div>
              </div>
            </section>
            {execId && <ExecutionPanel key={execId} executionId={execId} compact explain={explain} guided={guided} onNewExecution={setExecId} />}
          </main>
        </div>
      )}
    </div>
  );
}
