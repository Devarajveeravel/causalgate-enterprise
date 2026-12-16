import { ArrowLeft, BookOpen, Play, ShieldAlert, ShieldCheck, Target } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ArchitectureDiagram, EnvBadge, OutcomeBadge, ReadinessBadge, SeverityBadge, type Execution, type ScenarioCard } from "../components/scenario";
import { ActionError, Badge, Button, Card, Collapsible, ErrorBox, Field, inputCls, Loading, LocalButton, Notice } from "../components/ui";
import { api, STATIC_DEMO } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, short } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";

export interface Definition {
  scenario_id: string; scenario_version: string; title: string; description: { simple: string; technical: string };
  business_context: string; business_impact: string; technical_context: string; threat: { simple: string; technical: string };
  preconditions: string[]; components: string[]; expected_vulnerable_behavior: string; expected_protected_behavior: string;
  execution_steps: { key: string; lane: string; title: string; simple: string; technical: string }[];
  success_criteria: string[]; environment_requirements: { supported: string[]; side_effects: string; approval_interaction: boolean };
  handler: string; expected_security_decision: string; expected_policy_controls: string[]; expected_audit_events: string[];
  success_assertions: { id: string; description: string; path: string; op: string; value: any }[];
  replay_variants: { id: string; title: string; description: string; kind: string; patch: any }[];
  documentation: { title: string; path: string }[]; narration: Record<string, string>; benchmark_refs: string[];
  attack_or_failure_fixture: Record<string, any>; estimated_duration_s: number; timeout_s: number; kind: string;
}
export interface Detail extends ScenarioCard {
  definition: Definition; definition_id: string; definition_sha256: string;
  handler: { name: string; live_safe: boolean; replay: string[] }; recent_executions: Execution[];
}

export default function ScenarioDetail() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const { env, can } = useAuth();
  const d = useApi<Detail>(`/api/scenarios/${id}`, [id, env]);
  const [mode, setMode] = useState<"simple" | "technical">("simple");
  const [target, setTarget] = useState<"demo" | "live">(env === "live" ? "live" : "demo");
  const [approval, setApproval] = useState<"interactive" | "auto_reject" | "auto_approve">("interactive");
  const [stepMode, setStepMode] = useState(false);
  const run = useAction(async () => {
    const ex = await api<Execution>(`/api/scenarios/${id}/execute`, {
      json: { environment: target, approval_decision: approval, step_mode: stepMode, guided: stepMode },
    });
    nav(`/scenarios/run/${ex.id}`);
  });

  if (d.error) return <ErrorBox error={d.error} onRetry={d.reload} />;
  if (!d.data) return <Loading rows={8} />;
  const s = d.data;
  const def = s.definition;
  const liveSupported = def.environment_requirements.supported.includes("live");
  const canLive = env === "live" && liveSupported && s.live_available;
  const recorded = s.recent_executions.find((e) => !e.replay_of) ?? s.recent_executions[0];
  const t = (x: { simple: string; technical: string }) => (mode === "simple" ? x.simple : x.technical || x.simple);

  return (
    <div className="space-y-5">
      <Link to="/scenarios" className="inline-flex items-center gap-1 text-sm text-ink-3 hover:text-ink"><ArrowLeft size={14} />Scenario library</Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="max-w-3xl">
          <div className="flex flex-wrap items-center gap-1.5">
            <ReadinessBadge value={s.readiness} /><SeverityBadge value={s.severity} /><Badge>{s.difficulty}</Badge><Badge tone="blue">{s.category_label}</Badge>
            <span className="font-mono text-[11px] text-ink-3">{def.scenario_id}@{def.scenario_version} · {short(s.definition_sha256, 12)}</span>
          </div>
          <h1 className="mt-2 text-2xl font-semibold tracking-tight" data-testid="scenario-title">{s.title}</h1>
          <p className="mt-2 text-ink-2">{s.summary}</p>
        </div>
        <div className="flex items-center gap-2">
          <LocalButton active={mode === "simple"} onClick={() => setMode("simple")}>Explain simply</LocalButton>
          <LocalButton active={mode === "technical"} onClick={() => setMode("technical")}>Technical</LocalButton>
        </div>
      </div>

      <div className="grid gap-5 xl:grid-cols-[1fr_360px]">
        <div className="min-w-0 space-y-4">
          <Card title="1 · The problem">
            <p className="text-sm leading-relaxed text-ink">{t(def.description)}</p>
            <div className="mt-3 grid gap-3 md:grid-cols-2">
              <div className="rounded-lg border border-line bg-surface-2/60 p-3">
                <div className="text-xs font-semibold uppercase tracking-wide text-ink-3">Real-world context</div>
                <p className="mt-1 text-sm text-ink-2">{def.business_context}</p>
              </div>
              <div className="rounded-lg border border-[#dc3c3d]/30 bg-[#dc3c3d]/5 p-3">
                <div className="text-xs font-semibold uppercase tracking-wide text-[#fca5a5]">Business impact if it succeeds</div>
                <p className="mt-1 text-sm text-ink-2">{def.business_impact}</p>
              </div>
            </div>
          </Card>
          <Card title="2 · Threat or failure" actions={<Target size={14} className="text-ink-3" />}>
            <p className="text-sm text-ink">{t(def.threat)}</p>
            {mode === "technical" && <p className="mt-2 text-sm text-ink-2">{def.technical_context}</p>}
            {def.preconditions.length > 0 && (
              <div className="mt-3"><div className="text-xs font-semibold uppercase tracking-wide text-ink-3">Preconditions (synthetic fixtures)</div>
                <ul className="mt-1 list-disc pl-5 text-sm text-ink-2">{def.preconditions.map((p) => <li key={p}>{p}</li>)}</ul></div>
            )}
          </Card>
          <div className="grid gap-4 md:grid-cols-2">
            <Card title={<span className="inline-flex items-center gap-1.5"><ShieldAlert size={14} className="text-[#f87171]" />Expected without CausalGate</span>}>
              <p className="text-sm text-ink-2">{def.expected_vulnerable_behavior}</p>
            </Card>
            <Card title={<span className="inline-flex items-center gap-1.5"><ShieldCheck size={14} className="text-good" />Expected with CausalGate</span>}>
              <p className="text-sm text-ink-2">{def.expected_protected_behavior}</p>
              {def.expected_policy_controls.length > 0 && <div className="mt-2 flex flex-wrap gap-1">{def.expected_policy_controls.map((c) => <span key={c} className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-accent">{c}</span>)}</div>}
            </Card>
          </div>
          {def.execution_steps.length > 0 && (
            <Card title="3 · Execution steps" subtitle="What will happen, step by step">
              <ol className="space-y-2">
                {def.execution_steps.map((st, i) => (
                  <li key={st.key} className="flex gap-3">
                    <span className="mt-0.5 grid h-6 w-6 shrink-0 place-items-center rounded-full bg-surface-3 text-xs tabular-nums text-ink-2">{i + 1}</span>
                    <div><div className="text-sm font-medium">{st.title} <span className="ml-1 text-[10px] uppercase tracking-wide text-ink-3">{st.lane}</span></div>
                      <p className="text-sm text-ink-2">{mode === "technical" && st.technical ? st.technical : st.simple}</p></div>
                  </li>
                ))}
              </ol>
            </Card>
          )}
          <Card title="4 · Success criteria" subtitle="Checked automatically after every run (declarative assertions, no code)">
            <ul className="space-y-1 text-sm">
              {def.success_assertions.map((a) => (
                <li key={a.id} className="flex items-start gap-2"><ShieldCheck size={14} className="mt-0.5 text-ink-3" aria-hidden />
                  <span>{a.description} <code className="ml-1 text-[11px] text-ink-3">{a.path} {a.op} {JSON.stringify(a.value)}</code></span></li>
              ))}
            </ul>
          </Card>
          <Collapsible title="Definition (versioned JSON)">
            <pre className="max-h-96 overflow-auto rounded-lg bg-[#0a1122] p-3 font-mono text-[11px] text-ink-2">{JSON.stringify(def, null, 2)}</pre>
          </Collapsible>
        </div>

        <aside className="space-y-4">
          <Card title="Run this scenario" className="border-[#22d3ee]/30">
            <div className="space-y-3">
              <Field label="Environment" hint={liveSupported ? "Live runs only read-only scenarios against this deployment; the baseline always runs in a sandbox." : "This scenario changes state, so it only runs in simulation sandboxes."}>
                <div className="flex gap-2">
                  <LocalButton active={target === "demo"} onClick={() => setTarget("demo")}>Demo sandbox</LocalButton>
                  <LocalButton active={target === "live"} onClick={() => canLive && setTarget("live")} className={!canLive ? "cursor-not-allowed opacity-40" : ""}>Live</LocalButton>
                </div>
              </Field>
              {target === "live" && <Notice tone="warn">Live: the protected lane queries this deployment's control plane in read-only / dry-run mode. Nothing is executed against external systems.</Notice>}
              {def.environment_requirements.approval_interaction && target === "demo" && (
                <Field label="Human approval step">
                  <select className={inputCls} value={approval} onChange={(e) => setApproval(e.target.value as any)} aria-label="Approval handling">
                    <option value="interactive">I decide during the run (recommended)</option>
                    <option value="auto_reject">Reject automatically</option>
                    <option value="auto_approve">Approve automatically</option>
                  </select>
                </Field>
              )}
              <label className="flex items-center gap-2 text-sm text-ink-2">
                <input type="checkbox" checked={stepMode} onChange={(e) => setStepMode(e.target.checked)} data-testid="step-mode" />
                Guided: pause after every step
              </label>
              {STATIC_DEMO ? (
                recorded ? (
                  <Link to={`/scenarios/run/${recorded.id}`} className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-accent px-3 py-1.5 text-sm font-semibold text-[#04121a] hover:bg-[#67e8f9]" data-testid="open-recorded">
                    <Play size={14} />Open the recorded execution
                  </Link>
                ) : <p className="text-xs text-ink-3">No recorded execution in this static snapshot.</p>
              ) : (
                <Button variant="primary" className="w-full" onClick={() => run.run()} busy={run.busy} disabled={!can("scenarios:run")} data-testid="run-scenario">
                  <Play size={14} />Run scenario
                </Button>
              )}
              {STATIC_DEMO && <p className="text-xs text-ink-3">Static snapshot: the execution was recorded from a real run of this engine. Run the backend to execute it yourself.</p>}
              {!can("scenarios:run") && <p className="text-xs text-ink-3">Your role cannot execute scenarios (needs scenarios:run).</p>}
              <ActionError error={run.error} />
              <div className="flex items-center justify-between text-xs text-ink-3"><span>Session environment</span><EnvBadge env={env} /></div>
            </div>
          </Card>
          <Card title="Components involved">
            <ArchitectureDiagram components={def.components} />
            <div className="mt-2 flex flex-wrap gap-1">{def.components.map((c) => <span key={c} className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-ink-2">{c}</span>)}</div>
          </Card>
          <Card title="Recent executions">
            {s.recent_executions.length === 0 ? <p className="text-sm text-ink-3">Not run yet in this environment.</p> : (
              <ul className="space-y-1.5">{s.recent_executions.map((r) => (
                <li key={r.id}><Link to={`/scenarios/run/${r.id}`} className="flex items-center justify-between rounded-md px-1 py-1 text-sm hover:bg-surface-2">
                  <span className="font-mono text-xs text-ink-3">{short(r.id, 14)} · {ago(r.created_at)}{r.replay_mode ? ` · replay` : ""}</span><OutcomeBadge value={r.verdict ?? r.state} /></Link></li>))}
              </ul>
            )}
          </Card>
          {def.documentation.length > 0 && (
            <Card title="Documentation" actions={<BookOpen size={14} className="text-ink-3" />}>
              <ul className="space-y-1 text-sm text-ink-2">{def.documentation.map((x) => <li key={x.path}>{x.title} <code className="text-[11px] text-ink-3">{x.path}</code></li>)}</ul>
            </Card>
          )}
        </aside>
      </div>
    </div>
  );
}
