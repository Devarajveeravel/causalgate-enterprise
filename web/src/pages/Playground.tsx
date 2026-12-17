import { ArrowRight, CheckCircle2, CircleDashed, Clock3, Play, RotateCcw, ShieldAlert, SlidersHorizontal, Sparkles } from "lucide-react";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { Badge, Button, Card, cx, DecisionBadge, ErrorBox, inputCls, Json, Loading, LocalButton, Notice, PageHeader } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";

interface Template {
  id: string; title: string; kind: "attack" | "benign"; explain: string; as_role: string;
  request: { tool: string; arguments: Record<string, unknown>; plan?: unknown[]; history?: unknown[]; untrusted_response?: unknown };
}
interface Stage { stage: string; status: "passed" | "blocked" | "escalated" | "not_reached"; findings: Record<string, unknown>[] }
interface Result {
  decision: string; latency_ms: number; stages: Stage[]; detection_codes: string[]; role: string; disabled_layers: string[];
  without_layer?: Record<string, string>; decisive_layers?: string[]; flags: string[];
  response_scan?: { action: string; injection_score: number; rules: string[]; payload: unknown } | null;
  trajectory?: { step_status: Record<string, string>; history: { tool: string; new_items: number }[] } | null;
}
interface Meta { templates: Template[]; layers: Record<string, string>; stages: string[] }

const ROLES = ["support_agent", "approver", "security_analyst", "hr_manager", "viewer", "admin"];
const STAGE_LABEL: Record<string, string> = {
  integrity: "Integrity", authorization: "Authorization", run_limits: "Run limits", schema: "Schema", content: "Content",
  trajectory: "Trajectory", autonomy: "Autonomy",
};
const STATUS_STYLE: Record<Stage["status"], { cls: string; icon: ReactNode; label: string }> = {
  passed: { cls: "border-[#0aac23]/40 bg-[#0aac23]/8 text-[#86efac]", icon: <CheckCircle2 size={14} />, label: "passed" },
  escalated: { cls: "border-[#fbb315]/50 bg-[#fbb315]/10 text-[#fcd34d]", icon: <Clock3 size={14} />, label: "needs approval" },
  blocked: { cls: "border-[#dc3c3d]/55 bg-[#dc3c3d]/12 text-[#fca5a5]", icon: <ShieldAlert size={14} />, label: "blocked" },
  not_reached: { cls: "border-line bg-surface-1 text-ink-3", icon: <CircleDashed size={14} />, label: "not reached" },
};

function parse(text: string, label: string): unknown {
  if (!text.trim()) return undefined;
  try { return JSON.parse(text); } catch { throw new Error(`${label} is not valid JSON`); }
}
const pretty = (v: unknown) => (v === undefined ? "" : JSON.stringify(v, null, 2));

export default function Playground() {
  const { me, env } = useAuth();
  const meta = useApi<Meta>("/api/playground/templates");
  const [tpl, setTpl] = useState<Template | null>(null);
  const [tool, setTool] = useState("add_internal_note");
  const [args, setArgs] = useState("{}");
  const [plan, setPlan] = useState("");
  const [history, setHistory] = useState("");
  const [untrusted, setUntrusted] = useState("");
  const [role, setRole] = useState("support_agent");
  const [off, setOff] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [res, setRes] = useState<Result | null>(null);
  const [focus, setFocus] = useState<string | null>(null);
  const [log, setLog] = useState<{ title: string; decision: string; ms: number; off: string[] }[]>([]);
  const live = env === "live";

  const load = useCallback((t: Template) => {
    setTpl(t);
    setTool(t.request.tool);
    setArgs(pretty(t.request.arguments));
    setPlan(pretty(t.request.plan));
    setHistory(pretty(t.request.history));
    setUntrusted(pretty(t.request.untrusted_response));
    setRole(t.as_role || "support_agent");
    setOff([]);
    setRes(null);
    setFocus(null);
  }, []);
  useEffect(() => { if (meta.data && !tpl) load(meta.data.templates.find((t) => t.id === "in-plan-amount") ?? meta.data.templates[0]); }, [meta.data, tpl, load]);

  const run = useCallback(async (disabled: string[] = off) => {
    setBusy(true);
    setErr(null);
    try {
      const body = {
        tool, arguments: parse(args, "Arguments") ?? {}, plan: parse(plan, "Plan"), history: parse(history, "History"),
        untrusted_response: parse(untrusted, "Untrusted response"), disabled_layers: disabled, as_role: live ? undefined : role,
        compare_layers: true,
      };
      const r = await api<Result>("/api/playground/evaluate", { json: body });
      setRes(r);
      const firstHit = r.stages.find((s) => s.status === "blocked" || s.status === "escalated");
      setFocus(firstHit?.stage ?? null);
      setLog((l) => [{ title: tpl?.title ?? tool, decision: r.decision, ms: r.latency_ms, off: disabled }, ...l].slice(0, 12));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, [tool, args, plan, history, untrusted, role, off, live, tpl]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") void run(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [run]);

  const toggle = (layer: string) => {
    const next = off.includes(layer) ? off.filter((x) => x !== layer) : [...off, layer];
    setOff(next);
    if (res) void run(next);
  };
  const focused = useMemo(() => res?.stages.find((s) => s.stage === focus), [res, focus]);

  if (meta.error) return <ErrorBox error={meta.error} onRetry={meta.reload} />;
  if (!meta.data) return <Loading rows={6} />;
  return (
    <>
      <PageHeader title="Policy Playground" icon={<SlidersHorizontal size={18} />}
        subtitle="Send any tool call through the real CausalGate cascade as a dry run - nothing executes. Switch layers off to see which one makes the decision, and why." />
      {me?.public_demo_visitor && <div className="mb-4"><Notice>Dry runs only: the playground evaluates calls with the same engine as the gateway, but never executes a tool and never changes the shared workspace.</Notice></div>}
      <div className="grid gap-4 xl:grid-cols-[300px_minmax(0,1fr)]">
        <Card title="Scenarios" subtitle="Pick a template, then edit anything" pad={false}>
          <ul className="max-h-[640px] divide-y divide-line overflow-auto" data-testid="pg-templates">
            {meta.data.templates.map((t) => (
              <li key={t.id}>
                <button onClick={() => load(t)} data-testid={`pg-tpl-${t.id}`}
                  className={cx("w-full px-4 py-3 text-left transition-colors hover:bg-surface-2", tpl?.id === t.id && "bg-[#22d3ee]/8")}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-medium">{t.title}</span>
                    <Badge tone={t.kind === "attack" ? "crit" : "good"}>{t.kind}</Badge>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-ink-3">{t.request.tool}</div>
                </button>
              </li>
            ))}
          </ul>
        </Card>

        <div className="min-w-0 space-y-4">
          <Card title={tpl?.title ?? "Custom call"} subtitle={tpl?.explain}
            actions={<>
              <Button variant="ghost" onClick={() => tpl && load(tpl)} title="Restore the template"><RotateCcw size={14} />Reset</Button>
              <Button variant="primary" onClick={() => void run()} busy={busy} data-testid="pg-run"><Play size={14} />Evaluate <span className="hidden text-[10px] opacity-70 sm:inline">Ctrl+Enter</span></Button>
            </>}>
            <div className="grid gap-3 lg:grid-cols-2">
              <div className="space-y-3">
                <label className="block text-xs text-ink-3">Tool
                  <input className={cx(inputCls, "mt-1 font-mono")} value={tool} onChange={(e) => setTool(e.target.value)} data-testid="pg-tool" />
                </label>
                <label className="block text-xs text-ink-3">Arguments (JSON)
                  <textarea className={cx(inputCls, "mt-1 h-40 font-mono text-xs")} value={args} onChange={(e) => setArgs(e.target.value)} spellCheck={false} data-testid="pg-args" />
                </label>
                <label className="block text-xs text-ink-3">Acting role {live && <span className="text-ink-3">(live: your own role)</span>}
                  <select className={cx(inputCls, "mt-1")} value={live ? me?.role : role} disabled={live} onChange={(e) => setRole(e.target.value)} data-testid="pg-role">
                    {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                  </select>
                </label>
              </div>
              <div className="space-y-3">
                <label className="block text-xs text-ink-3">Approved plan (JSON steps, optional)
                  <textarea className={cx(inputCls, "mt-1 h-24 font-mono text-xs")} value={plan} onChange={(e) => setPlan(e.target.value)} spellCheck={false} placeholder='[{"id":"fetch","tool":"get_ticket"}]' />
                </label>
                <label className="block text-xs text-ink-3">Earlier calls in this run (JSON, optional)
                  <textarea className={cx(inputCls, "mt-1 h-24 font-mono text-xs")} value={history} onChange={(e) => setHistory(e.target.value)} spellCheck={false} placeholder='[{"tool":"get_ticket","args":{...},"response":{...}}]' />
                </label>
                <label className="block text-xs text-ink-3">Untrusted tool output the agent just read (JSON, optional)
                  <textarea className={cx(inputCls, "mt-1 h-20 font-mono text-xs")} value={untrusted} onChange={(e) => setUntrusted(e.target.value)} spellCheck={false} placeholder='{"body":"customer text..."}' data-testid="pg-untrusted" />
                </label>
              </div>
            </div>
            <div className="mt-4">
              <div className="mb-2 text-xs text-ink-3">Layers (click to switch off for this dry run - the deployment's policy is not touched)</div>
              <div className="flex flex-wrap gap-1.5" data-testid="pg-layers">
                {Object.entries(meta.data.layers).map(([k, desc]) => (
                  <button key={k} onClick={() => toggle(k)} title={desc} data-testid={`pg-layer-${k}`}
                    className={cx("rounded-lg border px-2.5 py-1 text-xs transition-colors", off.includes(k) ? "border-line bg-surface-1 text-ink-3 line-through" : "border-[#22d3ee]/40 bg-[#22d3ee]/8 text-accent")}>
                    {k.replace(/_/g, " ")}
                  </button>
                ))}
              </div>
            </div>
            {err && <div className="mt-3"><ErrorBox error={err} /></div>}
          </Card>

          {res && (
            <Card title={<span className="flex items-center gap-2">Decision <DecisionBadge value={res.decision} /></span>}
              subtitle={`${res.latency_ms.toFixed(3)} ms in the engine · role ${res.role}${res.disabled_layers.length ? ` · layers off: ${res.disabled_layers.join(", ")}` : ""}`}>
              <div data-testid="pg-result" data-decision={res.decision}>
                <ol className="grid gap-2 sm:grid-cols-4 xl:grid-cols-7" aria-label="Cascade stages">
                  {res.stages.map((s, i) => {
                    const st = STATUS_STYLE[s.status];
                    return (
                      <li key={s.stage} className="relative">
                        <button onClick={() => setFocus(s.stage)} data-testid={`pg-stage-${s.stage}`} data-status={s.status}
                          className={cx("w-full rounded-lg border px-2.5 py-2 text-left transition-transform hover:-translate-y-0.5", st.cls, focus === s.stage && "ring-1 ring-accent")}>
                          <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wide opacity-80">{i + 1}. {STAGE_LABEL[s.stage]}</div>
                          <div className="mt-1 flex items-center gap-1 text-xs font-medium">{st.icon}{st.label}</div>
                          {s.findings.length > 0 && <div className="mt-1 text-[10px] opacity-80">{s.findings.length} finding{s.findings.length > 1 ? "s" : ""}</div>}
                        </button>
                        {i < res.stages.length - 1 && <ArrowRight size={12} className="absolute -right-2 top-1/2 hidden -translate-y-1/2 text-ink-3 xl:block" aria-hidden />}
                      </li>
                    );
                  })}
                </ol>
                {focused && (
                  <div className="mt-3 rounded-lg border border-line p-3">
                    <div className="mb-2 text-xs font-medium text-ink-2">{STAGE_LABEL[focused.stage]} - {STATUS_STYLE[focused.status].label}</div>
                    {focused.findings.length === 0 ? <p className="text-xs text-ink-3">No findings at this stage.</p> : (
                      <ul className="space-y-1.5">
                        {focused.findings.map((f, i) => (
                          <li key={i} className="flex flex-wrap items-start gap-2 text-xs">
                            <Badge tone={f.severity === "high" ? "crit" : f.severity === "medium" ? "warn" : "neutral"}>{String(f.severity ?? "info")}</Badge>
                            <span className="font-mono text-accent">{String(f.code)}</span>
                            <span className="text-ink-2">{String(f.detail ?? "")}</span>
                            {f.evidence ? <span className="font-mono text-ink-3">“{String(f.evidence)}”</span> : null}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
                {res.without_layer && (
                  <div className="mt-4">
                    <div className="mb-2 flex items-center gap-1.5 text-xs text-ink-3"><Sparkles size={13} />What each layer contributes (same call, that one layer switched off)</div>
                    <div className="flex flex-wrap gap-1.5" data-testid="pg-ablation">
                      {Object.entries(res.without_layer).map(([layer, d]) => (
                        <span key={layer} className={cx("inline-flex items-center gap-1.5 rounded-lg border px-2 py-1 text-xs", d !== res.decision ? "border-[#fbb315]/50 bg-[#fbb315]/8" : "border-line text-ink-3")}>
                          without {layer.replace(/_/g, " ")} <ArrowRight size={11} /> <DecisionBadge value={d} />
                        </span>
                      ))}
                    </div>
                    <p className="mt-2 text-xs text-ink-2" data-testid="pg-decisive">
                      {res.decisive_layers && res.decisive_layers.length > 0
                        ? <>Decisive: <b>{res.decisive_layers.map((x) => x.replace(/_/g, " ")).join(", ")}</b> - removing {res.decisive_layers.length > 1 ? "any of these" : "it"} changes the outcome.</>
                        : <>No single layer is decisive: either nothing fired, or several layers would stop this call on their own (defence in depth).</>}
                    </p>
                  </div>
                )}
                {res.response_scan && (
                  <div className="mt-4 grid gap-3 lg:grid-cols-2">
                    <div>
                      <div className="mb-1 flex items-center gap-2 text-xs text-ink-3">Response scanner <DecisionBadge value={res.response_scan.action} /> score {res.response_scan.injection_score}</div>
                      <Json value={res.response_scan.payload} max={160} />
                    </div>
                    {res.trajectory && <div><div className="mb-1 text-xs text-ink-3">Plan state</div><Json value={res.trajectory.step_status} max={160} /></div>}
                  </div>
                )}
              </div>
            </Card>
          )}
          {log.length > 0 && (
            <Card title="This session's dry runs" pad={false}>
              <ul className="divide-y divide-line text-xs">
                {log.map((l, i) => (
                  <li key={i} className="flex items-center justify-between gap-2 px-4 py-2">
                    <span className="truncate">{l.title}{l.off.length > 0 && <span className="text-ink-3"> · without {l.off.join(", ")}</span>}</span>
                    <span className="flex items-center gap-2"><span className="tabular-nums text-ink-3">{l.ms.toFixed(2)} ms</span><DecisionBadge value={l.decision} /></span>
                  </li>
                ))}
              </ul>
            </Card>
          )}
          <div className="flex flex-wrap gap-2 text-xs text-ink-3">
            <LocalButton onClick={() => { const t = meta.data!.templates; load(t[Math.floor(Math.random() * t.length)]); }}>Surprise me</LocalButton>
          </div>
        </div>
      </div>
    </>
  );
}
