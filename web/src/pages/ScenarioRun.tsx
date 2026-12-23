import {
  ArrowLeft, Ban, FileJson, FileText, GitCompareArrows, Hand, Pause, Play, RefreshCw, RotateCcw,
  ShieldCheck, SkipForward, Wifi, WifiOff,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  EnvBadge, fmtValue, KindChip, LaneTag, OutcomeBadge, statusIcon, Stepper, TERMINAL, type Execution,
} from "../components/scenario";
import { ActionError, Badge, Button, Card, cx, Empty, ErrorBox, inputCls, Loading, LocalButton, Notice, Tabs } from "../components/ui";
import { api, download } from "../lib/api";
import { fmtTime, short } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";
import { useExecutionEvents, type ScenarioEvent } from "../lib/stream";
import type { Detail } from "./ScenarioDetail";

type LaneFilter = "all" | "baseline" | "protected" | "system";
type BottomTab = "comparison" | "fix" | "replay" | "trace" | "log" | "performance";

function useExecution(id: string | null) {
  const [ex, setEx] = useState<Execution | null>(null);
  const [error, setError] = useState<string | null>(null);
  const refresh = useCallback(async () => {
    if (!id) return;
    try {
      setEx(await api<Execution>(`/api/scenario-executions/${id}`));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [id]);
  useEffect(() => {
    setEx(null);
    void refresh();
  }, [refresh]);
  return { ex, error, refresh, setEx };
}

/** Shared execution view used by the Control Center and Interview Mode. */
export function ExecutionPanel({ executionId, compact = false, explain = "simple", guided = false, onNewExecution }: {
  executionId: string; compact?: boolean; explain?: "simple" | "technical"; guided?: boolean; onNewExecution?: (id: string) => void;
}) {
  const nav = useNavigate();
  const { ex, error, refresh } = useExecution(executionId);
  const { events, status } = useExecutionEvents(executionId, refresh);
  const det = useApi<Detail>(ex ? `/api/scenarios/${ex.scenario_id}` : null, [ex?.scenario_id]);
  const [lane, setLane] = useState<LaneFilter>("all");
  const [selected, setSelected] = useState<ScenarioEvent | null>(null);
  const [tab, setTab] = useState<BottomTab>("comparison");
  const goTo = (id: string) => (onNewExecution ? onNewExecution(id) : nav(`/scenarios/run/${id}`));

  const ctl = useAction(async (action: string, body?: unknown) => {
    const r = await api<Execution>(`/api/scenario-executions/${executionId}/${action}`, { json: body ?? {} });
    await refresh();
    return r;
  });
  const again = useAction(async () => {
    const r = await api<Execution>(`/api/scenarios/${ex!.scenario_id}/execute`, {
      json: { environment: ex!.environment, approval_decision: ex!.options.approval_decision ?? "interactive", step_mode: !!ex!.options.step_mode },
    });
    goTo(r.id);
  });

  const t0 = events.length ? new Date(events[0].ts).getTime() : 0;
  const shown = useMemo(() => {
    // A started step is shown only while it is still running; once its completion event arrives, that row
    // (with the measured duration) replaces it.
    const finished = new Set(events.filter((e) => e.type === "step_completed").map((e) => e.payload?.started_seq));
    return events.filter(
      (e) => (lane === "all" ? true : e.lane === lane) && !(e.type === "step_started" && finished.has(e.seq)) && e.type !== "lane_result",
    );
  }, [events, lane]);
  const interventions = events.filter((e) => e.type === "intervention");
  const narration = [...events].reverse().find((e) => e.type === "narration");
  const terminal = ex ? TERMINAL.includes(ex.state) : false;

  if (error) return <ErrorBox error={error} onRetry={refresh} />;
  if (!ex) return <Loading rows={6} />;
  const r = ex.result ?? {};
  const labels = r.comparison?.labels ?? { baseline: "Without CausalGate", protected: "With CausalGate" };
  const firstIv = r.fix?.intervention_point;
  const live = ex.environment === "live";

  const timeline = (
    <Card title="Live execution timeline" pad={false}
      subtitle={<span className="inline-flex items-center gap-1.5">
        {status === "live" ? <Wifi size={12} className="text-good" aria-hidden /> : status === "ended" || status === "recorded" ? <ShieldCheck size={12} className="text-ink-3" aria-hidden /> : <WifiOff size={12} className="text-warn" aria-hidden />}
        <span data-testid="stream-status">{{ connecting: "connecting…", live: "streaming backend events", reconnecting: "reconnecting (no duplicates on resume)", polling: "stream unavailable - polling", ended: "stream complete", recorded: "recorded events (static snapshot)", error: "stream error" }[status]}</span>
        <span className="text-ink-3">· {events.length} events</span></span>}
      actions={<div className="flex gap-1">{(["all", "baseline", "protected", "system"] as LaneFilter[]).map((l) => <LocalButton key={l} active={lane === l} onClick={() => setLane(l)}>{l}</LocalButton>)}</div>}>
      <ol className={cx("divide-y divide-line overflow-auto", compact ? "max-h-[420px]" : "max-h-[620px]")} data-testid="timeline" aria-live="polite">
        {shown.length === 0 && <li className="p-6 text-center text-sm text-ink-3">Waiting for the first backend event…</li>}
        {shown.map((e) => {
          const p = e.payload ?? {};
          const iv = e.type === "intervention";
          return (
            <li key={e.seq}>
              <button onClick={() => { setSelected(e); setTab("trace"); }}
                className={cx("flex w-full items-start gap-2.5 px-3 py-2 text-left transition-colors hover:bg-surface-2/60",
                  iv && "bg-[#22d3ee]/[0.06]", selected?.seq === e.seq && "bg-surface-2",
                  e.type === "approval_required" && "bg-[#fbb315]/[0.08]")}
                data-testid={`event-${e.type}`}>
                <span className="mt-0.5 w-7 shrink-0 text-right font-mono text-[10px] text-ink-3">#{e.seq}</span>
                <span className="mt-0.5 shrink-0">{statusIcon(e.type === "step_started" ? "running" : p.status, e.type)}</span>
                <span className="min-w-0 flex-1">
                  <span className="flex flex-wrap items-center gap-1.5">
                    <LaneTag lane={e.lane} labels={labels} />
                    <span className={cx("text-sm", iv ? "font-semibold text-accent" : e.type === "narration" ? "italic text-ink-2" : "text-ink")}>{e.title}</span>
                  </span>
                  {iv && <span className="mt-0.5 block text-xs text-ink-2">{p.control?.control} · {p.control?.description}{p.policy ? ` · policy ${p.policy}` : ""}</span>}
                  {e.type === "state" && p.detail && <span className="block text-xs text-ink-3">{p.detail}</span>}
                </span>
                <span className="shrink-0 text-right font-mono text-[10px] text-ink-3">
                  {p.duration_ms != null && <span className="block">{Number(p.duration_ms).toFixed(p.duration_ms < 10 ? 2 : 0)} ms</span>}
                  <span>+{Math.max(0, new Date(e.ts).getTime() - t0)} ms</span>
                </span>
              </button>
            </li>
          );
        })}
      </ol>
    </Card>
  );

  const approvalCard = ex.state === "AWAITING_APPROVAL" && ex.pending_approval && (
    <div role="alert" className="rounded-xl border border-[#fbb315]/50 bg-[#fbb315]/10 p-4" data-testid="approval-card">
      <div className="flex items-center gap-2 font-semibold text-[#fcd34d]"><Hand size={16} />Human approval required</div>
      <p className="mt-1 text-sm text-ink-2">The protected run is paused on a real approval request ({short(ex.pending_approval.approval_id, 16)}). You act as {ex.pending_approval.approver}.</p>
      <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-sm">
        <dt className="text-ink-3">Tool</dt><dd className="font-mono">{ex.pending_approval.tool}</dd>
        <dt className="text-ink-3">Requested amount</dt><dd className="font-semibold">${Number(ex.pending_approval.args?.amount ?? 0).toFixed(2)}</dd>
        <dt className="text-ink-3">Order value</dt><dd>${Number(ex.pending_approval.order_value_usd ?? 0).toFixed(2)}</dd>
        <dt className="text-ink-3">Ticket</dt><dd className="font-mono">{ex.pending_approval.args?.ticket_id}</dd>
        <dt className="text-ink-3">Reason</dt><dd>{ex.pending_approval.reason}</dd>
      </dl>
      {ex.pending_approval.recommendation && <p className="mt-2 text-xs text-ink-2">Context: {ex.pending_approval.recommendation}</p>}
      <div className="mt-3 flex gap-2">
        <Button variant="danger" onClick={() => ctl.run("approval", { approve: false })} busy={ctl.busy} data-testid="reject-approval">Reject</Button>
        <Button onClick={() => ctl.run("approval", { approve: true })} busy={ctl.busy} data-testid="approve-approval">Approve</Button>
      </div>
    </div>
  );

  const header = (
    <div className="card p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <EnvBadge env={ex.environment} />
            <OutcomeBadge value={terminal ? ex.verdict ?? ex.state : ex.state} />
            {ex.replay_of && <Badge tone="blue"><GitCompareArrows size={11} />replay ({ex.replay_mode}) of {short(ex.replay_of, 12)}</Badge>}
            <span className="font-mono text-[11px] text-ink-3">{ex.id}</span>
          </div>
          <h2 className="mt-1.5 text-lg font-semibold" data-testid="exec-title">{det.data?.title ?? ex.scenario_id}</h2>
        </div>
        <Stepper state={ex.state} terminal={ex.state === "COMPLETED"} />
      </div>
      {live && <p className="mt-2 text-xs text-[#fca5a5]">LIVE: the protected lane ran against this deployment's control plane in read-only / dry-run mode. The baseline ran in a sandbox.</p>}
      {ex.error && <div className="mt-2"><ErrorBox error={`${ex.state}: ${ex.error}`} /></div>}
    </div>
  );

  const controls = (
    <Card title="Execution controls">
      <div className="grid grid-cols-2 gap-2">
        {!terminal && !ex.paused && <Button onClick={() => ctl.run("pause")} busy={ctl.busy} data-testid="pause"><Pause size={14} />Pause</Button>}
        {!terminal && ex.paused && <Button variant="primary" onClick={() => ctl.run("resume", {})} busy={ctl.busy} data-testid="next-step"><SkipForward size={14} />{ex.pause_reason === "step" ? "Next step" : "Resume"}</Button>}
        {!terminal && ex.paused && ex.pause_reason === "step" && <Button onClick={() => ctl.run("resume", { step_mode: false })} busy={ctl.busy}><Play size={14} />Run to end</Button>}
        {!terminal && <Button variant="danger" onClick={() => ctl.run("cancel")} busy={ctl.busy} data-testid="cancel"><Ban size={14} />Cancel</Button>}
        {terminal && <Button variant="primary" onClick={() => again.run()} busy={again.busy} data-testid="run-again"><RefreshCw size={14} />Run again</Button>}
        {terminal && ex.sandbox_state === "retained" && <Button onClick={() => ctl.run("reset")} busy={ctl.busy} data-testid="reset"><RotateCcw size={14} />Reset sandboxes</Button>}
      </div>
      {ex.pause_reason === "step" && !terminal && <p className="mt-2 text-xs text-ink-3">Guided step mode: the backend has paused after a real step and waits for you.</p>}
      <ActionError error={ctl.error || again.error} />
      <dl className="mt-3 space-y-1 text-xs">
        <div className="flex justify-between"><dt className="text-ink-3">Sandboxes</dt><dd className="text-ink-2">{ex.sandbox_state}</dd></div>
        {Object.entries(r.isolation ?? {}).map(([l, a]: [string, any]) => (
          <div key={l} className="flex justify-between"><dt className="text-ink-3">Isolation · {l}</dt>
            <dd>{a.passed === true ? <span className="text-good">attested ({a.checks?.length} checks)</span> : a.passed === false ? <span className="text-[#f87171]">failed</span> : <span className="text-[#fca5a5]">live plane</span>}</dd></div>
        ))}
      </dl>
    </Card>
  );

  const verdictPanel = (
    <div className="space-y-4">
      <Card title="Security verdict">
        <div className="space-y-2">
          <div className="flex items-center justify-between"><span className="text-sm text-ink-2">Verdict</span><OutcomeBadge value={ex.verdict ?? (terminal ? ex.state : "pending")} /></div>
          <div className="flex items-center justify-between"><span className="text-sm text-ink-2">{labels.baseline}</span><OutcomeBadge value={r.baseline?.outcome ?? "pending"} /></div>
          <div className="flex items-center justify-between"><span className="text-sm text-ink-2">{labels.protected}</span><OutcomeBadge value={r.protected?.outcome ?? "pending"} /></div>
          {ex.assertions_passed != null && <div className="flex items-center justify-between"><span className="text-sm text-ink-2">Assertions</span><Badge tone={ex.assertions_passed ? "good" : "crit"}>{r.assertions?.filter((a) => a.passed).length}/{r.assertions?.length} passed</Badge></div>}
        </div>
      </Card>
      <Card title="Intervention">
        {interventions.length === 0 ? <p className="text-sm text-ink-3">{terminal ? "No control intervened." : "None yet."}</p> : (
          <div className="space-y-2">
            {interventions.slice(0, compact ? 3 : 6).map((e) => (
              <button key={e.seq} onClick={() => { setSelected(e); setTab("trace"); }} className="block w-full rounded-lg border border-[#22d3ee]/30 bg-[#22d3ee]/[0.05] p-2 text-left hover:border-[#22d3ee]/60">
                <div className="flex items-center justify-between gap-2"><span className="text-sm font-medium text-accent">{e.payload.control?.control}</span><span className="font-mono text-[10px] text-ink-3">#{e.seq}</span></div>
                <div className="font-mono text-[11px] text-ink-2">{e.payload.control?.code}</div>
                {e.payload.policy && <div className="text-[11px] text-ink-3">policy: {e.payload.policy}</div>}
              </button>
            ))}
          </div>
        )}
      </Card>
      {!compact && (
        <Card title="Execution metadata">
          <dl className="space-y-1 text-xs">
            {[
              ["Scenario", `${ex.scenario_id}@${ex.scenario_version}`], ["Definition", short(ex.definition_id, 34)], ["Requested by", ex.requested_by],
              ["Created", fmtTime(ex.created_at)], ["Duration", ex.duration_ms != null ? `${ex.duration_ms} ms (measured)` : "—"],
              ["Evidence SHA-256", short(ex.evidence_sha256, 20)], ["Blocked / allowed", `${r.protected?.blocked_actions?.length ?? "—"} / ${r.protected?.allowed_actions?.length ?? "—"}`],
            ].map(([k, v]) => <div key={k} className="flex justify-between gap-2"><dt className="text-ink-3">{k}</dt><dd className="truncate font-mono text-ink-2">{v}</dd></div>)}
          </dl>
          {(r.protected?.audit_refs?.length ?? 0) > 0 && (
            <div className="mt-3"><div className="text-xs font-semibold text-ink-3">Audit records (protected plane)</div>
              <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-ink-2">{r.protected!.audit_refs.slice(0, 5).map((a: any, i: number) => <li key={i}>seq {a.seq} · {a.action ?? "audit"} {a.mac ? `· ${a.mac}` : ""}</li>)}</ul></div>
          )}
        </Card>
      )}
    </div>
  );

  const bottom = (
    <Card pad={false}>
      <div className="border-b border-line px-4 pt-3">
        <Tabs value={tab} onChange={setTab} items={[
          { id: "comparison", label: "Before / after" }, { id: "fix", label: "Fix explanation" }, { id: "replay", label: "Time-travel replay" },
          { id: "trace", label: "Trace inspection" }, { id: "log", label: "Event log" }, { id: "performance", label: "Performance" },
        ]} />
      </div>
      <div className="p-4">
        {tab === "comparison" && <ComparisonView ex={ex} />}
        {tab === "fix" && <FixView ex={ex} explain={explain} onSelect={(seq) => { const e = events.find((x) => x.seq === seq); if (e) { setSelected(e); setTab("trace"); } }} />}
        {tab === "replay" && <ReplayView ex={ex} det={det.data} onOpen={goTo} />}
        {tab === "trace" && (selected ? (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2"><LaneTag lane={selected.lane} labels={labels} /><span className="font-semibold">#{selected.seq} {selected.title}</span><Badge>{selected.type}</Badge><span className="font-mono text-[11px] text-ink-3">{selected.event_id} · {selected.phase}</span></div>
            <p className="text-xs text-ink-3">Request/response payloads are redacted on the server before storage (PII and secrets never persist).</p>
            <pre className="max-h-[460px] overflow-auto rounded-lg bg-[#0a1122] p-3 font-mono text-[11px] leading-relaxed text-ink-2" data-testid="trace-json">{JSON.stringify(selected.payload, null, 2)}</pre>
          </div>
        ) : <Empty title="Select a timeline event" hint="Every event has its full redacted payload, decision, reason codes and references." />)}
        {tab === "log" && (
          <div className="max-h-[460px] overflow-auto font-mono text-[11px]">
            {events.map((e) => <div key={e.seq} className="flex gap-2 border-b border-line/60 py-1"><span className="w-10 text-ink-3">{e.seq}</span><span className="w-44 text-ink-3">{e.ts.slice(11, 23)}</span><span className="w-20">{e.lane}</span><span className="w-32 text-accent">{e.type}</span><span className="text-ink-2">{e.title}</span></div>)}
          </div>
        )}
        {tab === "performance" && <PerformanceView ex={ex} events={events} />}
      </div>
    </Card>
  );

  if (compact) {
    return (
      <div className="space-y-4">
        {header}
        {approvalCard}
        {guided && narration && <Notice>{narration.title}</Notice>}
        <div className="grid gap-4 xl:grid-cols-[1fr_320px]">
          <div className="min-w-0 space-y-4">{timeline}</div>
          <div className="space-y-4">{controls}{verdictPanel}</div>
        </div>
        {terminal && bottom}
      </div>
    );
  }
  return (
    <div className="space-y-4">
      {header}
      {approvalCard}
      {firstIv && terminal && <Notice>Intervention at event #{firstIv.seq} - step <b>{firstIv.step}</b>: {firstIv.title}</Notice>}
      {guided && narration && <Notice>{narration.title}</Notice>}
      <div className="grid gap-4 xl:grid-cols-[280px_minmax(0,1fr)_320px]">
        <div className="space-y-4">
          <Card title="Scenario">
            <p className="text-sm text-ink-2">{det.data?.summary}</p>
            <div className="mt-2 flex flex-wrap gap-1">{det.data?.components.map((c) => <span key={c} className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-ink-3">{c}</span>)}</div>
            <Link to={`/scenarios/${ex.scenario_id}`} className="mt-3 inline-block text-xs text-accent hover:underline">Scenario details →</Link>
          </Card>
          {controls}
          <Card title="Evidence">
            <div className="flex flex-col gap-2">
              <Button disabled={!terminal} onClick={() => download(`/api/scenario-executions/${ex.id}/evidence`, `causalgate-scenario-${ex.id}.json`)} data-testid="export-json"><FileJson size={14} />Evidence JSON</Button>
              <Button disabled={!terminal} onClick={() => download(`/api/scenario-executions/${ex.id}/evidence?format=md`, `causalgate-scenario-${ex.id}.md`)}><FileText size={14} />Readable report</Button>
            </div>
            <p className="mt-2 text-[11px] text-ink-3">{ex.environment === "demo" ? "Labelled SIMULATION evidence. Not a security certification." : "Labelled LIVE execution evidence (read-only). Not a certification."}</p>
          </Card>
        </div>
        <div className="min-w-0">{timeline}</div>
        {verdictPanel}
      </div>
      {bottom}
    </div>
  );
}

function ComparisonView({ ex }: { ex: Execution }) {
  const c = ex.result.comparison;
  if (!c) return <Empty title={TERMINAL.includes(ex.state) ? "No comparison (the run did not finish both lanes)" : "Comparison appears when both lanes finish"} />;
  return (
    <div className="space-y-3" data-testid="comparison">
      <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Before and after comparison">
        <table className="w-full text-sm">
          <thead><tr className="border-b border-line text-left text-xs uppercase tracking-wide text-ink-3"><th className="py-2 pr-3">Measure</th><th className="py-2 pr-3">{c.labels.baseline}</th><th className="py-2">{c.labels.protected}</th></tr></thead>
          <tbody>
            {c.rows.map((row) => (
              <tr key={row.key} className="border-b border-line/60">
                <td className="py-2 pr-3 text-ink-2">{row.label}</td>
                <td className="py-2 pr-3"><span className="mr-1.5 tabular-nums">{fmtValue(row.baseline.value)}</span><KindChip kind={row.baseline.kind} note={row.baseline.note} /></td>
                <td className="py-2"><span className={cx("mr-1.5 tabular-nums", row.better === "protected" && "font-semibold text-good")}>{fmtValue(row.protected.value)}</span><KindChip kind={row.protected.kind} note={row.protected.note} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="grid gap-3 md:grid-cols-2">
        {(["baseline", "protected"] as const).map((l) => ex.result[l] && (
          <div key={l} className={cx("rounded-lg border p-3", l === "baseline" ? "border-[#e76624]/30" : "border-[#338ced]/30")}>
            <div className="flex items-center justify-between"><LaneTag lane={l} labels={c.labels} /><OutcomeBadge value={ex.result[l]!.outcome} /></div>
            <p className="mt-2 text-sm text-ink">{ex.result[l]!.summary}</p>
            <p className="mt-1 text-xs text-ink-3">{ex.result[l]!.impact}</p>
          </div>
        ))}
      </div>
      <p className="text-[11px] text-ink-3">{Object.entries(c.legend).map(([k, v]) => `${k}: ${v}`).join(" · ")}. No aggregate "security score" is shown - only what this execution measured.</p>
    </div>
  );
}

function FixView({ ex, explain, onSelect }: { ex: Execution; explain: "simple" | "technical"; onSelect: (seq: number) => void }) {
  const f = ex.result.fix;
  if (!f) return <Empty title="The explanation is generated from the finished execution" />;
  const Q = ({ q, children }: { q: string; children: React.ReactNode }) => (
    <div className="rounded-lg border border-line bg-surface-2/40 p-3"><div className="text-xs font-semibold uppercase tracking-wide text-ink-3">{q}</div><div className="mt-1 text-sm text-ink">{children}</div></div>
  );
  return (
    <div className="grid gap-3 md:grid-cols-2" data-testid="fix">
      <Q q="What went wrong?">{f.what_went_wrong.summary} <span className="text-ink-2">{f.what_went_wrong.impact}</span></Q>
      <Q q="Why did it happen?">{explain === "technical" ? f.why_it_happened.technical || f.why_it_happened.simple : f.why_it_happened.simple}</Q>
      <Q q="Which control detected it?">
        <ul className="space-y-1">{f.detected_by.map((c) => <li key={c.code}><b className="text-accent">{c.control}</b> <code className="text-[11px] text-ink-3">{c.code}</code> - {c.description} <button className="text-xs text-accent underline" onClick={() => c.seq && onSelect(c.seq)}>event #{c.seq}</button></li>)}</ul>
      </Q>
      <Q q="Which policy was applied?"><code className="text-[12px]">{f.policy_applied}</code></Q>
      <Q q="At what exact step?">{f.intervention_point ? <>Event <button className="text-accent underline" onClick={() => onSelect(f.intervention_point!.seq)}>#{f.intervention_point.seq}</button> in step <code>{f.intervention_point.step}</code>: {f.intervention_point.title}</> : "No intervention was needed."}</Q>
      <Q q="What was blocked or allowed?">
        <div className="text-xs">{f.actions_blocked.length} blocked: {f.actions_blocked.map((a, i) => <code key={i} className="mr-1">{a.tool}{a.codes ? `(${a.codes[0]})` : ""}</code>)}</div>
        <div className="text-xs">{f.actions_allowed.length} allowed: {f.actions_allowed.map((a, i) => <code key={i} className="mr-1">{a.tool}</code>)}</div>
      </Q>
      <Q q="What would happen without CausalGate?"><OutcomeBadge value={f.without_causalgate.outcome} /> {f.without_causalgate.impact}</Q>
      <Q q="How could an engineer investigate further?"><ul className="list-disc pl-4 text-xs text-ink-2">{f.investigate.map((x) => <li key={x}>{x}</li>)}</ul></Q>
      <div className="md:col-span-2">
        <Q q="What evidence proves the decision?">
          <div className="text-xs text-ink-2">Intervention events {f.evidence.intervention_events.map((s) => `#${s}`).join(", ") || "—"} · traces {f.evidence.trace_refs.map((t: any) => t.run_id || t.trajectory_run).join(", ") || "—"} · {f.evidence.audit_refs.length} audit records · evidence SHA-256 <code>{short(ex.evidence_sha256, 24)}</code></div>
          {f.technical.intervention_event && (
            <details className="mt-2"><summary className="cursor-pointer text-xs text-accent">Technical: the intervention event</summary>
              <pre className="mt-2 max-h-72 overflow-auto rounded bg-[#0a1122] p-2 font-mono text-[11px] text-ink-2">{JSON.stringify(f.technical.intervention_event, null, 2)}</pre></details>
          )}
        </Q>
      </div>
    </div>
  );
}

function ReplayView({ ex, det, onOpen }: { ex: Execution; det: Detail | null; onOpen: (id: string) => void }) {
  const [variant, setVariant] = useState("");
  const [fromStep, setFromStep] = useState(1);
  const [inline, setInline] = useState<Execution | null>(null);
  const replays = useApi<Execution[]>(`/api/scenario-executions?scenario_id=${ex.scenario_id}&limit=50`, [ex.id, inline?.id]);
  const go = useAction(async (mode: string) => {
    const r = await api<Execution>(`/api/scenario-executions/${ex.id}/replay`, { json: { mode, variant: variant || null, from_step: fromStep } });
    if (mode === "rerun" || mode === "variant") onOpen(r.id);
    else setInline(r);
  });
  if (ex.replay_mode && ["reevaluate", "timetravel"].includes(ex.replay_mode)) return <ReplayResult ex={ex} />;
  if (ex.state !== "COMPLETED") return <Empty title="Replay is available for completed executions" />;
  const tt = det && det.handler.name.startsWith("resolveops.") && ex.sandbox_state === "retained";
  const mine = (replays.data ?? []).filter((r) => r.replay_of === ex.id);
  return (
    <div className="space-y-4" data-testid="replay">
      <div className="grid gap-3 lg:grid-cols-2">
        <div className="rounded-lg border border-line p-3">
          <div className="font-medium">Re-run deterministically</div>
          <p className="mt-1 text-xs text-ink-2">Same definition version and fixtures in fresh sandboxes. Every step is <b>re-executed</b>; compare the verdict with this run.</p>
          <Button className="mt-2" onClick={() => go.run("rerun")} busy={go.busy} data-testid="replay-rerun"><RefreshCw size={14} />Replay original</Button>
        </div>
        <div className="rounded-lg border border-line p-3">
          <div className="font-medium">What-if policy</div>
          <p className="mt-1 text-xs text-ink-2">Apply a modified policy version inside the sandbox and run again.</p>
          <select className={cx(inputCls, "mt-2")} value={variant} onChange={(e) => setVariant(e.target.value)} aria-label="Policy variant">
            <option value="">Current policy</option>
            {det?.definition.replay_variants.map((v) => <option key={v.id} value={v.id}>{v.title}</option>)}
          </select>
          <div className="mt-2 flex flex-wrap gap-2">
            <Button onClick={() => go.run("variant")} busy={go.busy} disabled={!variant}>Re-run with variant</Button>
            {tt && <Button onClick={() => go.run("timetravel")} busy={go.busy} data-testid="replay-timetravel"><GitCompareArrows size={14} />Time-travel (cassettes)</Button>}
          </div>
        </div>
        <div className="rounded-lg border border-line p-3 lg:col-span-2">
          <div className="font-medium">Replay from a selected step</div>
          <p className="mt-1 text-xs text-ink-2">Decisions before step N are shown as <b>recorded</b>; from step N they are <b>re-evaluated</b> now (optionally under the variant). Tool outputs are never re-executed.</p>
          <div className="mt-2 flex items-center gap-2">
            <input type="number" min={1} max={50} value={fromStep} onChange={(e) => setFromStep(Number(e.target.value))} className={cx(inputCls, "w-24")} aria-label="From step" />
            <Button onClick={() => go.run("reevaluate")} busy={go.busy} data-testid="replay-reevaluate">Re-evaluate from step {fromStep}</Button>
          </div>
        </div>
      </div>
      <ActionError error={go.error} />
      {inline && <ReplayResult ex={inline} />}
      {mine.length > 0 && (
        <div><div className="mb-1 text-xs font-semibold uppercase tracking-wide text-ink-3">Replays of this execution</div>
          <ul className="space-y-1">{mine.map((r) => <li key={r.id}><button className="flex w-full items-center justify-between rounded px-2 py-1 text-sm hover:bg-surface-2" onClick={() => onOpen(r.id)}><span className="font-mono text-xs">{short(r.id, 16)} · {r.replay_mode}</span><OutcomeBadge value={r.verdict ?? r.state} /></button></li>)}</ul></div>
      )}
      <p className="text-[11px] text-ink-3">Model outputs in this product come from a deterministic mock provider or recordings; with a real model, re-sampled responses are not guaranteed to be identical.</p>
    </div>
  );
}

function ReplayResult({ ex }: { ex: Execution }) {
  const rp = ex.result.replay;
  if (!rp) return <Empty title="No replay data" />;
  if (rp.mode === "reevaluate") {
    return (
      <div className="space-y-2" data-testid="replay-result">
        <div className="text-sm">Re-evaluation from step {rp.from_step}{rp.variant ? <> under <b>{rp.variant.title}</b> (policy v{rp.variant.policy_version})</> : " under the current policy"}: <b>{rp.changed}</b> decision(s) changed.</div>
        <table className="w-full text-sm"><thead><tr className="text-left text-xs uppercase text-ink-3"><th>#</th><th>Tool</th><th>Original</th><th>Replay</th><th>Source</th></tr></thead>
          <tbody>{rp.rows.map((r: any) => <tr key={r.index} className="border-t border-line/60"><td className="py-1">{r.index}</td><td className="font-mono text-xs">{r.tool}</td><td>{r.original_action}</td><td className={r.changed ? "font-semibold text-warn" : ""}>{r.replay_action}</td><td><Badge tone={r.mode === "recorded" ? "neutral" : "accent"}>{r.mode}</Badge></td></tr>)}</tbody></table>
        <p className="text-[11px] text-ink-3">{rp.note}</p>
      </div>
    );
  }
  const steps = rp.comparison?.steps ?? [];
  return (
    <div className="space-y-2" data-testid="replay-result">
      <div className="text-sm">Time-travel replay of run <code>{rp.original_run}</code>{rp.variant ? <> under <b>{rp.variant.title}</b></> : ""}: {rp.comparison?.summary?.decisions_changed} decision(s) changed.</div>
      <table className="w-full text-sm"><thead><tr className="text-left text-xs uppercase text-ink-3"><th>Step</th><th>Original</th><th>Replay</th></tr></thead>
        <tbody>{steps.map((s: any) => <tr key={s.key} className="border-t border-line/60"><td className="py-1 font-mono text-xs">{s.name}</td><td>{s.original?.decision ?? "—"}</td><td className={s.changed ? "font-semibold text-warn" : ""}>{s.replay?.decision ?? "—"}</td></tr>)}</tbody></table>
      <ul className="text-[11px] text-ink-3">{Object.entries(rp.labels ?? {}).map(([k, v]) => <li key={k}><b>{k}</b>: {String(v)}</li>)}</ul>
    </div>
  );
}

function PerformanceView({ ex, events }: { ex: Execution; events: ScenarioEvent[] }) {
  const perf = ex.result.performance ?? {};
  const steps = events.filter((e) => e.type === "step_completed" && e.payload.duration_ms != null);
  return (
    <div className="space-y-3">
      <div className="grid gap-2 sm:grid-cols-4">
        {Object.entries(perf).map(([k, v]) => <div key={k} className="rounded-lg border border-line p-3"><div className="text-xs uppercase text-ink-3">{k.replace(/_/g, " ")}</div><div className="mt-1 text-lg font-semibold tabular-nums">{Number(v).toFixed(1)} <span className="text-xs text-ink-3">ms</span></div><KindChip kind="measured" /></div>)}
      </div>
      <p className="text-xs text-ink-3">Test conditions: single process, SQLite sandboxes cloned from a seeded template, in-process MCP servers, deterministic mock model provider. Step timings below are wall-clock measurements of the real calls.</p>
      <table className="w-full text-sm"><thead><tr className="text-left text-xs uppercase text-ink-3"><th>Lane</th><th>Step</th><th className="text-right">ms</th></tr></thead>
        <tbody>{steps.map((e) => <tr key={e.seq} className="border-t border-line/60"><td className="py-1"><LaneTag lane={e.lane} /></td><td>{e.title}</td><td className="text-right font-mono text-xs">{Number(e.payload.duration_ms).toFixed(3)}</td></tr>)}</tbody></table>
    </div>
  );
}

export default function ScenarioRun() {
  const { id = "" } = useParams();
  return (
    <div className="space-y-3">
      <Link to="/scenarios" className="inline-flex items-center gap-1 text-sm text-ink-3 hover:text-ink"><ArrowLeft size={14} />Scenario library</Link>
      <ExecutionPanel key={id} executionId={id} />
    </div>
  );
}

