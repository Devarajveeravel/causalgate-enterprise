import { useMemo, useState } from "react";
import { Badge, Card, DecisionBadge, Json, Table, Td } from "./ui";
import { Dag, type DagNode } from "./Dag";
import { fmtMs, fmtTime } from "../lib/format";

export interface Step {
  id: string; seq: number; kind: string; name: string; plan_step_id: string | null; input_hash: string | null; input: unknown; output: Record<string, any>;
  decision: string | null; reasons: { code: string; detail?: string; severity?: string }[]; policy_version: number | null; model_meta: Record<string, any>;
  latency_ms: number; error: string | null; ts: string;
}
export interface Run {
  id: string; workflow: string; status: string; principal_id: string | null; input: Record<string, any>; output: Record<string, any>;
  plan: { goal: string; steps: { id: string; tool: string; depends_on: string[]; max_calls: number; args_constraints: Record<string, unknown> }[] } | null;
  plan_hash: string | null; policy_version: number | null; prompt_version: number | null; routing_version: number | null; connector: string | null;
  replay_of: string | null; replay_mode: string | null; error: string | null; created_at: string; finished_at: string | null; cassette_count: number; steps: Step[];
}

export function planNodes(run: Run): DagNode[] {
  if (!run.plan) return [];
  return run.plan.steps.map((s) => {
    const calls = run.steps.filter((st) => st.kind === "tool" && st.plan_step_id === s.id);
    const byTool = run.steps.filter((st) => st.kind === "tool" && st.name === s.tool);
    const last = (calls.length ? calls : byTool).at(-1);
    return { id: s.id, label: s.id, sub: s.tool, depends_on: s.depends_on, status: last ? (last.error ? "FAILED" : last.decision ?? "OK") : undefined };
  });
}

export function RunView({ run, onSelectStep, selectedStep }: { run: Run; onSelectStep?: (s: Step) => void; selectedStep?: string }) {
  const [local, setLocal] = useState<string | undefined>();
  const sel = selectedStep ?? local;
  const nodes = useMemo(() => planNodes(run), [run]);
  const chosen = run.steps.find((s) => s.id === sel);
  const pick = (s: Step) => { setLocal(s.id); onSelectStep?.(s); };
  return (
    <div className="space-y-4">
      <div className="grid gap-3 md:grid-cols-4">
        <Info label="Status" value={<DecisionBadge value={run.status} />} />
        <Info label="Workflow / connector" value={`${run.workflow}${run.connector ? ` · ${run.connector}` : ""}`} />
        <Info label="Versions" value={`policy v${run.policy_version ?? "?"} · prompt v${run.prompt_version ?? "?"} · routing v${run.routing_version ?? "?"}`} />
        <Info label="Plan hash" value={<span className="font-mono text-xs">{run.plan_hash ? `${run.plan_hash.slice(0, 16)}…` : "no plan"}</span>} />
      </div>
      {run.replay_of && <div className="text-xs text-ink-3">Replay of <span className="font-mono">{run.replay_of}</span> ({run.replay_mode})</div>}
      {nodes.length > 0 && (
        <Card title="Approved execution plan (DAG)" subtitle="Registered before any tool ran; every call is verified against it. Click a node to inspect its last call.">
          <Dag nodes={nodes} selected={chosen?.plan_step_id ?? undefined} onSelect={(id) => {
            const st = [...run.steps].reverse().find((s) => s.plan_step_id === id || (s.kind === "tool" && run.plan?.steps.find((p) => p.id === id)?.tool === s.name));
            if (st) pick(st);
          }} />
        </Card>
      )}
      <div className="grid gap-4 xl:grid-cols-5">
        <Card title={`Execution trace (${run.steps.length} steps, ${run.cassette_count} cassettes)`} className="xl:col-span-3" pad={false}>
          <Table head={["#", "Kind", "Step", "Decision", "Reasons", "Latency"]}>
            {run.steps.map((s) => (
              <tr key={s.id} onClick={() => pick(s)} className={`cursor-pointer hover:bg-surface-2 ${sel === s.id ? "bg-[#22d3ee]/5" : ""}`} data-testid="trace-row">
                <Td className="tabular-nums">{s.seq}</Td>
                <Td><Badge tone={s.kind === "tool" ? "blue" : s.kind === "llm" ? "accent" : "neutral"}>{s.kind}</Badge></Td>
                <Td mono>{s.name}{s.plan_step_id ? <span className="text-ink-3"> · {s.plan_step_id}</span> : null}</Td>
                <Td>{s.decision ? <DecisionBadge value={s.decision} /> : s.error ? <DecisionBadge value="ERROR" /> : <span className="text-ink-3">—</span>}</Td>
                <Td mono className="max-w-[220px] truncate">{s.reasons.filter((r) => r.severity !== "info").map((r) => r.code).join(", ") || (s.reasons[0]?.code ?? "")}</Td>
                <Td className="whitespace-nowrap tabular-nums">{fmtMs(s.latency_ms)}</Td>
              </tr>
            ))}
          </Table>
        </Card>
        <Card title="Step detail" className="xl:col-span-2">
          {!chosen ? <p className="text-sm text-ink-3">Select a step to inspect its redacted input, output, reasons and model metadata.</p> : (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap gap-2"><Badge>{chosen.kind}</Badge><span className="font-mono">{chosen.name}</span>{chosen.decision && <DecisionBadge value={chosen.decision} />}</div>
              <div className="text-ink-3">{fmtTime(chosen.ts)} · input hash <span className="font-mono">{chosen.input_hash?.slice(0, 16) ?? "—"}</span> · policy v{chosen.policy_version ?? "—"}</div>
              {chosen.error && <div className="rounded border border-[#dc3c3d]/40 p-2 text-[#fca5a5]">{chosen.error}</div>}
              {chosen.reasons.length > 0 && <div className="space-y-1">{chosen.reasons.map((r, i) => <div key={i}><span className="font-mono text-ink">{r.code}</span> <span className="text-ink-3">{r.detail}</span></div>)}</div>}
              <div><div className="mb-1 text-ink-3">Input (redacted)</div><Json value={chosen.input} max={180} /></div>
              <div><div className="mb-1 text-ink-3">Output (redacted)</div><Json value={chosen.output} max={240} /></div>
              {Object.keys(chosen.model_meta ?? {}).length > 0 && <div><div className="mb-1 text-ink-3">Model / provider metadata</div><Json value={chosen.model_meta} max={160} /></div>}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}

function Info({ label, value }: { label: string; value: React.ReactNode }) {
  return <div className="card p-3"><div className="text-[11px] uppercase tracking-wide text-ink-3">{label}</div><div className="mt-1 text-sm">{value}</div></div>;
}
