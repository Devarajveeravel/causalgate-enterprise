import { Download, FileText, GitCompareArrows, Play } from "lucide-react";
import { useState } from "react";
import { RunView, type Run, type Step } from "../components/RunView";
import {
  ActionError, Badge, Button, Card, DecisionBadge, Empty, ErrorBox, Field, inputCls, LocalButton, Loading, Notice, PageHeader, Table, Td,
} from "../components/ui";
import { api, saveJson } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";

interface RunRow { id: string; workflow: string; status: string; created_at: string; replay_of: string | null; policy_version: number | null }
interface History { versions: { version: number; change_note: string; created_at: string }[]; deployments: Record<string, number> }
interface CompareRow { key: string; kind: string; name: string; original: { decision: string | null } | null; replay: { decision: string | null } | null; changed: boolean; explanation?: string }
interface Comparison {
  original_run_id: string; replay_run_id: string;
  summary: { original_status: string; replay_status: string; original_policy_version: number; replay_policy_version: number; steps_compared: number;
    steps_changed: number; decisions_changed: number; cassette_misses: unknown[]; tool_layer: string; llm_layer: string };
  steps: CompareRow[];
}

export default function Replay() {
  const { can } = useAuth();
  const [filter, setFilter] = useState("");
  const [runId, setRunId] = useState<string | null>(null);
  const runs = useApi<RunRow[]>(`/api/runs?limit=80&workflow=resolveops${filter ? `&status=${filter}` : ""}`, [filter]);
  const run = useApi<Run>(runId ? `/api/runs/${runId}` : null, [runId]);
  const pol = useApi<History>("/api/governance/registry/tool_permission/default");
  const prm = useApi<History>("/api/governance/registry/prompt/resolveops_response");
  const [policyV, setPolicyV] = useState("");
  const [promptV, setPromptV] = useState("");
  const [llmMode, setLlmMode] = useState("recorded");
  const [cmp, setCmp] = useState<Comparison | null>(null);
  const [step, setStep] = useState<Step | null>(null);
  const [reeval, setReeval] = useState<Record<string, any> | null>(null);
  const replay = useAction(async () => {
    const r = await api<{ comparison: Comparison }>(`/api/runs/${runId}/replay`, {
      json: { policy_version: policyV ? Number(policyV) : null, prompt_version: promptV ? Number(promptV) : null, llm_mode: llmMode },
    });
    setCmp(r.comparison);
    await runs.reload();
  });
  const reevalStep = useAction(async () => {
    if (!step || !policyV) throw new Error("Select a tool step and a policy version");
    setReeval(await api(`/api/runs/${runId}/steps/${step.id}/reevaluate`, { json: { policy_version: Number(policyV) } }));
  });
  const exportMd = useAction(async () => {
    if (!cmp) return;
    const md = await api<string>(`/api/runs/${cmp.original_run_id}/compare/${cmp.replay_run_id}?fmt=markdown`);
    const url = URL.createObjectURL(new Blob([md], { type: "text/markdown" }));
    const a = document.createElement("a"); a.href = url; a.download = `replay-${cmp.replay_run_id}.md`; a.click(); URL.revokeObjectURL(url);
  });
  return (
    <>
      <PageHeader title="Time-Travel Replay Debugger" icon={<GitCompareArrows size={18} />}
        subtitle="Re-execute a recorded run offline from its tool cassettes, optionally under a different policy or prompt version, and see exactly which decisions change and why." />
      <div className="grid gap-4 xl:grid-cols-[300px_1fr]">
        <Card title="Recorded runs" pad={false}>
          <div className="flex flex-wrap gap-1 border-b border-line p-3">
            {["", "completed", "awaiting_approval", "blocked", "escalated", "failed"].map((s) => <LocalButton key={s} active={filter === s} onClick={() => setFilter(s)}>{s || "all"}</LocalButton>)}
          </div>
          {!runs.data ? <div className="p-3"><Loading /></div> : runs.data.length === 0 ? <Empty title="No recorded runs" /> : (
            <ul className="max-h-[70vh] divide-y divide-line overflow-y-auto">
              {runs.data.map((r) => (
                <li key={r.id}><button onClick={() => { setRunId(r.id); setCmp(null); setReeval(null); setStep(null); }} data-testid="replay-run"
                  className={`w-full px-3 py-2 text-left hover:bg-surface-2 ${runId === r.id ? "bg-[#22d3ee]/5" : ""}`}>
                  <div className="flex items-center justify-between"><span className="font-mono text-xs">{r.id}</span><DecisionBadge value={r.status} /></div>
                  <div className="text-[11px] text-ink-3">policy v{r.policy_version} · {ago(r.created_at)}{r.replay_of ? ` · replay of ${r.replay_of.slice(0, 12)}` : ""}</div>
                </button></li>
              ))}
            </ul>
          )}
        </Card>
        <div className="min-w-0 space-y-4">
          {!runId ? <Card><Empty title="Open a run to debug it" hint="Failed, blocked and escalated runs are the interesting ones." icon={<GitCompareArrows size={18} />} /></Card> : (
            <>
              <Card title="Replay controls">
                <div className="grid gap-3 md:grid-cols-2 2xl:grid-cols-4">
                  <Field label="Tool-permission version"><select className={inputCls} value={policyV} onChange={(e) => setPolicyV(e.target.value)}>
                    <option value="">original</option>{pol.data?.versions.map((v) => <option key={v.version} value={v.version}>v{v.version} {v.change_note ? `- ${v.change_note.slice(0, 40)}` : ""}</option>)}</select></Field>
                  <Field label="Response prompt version"><select className={inputCls} value={promptV} onChange={(e) => setPromptV(e.target.value)}>
                    <option value="">original</option>{prm.data?.versions.map((v) => <option key={v.version} value={v.version}>v{v.version}</option>)}</select></Field>
                  <Field label="LLM layer"><select className={inputCls} value={llmMode} onChange={(e) => setLlmMode(e.target.value)}>
                    <option value="recorded">recorded outputs (deterministic)</option><option value="live">live re-sample (nondeterministic)</option></select></Field>
                  <div className="flex items-end gap-2">
                    <Button variant="primary" onClick={() => replay.run()} busy={replay.busy} disabled={!can("runs:replay")} data-testid="replay-btn"><Play size={14} />Replay offline</Button>
                  </div>
                </div>
                {!can("runs:replay") && <div className="mt-2"><Notice>Replays require runs:replay (approver, security analyst or admin).</Notice></div>}
                <ActionError error={replay.error} />
              </Card>
              {cmp && (
                <Card title="Original vs replay"
                  actions={<><Button onClick={() => saveJson(cmp, `replay-${cmp.replay_run_id}.json`)}><Download size={14} />JSON</Button>
                    <Button onClick={() => exportMd.run()} busy={exportMd.busy}><FileText size={14} />Markdown report</Button></>}>
                  <div className="mb-3 flex flex-wrap gap-2 text-xs">
                    <Badge>status {cmp.summary.original_status} → {cmp.summary.replay_status}</Badge>
                    <Badge>policy v{cmp.summary.original_policy_version} → v{cmp.summary.replay_policy_version}</Badge>
                    <Badge tone={cmp.summary.decisions_changed ? "warn" : "good"}>{cmp.summary.decisions_changed} tool decision(s) changed</Badge>
                    <Badge tone={cmp.summary.cassette_misses.length ? "crit" : "neutral"}>{cmp.summary.cassette_misses.length} cassette misses</Badge>
                  </div>
                  <p className="mb-3 text-xs text-ink-3">Tool layer: {cmp.summary.tool_layer}. LLM layer: {cmp.summary.llm_layer}.</p>
                  <Table head={["Step", "Original", "Replay", "Why it changed"]}>
                    {cmp.steps.map((r) => (
                      <tr key={r.key} className={r.changed ? "bg-[#fbb315]/5" : ""}>
                        <Td mono>{r.key}</Td>
                        <Td>{r.original ? (r.original.decision ? <DecisionBadge value={r.original.decision} /> : "ok") : "—"}</Td>
                        <Td>{r.replay ? (r.replay.decision ? <DecisionBadge value={r.replay.decision} /> : "ok") : "—"}</Td>
                        <Td className="text-xs">{r.changed ? r.explanation : <span className="text-ink-3">unchanged</span>}</Td>
                      </tr>
                    ))}
                  </Table>
                </Card>
              )}
              {step && step.kind === "tool" && (
                <Card title={`Re-evaluate step ${step.name} (#${step.seq})`} subtitle="Runs the security engine on the redacted recorded arguments under the selected policy version.">
                  <Button onClick={() => reevalStep.run()} busy={reevalStep.busy} disabled={!policyV || !can("runs:replay")}>Re-evaluate with v{policyV || "?"}</Button>
                  <ActionError error={reevalStep.error} />
                  {reeval && <div className="mt-3 flex flex-wrap items-center gap-2 text-sm">
                    <DecisionBadge value={reeval.original.decision} /> → <DecisionBadge value={reeval.reevaluated.action} />
                    <span className="text-xs text-ink-3">{reeval.reevaluated.reasons.map((r: { code: string }) => r.code).join(", ")}</span></div>}
                </Card>
              )}
              {run.error && <ErrorBox error={run.error} />}
              {run.data ? <RunView run={run.data} onSelectStep={setStep} selectedStep={step?.id} /> : <Loading rows={5} />}
            </>
          )}
        </div>
      </div>
    </>
  );
}
