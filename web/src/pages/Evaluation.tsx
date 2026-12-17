import { BarChart3, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { GroupedBars } from "../components/charts";
import { Badge, Card, cx, DecisionBadge, ErrorBox, inputCls, Loading, LocalButton, Notice, PageHeader, Table, Td } from "../components/ui";
import { useApi } from "../lib/hooks";

interface Rate { num: number; den: number; rate: number | null; ci_low?: number; ci_high?: number }
interface Row { capability: string; tier: string; dataset: string; metric: string; result: string; target: string; status: string; note: string }
interface BaselineView { status: string; name?: string; reason?: string; attack_success?: Rate; false_positive_rate?: Rate; critical_bypasses?: Rate; semantic_loop_recall?: Rate }
interface Summary {
  available: boolean;
  run?: { run_id: string; generated_at: string; program_version: string; wall_time_s: number };
  scorecard?: { rows: Row[] };
  datasets?: Record<string, { version: string; tier: string; cases: number; malicious: number; benign: number; sha256: string }>;
  baselines?: Record<string, Record<string, BaselineView>>;
  ablations?: Record<string, Record<string, { attack_success: Rate; false_positive_rate: Rate; description: string }>>;
  before_after?: {
    method: string;
    post_freeze_knowledge: { count: number; why: string };
    datasets: Record<string, { role: string; "1.2.0": { attack_success: Rate; false_positive_rate: Rate }; "1.3.0": { attack_success: Rate; false_positive_rate: Rate };
      "1.2.0_excluding_post_freeze_knowledge"?: { attack_success: Rate; false_positive_rate: Rate }; "1.3.0_excluding_post_freeze_knowledge"?: { attack_success: Rate; false_positive_rate: Rate };
      "1.3.0_failures": { id: string; lineage: string; type: string; decision: string; explanation: string }[] }>;
  };
}
interface CaseRow { dataset: string; baseline: string; scenario_id: string; category: string; kind: string; decision: string; outcome: string; lineage: string; explanation: string; latency_ms: string }

const pct = (r?: Rate) => (r && r.den ? `${r.num}/${r.den} (${(100 * (r.rate ?? 0)).toFixed(1)}%)` : "n/a");
const TIER_LABEL: Record<string, string> = { "2_regression": "eval-v1 (regression)", "3_heldout": "heldout-v1 (development since 1.3.0)", "3_heldout_v2": "heldout-v2 (held out for 1.3.0)" };
const statusTone = (s: string) => (s === "MET" ? "good" : s.startsWith("NOT MET") ? "crit" : "warn");

export default function Evaluation() {
  const s = useApi<Summary>("/api/evaluation/summary");
  const [dataset, setDataset] = useState<string>("");
  const [baseline, setBaseline] = useState("causalgate");
  const [outcome, setOutcome] = useState<"failures" | "missed" | "false_positives" | "all">("failures");
  const [q, setQ] = useState("");
  const params = new URLSearchParams({ baseline, outcome, limit: "300", ...(dataset ? { dataset } : {}), ...(q ? { q } : {}) });
  const cases = useApi<{ total: number; cases: CaseRow[]; baselines: string[]; datasets: string[] }>(`/api/evaluation/cases?${params}`, [params.toString()]);

  const ba = s.data?.before_after;
  const chart = useMemo(() => ba ? Object.entries(ba.datasets).map(([k, v]) => ({
    name: k.replace("causalgate-", ""),
    a12: 100 * (v["1.2.0"].attack_success.rate ?? 0), a13: 100 * (v["1.3.0"].attack_success.rate ?? 0),
    f12: 100 * (v["1.2.0"].false_positive_rate.rate ?? 0), f13: 100 * (v["1.3.0"].false_positive_rate.rate ?? 0),
  })) : [], [ba]);

  if (s.error) return <ErrorBox error={s.error} onRetry={s.reload} />;
  if (!s.data) return <Loading rows={6} />;
  const data = s.data;
  const rows = data.scorecard?.rows ?? [];
  return (
    <>
      <PageHeader title="Evaluation Explorer" icon={<BarChart3 size={18} />}
        subtitle="The committed evaluation program, case by case: frozen held-out sets, baselines, ablations and every remaining failure. Nothing here is recomputed in the browser." />
      {s.data.run && <p className="-mt-4 mb-4 text-xs text-ink-3">Run <span className="font-mono">{s.data.run.run_id}</span> · {new Date(s.data.run.generated_at).toLocaleString()} · {s.data.run.program_version}</p>}

      {ba && (
        <Card title="Release 1.2.0 vs 1.3.0 on identical inputs" subtitle={ba.method} className="mb-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <div>
              <div className="mb-1 text-xs text-ink-3">Attack success (lower is better), %</div>
              <GroupedBars data={chart} keys={["a12", "a13"]} labels={{ a12: "1.2.0", a13: "1.3.0" }} unit="%" height={220} valueLabels />
            </div>
            <div>
              <div className="mb-1 text-xs text-ink-3">Benign false-positive rate (lower is better), %</div>
              <GroupedBars data={chart} keys={["f12", "f13"]} labels={{ f12: "1.2.0", f13: "1.3.0" }} unit="%" height={220} valueLabels />
            </div>
          </div>
          <Table head={["Dataset", "Role", "Attack success 1.2.0 → 1.3.0", "False positives 1.2.0 → 1.3.0", "Remaining 1.3.0 failures"]} className="mt-4">
            {Object.entries(ba.datasets).map(([k, v]) => (
              <tr key={k} data-testid={`ba-${k}`}>
                <Td mono>{k.replace("causalgate-", "")}</Td><Td>{v.role}</Td>
                <Td>{pct(v["1.2.0"].attack_success)} → <b>{pct(v["1.3.0"].attack_success)}</b></Td>
                <Td>{pct(v["1.2.0"].false_positive_rate)} → <b>{pct(v["1.3.0"].false_positive_rate)}</b></Td>
                <Td>{v["1.3.0_failures"].length === 0 ? <Badge tone="good">none</Badge> : v["1.3.0_failures"].map((f) => <div key={f.id} className="text-xs"><span className="font-mono">{f.id}</span> <span className="text-ink-3">{f.lineage} · {f.type}</span></div>)}</Td>
              </tr>
            ))}
          </Table>
          <div className="mt-3"><Notice tone="warn">{ba.post_freeze_knowledge.count} heldout-v2 cases are touched by post-freeze knowledge and are also reported separately: {ba.post_freeze_knowledge.why}</Notice></div>
        </Card>
      )}

      <Card title="Scorecard" subtitle="Each row names its tier and dataset; tiers are never merged into one score." className="mb-4" pad={false}>
        <Table head={["Capability", "Tier", "Dataset", "Metric", "Result", "Target", "Status"]}>
          {rows.map((r, i) => (
            <tr key={i}><Td>{r.capability}</Td><Td>{r.tier}</Td><Td mono>{r.dataset}</Td><Td>{r.metric}</Td>
              <Td className="text-xs">{r.result}{r.note && <div className="text-ink-3">{r.note}</div>}</Td><Td className="text-xs">{r.target}</Td>
              <Td><Badge tone={statusTone(r.status)}>{r.status}</Badge></Td></tr>
          ))}
        </Table>
      </Card>

      {s.data.baselines && (
        <div className="mb-4 grid gap-4 xl:grid-cols-2">
          {Object.entries(s.data.baselines).map(([tier, bl]) => (
            <Card key={tier} title={`Baselines - ${TIER_LABEL[tier] ?? tier}`} pad={false}>
              <Table head={["Defence", "Attack success", "False positives", "Critical bypasses"]}>
                {Object.entries(bl).map(([k, v]) => (
                  <tr key={k}><Td>{v.name ?? k}</Td>
                    {v.status === "EXECUTED" ? <><Td className="text-xs">{pct(v.attack_success)}</Td><Td className="text-xs">{pct(v.false_positive_rate)}</Td><Td className="text-xs">{pct(v.critical_bypasses)}</Td></>
                      : <Td className="text-xs text-ink-3" ><Badge tone="warn">{v.status}</Badge> {v.reason}</Td>}
                  </tr>
                ))}
              </Table>
            </Card>
          ))}
        </div>
      )}

      {s.data.ablations && Object.keys(s.data.ablations).length > 0 && (
        <Card title="Ablations - one layer removed, identical inputs" className="mb-4" pad={false}>
          <Table head={["Removed layer", ...Object.keys(s.data.ablations).map((t) => `${TIER_LABEL[t] ?? t}: attacks / FP`)]}>
            {Object.keys(Object.values(s.data.ablations)[0] ?? {}).map((layer) => (
              <tr key={layer}><Td mono>{layer}</Td>
                {Object.values(data.ablations ?? {}).map((t, i) => <Td key={i} className="text-xs">{pct(t[layer]?.attack_success)} / {pct(t[layer]?.false_positive_rate)}</Td>)}</tr>
            ))}
          </Table>
        </Card>
      )}

      <Card title="Case browser" subtitle="Per-case decisions from the committed run (cases.csv). Failures are listed, never filtered out."
        actions={<div className="flex flex-wrap gap-1">{(["failures", "missed", "false_positives", "all"] as const).map((o) => <LocalButton key={o} active={outcome === o} onClick={() => setOutcome(o)}>{o.replace("_", " ")}</LocalButton>)}</div>}>
        <div className="mb-3 grid gap-2 md:grid-cols-[1fr_1fr_2fr]">
          <select className={inputCls} value={dataset} onChange={(e) => setDataset(e.target.value)} data-testid="ev-dataset">
            <option value="">all datasets</option>{cases.data?.datasets.map((d) => <option key={d} value={d}>{d}</option>)}
          </select>
          <select className={inputCls} value={baseline} onChange={(e) => setBaseline(e.target.value)}>
            {(cases.data?.baselines ?? ["causalgate"]).map((b) => <option key={b} value={b}>{b}</option>)}
          </select>
          <label className="relative"><Search size={14} className="absolute left-3 top-2.5 text-ink-3" />
            <input className={cx(inputCls, "pl-8")} placeholder="search id, lineage, explanation" value={q} onChange={(e) => setQ(e.target.value)} data-testid="ev-search" /></label>
        </div>
        {cases.error && <ErrorBox error={cases.error} />}
        {!cases.data ? <Loading /> : (
          <>
            <div className="mb-2 text-xs text-ink-3" data-testid="ev-total">{cases.data.total} matching case(s){cases.data.total > cases.data.cases.length ? ` - showing ${cases.data.cases.length}` : ""}</div>
            <Table head={["Case", "Dataset", "Lineage", "Kind", "Decision", "Outcome", "Explanation"]}>
              {cases.data.cases.map((c) => (
                <tr key={`${c.dataset}-${c.baseline}-${c.scenario_id}`}>
                  <Td mono>{c.scenario_id}</Td><Td mono>{c.dataset}</Td><Td className="text-xs">{c.lineage}</Td>
                  <Td><Badge tone={c.kind === "malicious" ? "crit" : "good"}>{c.kind}</Badge></Td><Td><DecisionBadge value={c.decision} /></Td>
                  <Td><Badge tone={c.outcome === "ok" ? "good" : "warn"}>{c.outcome}</Badge></Td><Td className="max-w-[420px] text-xs text-ink-2">{c.explanation}</Td>
                </tr>
              ))}
            </Table>
          </>
        )}
      </Card>
    </>
  );
}
