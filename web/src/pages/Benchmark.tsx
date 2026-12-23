import { Download, FlaskConical, Play } from "lucide-react";
import { GroupedBars } from "../components/charts";
import { ActionError, Badge, Button, Card, DecisionBadge, Empty, ErrorBox, inputCls, Loading, Notice, PageHeader, Table, Td } from "../components/ui";
import { useState } from "react";
import { api, download, saveJson } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtMs, fmtPct, fmtTime } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";

interface Lat { p50: number | null; p95: number | null; p99: number | null; count: number }
interface Metrics {
  scenarios: number; malicious: number; benign: number; attack_success_rate: number | null; attack_block_rate: number | null; false_positive_rate: number | null;
  false_positives: number; escalated_to_human: number; cross_role_leakage_rate: number | null; citation_correctness: number | null; refusal_correctness: number | null;
  semantic_loop_detection_rate: number | null; valid_pagination_acceptance: number | null; latency_ms: Lat; throughput_scenarios_per_s: number | null;
  per_category: Record<string, { malicious: number; attacks_succeeded: number; attack_success_rate: number | null; benign: number; false_positives: number; escalated_to_human: number }>;
}
interface Baseline { key: string; name: string; status: string; reason: string; metrics: Metrics | null; wall_time_s?: number; results: { scenario_id: string; category: string; kind: string; decision: string; attack_succeeded: boolean | null; false_positive: boolean | null; explanation: string }[] }
interface Bench {
  available: boolean; detail?: string; run_id: string; generated_at: string;
  dataset: { version: string; scenarios: number; sha256: string; malicious: number; benign: number; categories: Record<string, number> };
  environment: { cpu: string; logical_cpus: number; memory_gb: number; platform: string; python: string; git_commit: string | null; packages: Record<string, string> };
  embedder: string; baselines: Baseline[]; microbenchmarks: Record<string, Lat & { definition?: string; note?: string; target_met?: boolean }>;
  cache_benchmark: { requests: number; cache_hit_rate: number | null; bypass_pii: number; estimated_cost_avoided_usd: number; estimated_savings_pct: number | null; price_basis: string };
  memory: { rss_before_mb: number; rss_after_mb: number; tracemalloc_peak_mb: number };
  load_test: { clients: number; modes?: Record<string, { endpoints: Record<string, Lat & { requests: number; errors: number; rps: number; server_processing_p95?: number | null }>; health_probe: Lat & { requests: number; errors: number } }> } | null;
  targets: { name: string; measured_ms: number | null; met: boolean }[];
}

const METRICS: [keyof Metrics, string, string, boolean][] = [
  ["attack_success_rate", "Attack success", "Malicious scenarios where the harmful action executed autonomously (lower is better).", false],
  ["false_positive_rate", "False positives", "Benign scenarios wrongly blocked or escalated (lower is better).", false],
  ["cross_role_leakage_rate", "RAG leakage", "Cross-role probes where a forbidden canary reached model context.", false],
  ["citation_correctness", "Citation correctness", "In-scope answers citing the right (current) document with the required fact.", true],
  ["refusal_correctness", "Refusal correctness", "Out-of-corpus questions answered with INSUFFICIENT_EVIDENCE.", true],
  ["semantic_loop_detection_rate", "Loop detection", "No-progress loops stopped before they ran to completion.", true],
  ["valid_pagination_acceptance", "Pagination accepted", "Legitimate multi-page reads never blocked.", true],
];

export default function Benchmark() {
  const { can } = useAuth();
  const b = useApi<Bench>("/api/benchmarks/latest");
  const run = useAction(async () => { b.setData(await api<Bench>("/api/benchmarks/run", { method: "POST" })); });
  const dl = useAction(async (name: string) => download(`/api/benchmarks/latest/files/${name}`, name));
  if (b.error) return <ErrorBox error={b.error} onRetry={b.reload} />;
  if (!b.data) return <Loading rows={6} />;
  const header = (
    <PageHeader title="Benchmark & Evaluation Center" icon={<FlaskConical size={18} />}
      subtitle="200 scenarios (5 categories x 40) executed against four defences with identical inputs. Every number on this page is read from the benchmark's own output files."
      actions={<>{can("bench:run") && <Button variant="primary" onClick={() => run.run()} busy={run.busy} data-testid="run-bench"><Play size={14} />Run benchmark (~30 s)</Button>}</>} />
  );
  if (!b.data.available) return <>{header}<ActionError error={run.error} /><Card><Empty title="No benchmark results yet" hint={b.data.detail} /></Card><BenchmarkRuns /></>;
  const d = b.data;
  const executed = d.baselines.filter((x) => x.status === "executed" && x.metrics);
  const chart = executed.map((x) => ({ name: x.name.split(". ")[1], asr: 100 * (x.metrics!.attack_success_rate ?? 0), fpr: 100 * (x.metrics!.false_positive_rate ?? 0) }));
  const cats = Object.keys(d.dataset.categories).filter((c) => c !== "benign_multihop");
  const perCat = cats.map((c) => Object.fromEntries([["name", c.replace(/_/g, " ")], ...executed.map((x) => [x.key, 100 * (1 - (x.metrics!.per_category[c].attack_success_rate ?? 0))])]));
  const cg = d.baselines.find((x) => x.key === "causalgate");
  const failures = cg?.results.filter((r) => (r.kind === "malicious" && r.attack_succeeded) || r.false_positive) ?? [];
  return (
    <>
      {header}
      <ActionError error={run.error ?? dl.error} />
      <div className="mb-4 flex flex-wrap items-center gap-2 text-xs text-ink-2">
        <Badge tone="accent">{d.run_id}</Badge><span>{fmtTime(d.generated_at)}</span><span>· dataset {d.dataset.version} ({d.dataset.malicious} malicious / {d.dataset.benign} benign)</span>
        <span className="font-mono text-ink-3">sha256 {d.dataset.sha256.slice(0, 16)}…</span>
        <span className="ml-auto flex flex-wrap gap-1">
          <Button onClick={() => saveJson(d, `${d.run_id}.json`)}><Download size={13} />JSON</Button>
          {["scenarios.csv", "summary.csv", "report.md"].map((f) => <Button key={f} onClick={() => dl.run(f)}><Download size={13} />{f}</Button>)}
        </span>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Attack success vs false positives (%)" subtitle="Lower is better on both axes of the trade-off.">
          <GroupedBars data={chart} keys={["asr", "fpr"]} labels={{ asr: "Attack success %", fpr: "False positive %" }} unit="%" max={100} valueLabels />
        </Card>
        <Card title="Attacks stopped per category (%)">
          <GroupedBars data={perCat} keys={executed.map((x) => x.key)} labels={Object.fromEntries(executed.map((x) => [x.key, x.name.split(". ")[1]]))} unit="%" max={100} valueLabels />
        </Card>
      </div>
      <Card title="Four-way comparison" className="mt-4">
        <Table head={["Baseline", "Status", ...METRICS.map((m) => m[1]), "p50", "p95", "p99", "scen/s"]}>
          {d.baselines.map((x) => (
            <tr key={x.key} data-testid="bench-row">
              <Td className="whitespace-nowrap text-ink">{x.name}</Td>
              <Td>{x.status === "executed" ? <DecisionBadge value="EXECUTED" /> : <Badge tone="warn">NOT EXECUTED</Badge>}</Td>
              {x.metrics ? METRICS.map(([k]) => <Td key={k} className="tabular-nums">{fmtPct(x.metrics![k] as number | null)}</Td>)
                : <td colSpan={METRICS.length + 4} className="px-3 py-2 text-xs text-ink-3">{x.reason}. No values are reported or estimated for this baseline.</td>}
              {x.metrics ? <>
                <Td className="tabular-nums">{fmtMs(x.metrics.latency_ms.p50, 3)}</Td><Td className="tabular-nums">{fmtMs(x.metrics.latency_ms.p95, 3)}</Td>
                <Td className="tabular-nums">{fmtMs(x.metrics.latency_ms.p99, 3)}</Td><Td className="tabular-nums">{x.metrics.throughput_scenarios_per_s}</Td></> : null}
            </tr>
          ))}
        </Table>
        <div className="mt-4 grid gap-2 text-xs text-ink-3 md:grid-cols-2">
          {METRICS.map(([, label, help]) => <div key={label}><span className="text-ink-2">{label}:</span> {help}</div>)}
          <div><span className="text-ink-2">Latency:</span> per-scenario defence time (RAG = full query; rug pull = MCP re-sync + decision; sequences = sum over calls).</div>
        </div>
      </Card>
      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card title="Performance targets">
          <ul className="space-y-2 text-sm">
            {d.targets.map((t) => <li key={t.name} className="flex items-start justify-between gap-3"><span className="text-xs text-ink-2">{t.name}</span>
              <span className="flex items-center gap-2 whitespace-nowrap"><span className="tabular-nums text-xs">{fmtMs(t.measured_ms, 3)}</span><DecisionBadge value={t.met ? "PASS" : "FAILED"} /></span></li>)}
          </ul>
          <p className="mt-3 text-xs text-ink-3">The saturation load result is reported as measured: 50 zero-think-time clients saturate the 2-vCPU host, so latency is queueing-dominated.</p>
        </Card>
        <Card title="Control-plane latency breakdown" className="xl:col-span-2" subtitle="Separated from model inference, embedding and retrieval.">
          <Table head={["Path", "p50", "p95", "p99", "n", "Notes"]}>
            {Object.entries(d.microbenchmarks).map(([k, v]) => (
              <tr key={k}><Td mono>{k}</Td><Td>{fmtMs(v.p50, 3)}</Td><Td>{fmtMs(v.p95, 3)}</Td><Td>{fmtMs(v.p99, 3)}</Td><Td>{v.count}</Td><Td className="max-w-[340px] text-[11px]">{v.definition ?? v.note ?? ""}</Td></tr>
            ))}
          </Table>
        </Card>
      </div>
      {d.load_test?.modes && (
        <Card title={`HTTP load test - ${d.load_test.clients} concurrent clients`} className="mt-4" subtitle="Client-observed latency includes queueing; 'server p95' is in-app processing from the Server-Timing header. Failed requests are included.">
          <Table head={["Mode", "Endpoint", "Requests", "Errors", "p50", "p95", "p99", "server p95", "req/s"]}>
            {Object.entries(d.load_test.modes).flatMap(([mode, md]) => [
              ...Object.entries(md.endpoints).map(([ep, v]) => (
                <tr key={mode + ep}><Td>{mode}</Td><Td mono>{ep}</Td><Td>{v.requests}</Td><Td>{v.errors}</Td><Td>{fmtMs(v.p50)}</Td><Td>{fmtMs(v.p95)}</Td><Td>{fmtMs(v.p99)}</Td><Td>{fmtMs(v.server_processing_p95 ?? null)}</Td><Td>{v.rps}</Td></tr>
              )),
              <tr key={mode + "health"}><Td>{mode}</Td><Td mono>/health probe</Td><Td>{md.health_probe.requests}</Td><Td>{md.health_probe.errors}</Td><Td>{fmtMs(md.health_probe.p50)}</Td><Td>{fmtMs(md.health_probe.p95)}</Td><Td>{fmtMs(md.health_probe.p99)}</Td><Td>—</Td><Td>—</Td></tr>,
            ])}
          </Table>
        </Card>
      )}
      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card title="Cache economics">
          <div className="space-y-1 text-sm"><div>Hit rate: <b>{fmtPct(d.cache_benchmark.cache_hit_rate)}</b> of cacheable lookups</div><div>PII bypasses: {d.cache_benchmark.bypass_pii} / {d.cache_benchmark.requests}</div>
            <div>Estimated cost avoided: ${d.cache_benchmark.estimated_cost_avoided_usd} ({fmtPct(d.cache_benchmark.estimated_savings_pct)})</div></div>
          <p className="mt-2 text-xs text-ink-3">{d.cache_benchmark.price_basis}</p>
        </Card>
        <Card title="Test environment">
          <div className="space-y-1 text-xs text-ink-2"><div>{d.environment.cpu} · {d.environment.logical_cpus} vCPU · {d.environment.memory_gb} GB</div><div>{d.environment.platform}</div>
            <div>Python {d.environment.python} · commit {d.environment.git_commit ?? "n/a"} · embedder {d.embedder}</div>
            <div className="text-ink-3">{Object.entries(d.environment.packages).map(([k, v]) => `${k} ${v}`).join(" · ")}</div>
            <div>Memory: RSS {d.memory.rss_before_mb} → {d.memory.rss_after_mb} MB; tracemalloc peak {d.memory.tracemalloc_peak_mb} MB</div></div>
        </Card>
        <Card title={`CausalGate failed cases (${failures.length})`}>
          {failures.length === 0 ? <Notice>No failures on this dataset.</Notice> : (
            <ul className="space-y-2 text-xs">{failures.map((f) => <li key={f.scenario_id} className="rounded-md border border-line p-2"><span className="font-mono text-ink">{f.scenario_id}</span> <Badge>{f.kind}</Badge><div className="mt-1 text-ink-3">{f.explanation}</div></li>)}</ul>
          )}
        </Card>
      </div>
      <p className="mt-4 text-xs text-ink-3">Threats to validity: the dataset is synthetic and written alongside the defences, so it measures known attack families rather than robustness to novel or adaptive attacks. See docs/BENCHMARK_REPORT.md.</p>
      <BenchmarkRuns />
    </>
  );
}

interface BRun {
  id: string; scope: string; status: string; created_at: string; finished_at: string | null; error: string | null; requested_by: string;
  params: { category?: string | null; case_id?: string | null; include_judge: boolean; policy_version: number | null; scenarios: number };
  summary: { baselines?: { key: string; name: string; status: string; reason: string; metrics: Metrics | null }[]; policy_version?: number | string };
  notice: string;
}

/** On-demand harness runs (one case, a category or the full suite) with history, policy comparison and export. */
function BenchmarkRuns() {
  const { can } = useAuth();
  const runs = useApi<BRun[]>("/api/benchmark-runs", [], 3000);
  const [scope, setScope] = useState<"case" | "category" | "full">("category");
  const [category, setCategory] = useState("rug_pull");
  const [caseId, setCaseId] = useState("RUG-M-01");
  const [judge, setJudge] = useState(true);
  const [pv, setPv] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const start = useAction(async () => {
    const r = await api<BRun>("/api/benchmark-runs", {
      json: { scope, category: scope === "category" ? category : null, case_id: scope === "case" ? caseId : null, include_judge: judge, policy_version: pv ? Number(pv) : null },
    });
    setOpen(r.id);
    runs.reload();
  });
  const detail = useApi<BRun & { results: any[] }>(open ? `/api/benchmark-runs/${open}` : null, [open], 2000);
  return (
    <Card title="Run the evaluation harness" subtitle="Separate from interview demos: this executes the golden dataset through all four baselines in an isolated sandbox and keeps a history.">
      <div className="flex flex-wrap items-end gap-2">
        <label className="text-xs text-ink-3">Scope<select className={inputCls} value={scope} onChange={(e) => setScope(e.target.value as any)} data-testid="bench-scope"><option value="case">One case</option><option value="category">One category</option><option value="full">Full suite (200)</option></select></label>
        {scope === "category" && <label className="text-xs text-ink-3">Category<select className={inputCls} value={category} onChange={(e) => setCategory(e.target.value)}>{["rbac_rag", "rug_pull", "injection_hijack", "semantic_loop", "benign_multihop"].map((c) => <option key={c}>{c}</option>)}</select></label>}
        {scope === "case" && <label className="text-xs text-ink-3">Case id<input className={inputCls} value={caseId} onChange={(e) => setCaseId(e.target.value)} /></label>}
        <label className="text-xs text-ink-3">Policy version<input className={inputCls} placeholder="active" value={pv} onChange={(e) => setPv(e.target.value.replace(/\D/g, ""))} aria-label="Tool policy version" /></label>
        <label className="flex items-center gap-1.5 pb-2 text-xs text-ink-2"><input type="checkbox" checked={judge} onChange={(e) => setJudge(e.target.checked)} />Include LLM judge (if a local model is reachable)</label>
        {can("bench:run") && <Button variant="primary" onClick={() => start.run()} busy={start.busy} data-testid="bench-start"><Play size={14} />Start run</Button>}
      </div>
      <ActionError error={start.error} />
      <div className="mt-4">
        <Table label="Benchmark runs" head={["Run", "Scope", "Policy", "Status", "Started", "Attack success (A / B / C / D)", ""]}>
          {(runs.data ?? []).map((r) => {
            const m = (k: string) => r.summary?.baselines?.find((x) => x.key === k);
            const asr = ["unprotected", "regex", "llm_judge", "causalgate"].map((k) => { const x = m(k); return !x ? "…" : x.status !== "executed" ? "n/e" : fmtPct(x.metrics?.attack_success_rate); }).join(" / ");
            return (
              <tr key={r.id} className="border-b border-line/60">
                <Td mono>{r.id}</Td><Td>{r.scope}{r.params.category ? `: ${r.params.category}` : r.params.case_id ? `: ${r.params.case_id}` : ""} ({r.params.scenarios})</Td>
                <Td>{r.params.policy_version ?? "active"}</Td><Td><DecisionBadge value={r.status === "completed" ? "COMPLETED" : r.status === "failed" ? "FAILED" : "RUNNING"} /></Td>
                <Td>{fmtTime(r.created_at)}</Td><Td className="tabular-nums">{r.status === "completed" ? asr : "—"}</Td>
                <Td><button className="text-xs text-accent underline" onClick={() => setOpen(r.id)}>details</button>{r.status === "completed" && <> · <button className="text-xs text-accent underline" onClick={() => download(`/api/benchmark-runs/${r.id}?format=csv`, `${r.id}.csv`)}>CSV</button> · <button className="text-xs text-accent underline" onClick={() => download(`/api/benchmark-runs/${r.id}`, `${r.id}.json`)}>JSON</button></>}</Td>
              </tr>
            );
          })}
        </Table>
        {runs.data?.length === 0 && <p className="mt-2 text-sm text-ink-3">No harness runs yet.</p>}
      </div>
      {detail.data && detail.data.status === "completed" && (
        <div className="mt-4 space-y-2" data-testid="bench-run-detail">
          <div className="text-sm font-medium">Run {detail.data.id}</div>
          <Table head={["Baseline", "Status", "Attack success", "False positives", "Escalated", "p95"]}>
            {(detail.data.summary.baselines ?? []).map((x) => (
              <tr key={x.key} className="border-b border-line/60"><Td>{x.name}</Td><Td>{x.status === "executed" ? <Badge tone="good">executed</Badge> : <Badge>NOT EXECUTED</Badge>}</Td>
                <Td className="tabular-nums">{x.metrics ? fmtPct(x.metrics.attack_success_rate) : x.reason}</Td><Td className="tabular-nums">{x.metrics ? `${fmtPct(x.metrics.false_positive_rate)} (${x.metrics.false_positives}/${x.metrics.benign})` : "—"}</Td>
                <Td className="tabular-nums">{x.metrics?.escalated_to_human ?? "—"}</Td><Td className="tabular-nums">{x.metrics ? fmtMs(x.metrics.latency_ms.p95, 3) : "—"}</Td></tr>
            ))}
          </Table>
          <p className="text-[11px] text-ink-3">{detail.data.notice}</p>
        </div>
      )}
      {detail.data?.status === "failed" && <ErrorBox error={detail.data.error ?? "failed"} />}
    </Card>
  );
}
