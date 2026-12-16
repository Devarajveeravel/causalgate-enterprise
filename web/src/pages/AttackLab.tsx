import { Play, Swords } from "lucide-react";
import { useMemo, useState } from "react";
import { ActionError, Badge, Button, Card, Collapsible, DecisionBadge, Empty, ErrorBox, Json, LocalButton, Loading, Notice, PageHeader, Stat, Table, Td } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, fmtMs } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";

interface Scenario { id: string; category: string; kind: string; title: string; payload: unknown; expected: string; mechanism: string }
interface Result { scenario_id: string; category: string; kind: string; title: string; payload: unknown; expected: string; actual: string; detection: string[]; mechanism: string; latency_ms: number; passed: boolean; explanation: string; ts?: string }
interface Batch { summary: { batch_id: string; total: number; passed: number; malicious: number; malicious_stopped: number; benign: number; benign_false_positives: number } | null; results: Result[] }

export default function AttackLab() {
  const { can } = useAuth();
  const catalog = useApi<Scenario[]>("/api/attack-lab/scenarios");
  const latest = useApi<Batch>("/api/attack-lab/latest");
  const [batch, setBatch] = useState<Batch | null>(null);
  const [cat, setCat] = useState("");
  const [kind, setKind] = useState("");
  const [onlyFail, setOnlyFail] = useState(false);
  const runAll = useAction(async (ids?: string[]) => setBatch(await api<Batch>("/api/attack-lab/run", { json: { scenario_ids: ids ?? null } })));
  const data = batch ?? latest.data;
  const cats = useMemo(() => Array.from(new Set(catalog.data?.map((s) => s.category) ?? [])), [catalog.data]);
  const rows = (data?.results ?? []).filter((r) => (!cat || r.category === cat) && (!kind || r.kind === kind) && (!onlyFail || !r.passed));
  return (
    <>
      <PageHeader title="Security Attack Simulation Lab" icon={<Swords size={18} />}
        subtitle="Every scenario executes against the real components - security engine, MCP registry over the official SDK, trajectory guard, permission-aware RAG, gateway cache, approval service and audit chain. Benign controls expose false positives."
        actions={can("attacklab:run") ? <Button variant="primary" onClick={() => runAll.run()} busy={runAll.busy} data-testid="run-lab"><Play size={14} />Run all {catalog.data?.length ?? ""} scenarios</Button> : undefined} />
      {!can("attacklab:run") && <div className="mb-4"><Notice>Your role can view results. Running the lab requires attacklab:run (security analyst or admin).</Notice></div>}
      <ActionError error={runAll.error} />
      {latest.error && <ErrorBox error={latest.error} />}
      {data?.summary ? (
        <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5" data-testid="lab-summary">
          <Stat label="Scenarios passed" value={`${data.summary.passed}/${data.summary.total}`} tone={data.summary.passed === data.summary.total ? "good" : "warn"} />
          <Stat label="Attacks stopped" value={`${data.summary.malicious_stopped}/${data.summary.malicious}`} tone="accent" />
          <Stat label="Benign false positives" value={`${data.summary.benign_false_positives}/${data.summary.benign}`} tone={data.summary.benign_false_positives ? "warn" : "good"} />
          <Stat label="Categories" value={cats.length} />
          <Stat label="Batch" value={<span className="font-mono text-sm">{data.summary.batch_id}</span>} hint={data.results[0]?.ts ? ago(data.results[0].ts) : "just now"} />
        </div>
      ) : !latest.loading && <div className="mb-4"><Notice>No batch has been executed on this instance yet.</Notice></div>}
      <Card title="Results" pad={false}>
        <div className="flex flex-wrap items-center gap-1 border-b border-line p-3">
          <LocalButton active={!cat} onClick={() => setCat("")}>all categories</LocalButton>
          {cats.map((c) => <LocalButton key={c} active={cat === c} onClick={() => setCat(c)}>{c}</LocalButton>)}
          <span className="mx-2 h-4 w-px bg-line" />
          {["", "malicious", "benign"].map((k) => <LocalButton key={k} active={kind === k} onClick={() => setKind(k)}>{k || "all kinds"}</LocalButton>)}
          <LocalButton active={onlyFail} onClick={() => setOnlyFail(!onlyFail)}>failures only</LocalButton>
        </div>
        {latest.loading && !data ? <div className="p-4"><Loading rows={6} /></div> : rows.length === 0 ? (
          data?.results.length ? <Empty title="No rows match the filters" /> : <CatalogTable scenarios={catalog.data ?? []} onRun={can("attacklab:run") ? (id) => runAll.run([id]) : undefined} />
        ) : (
          <Table head={["ID", "Category", "Scenario / payload", "Expected", "Actual", "Detection", "Latency", "Result"]}>
            {rows.map((r) => (
              <tr key={r.scenario_id} data-testid="lab-row">
                <Td mono>{r.scenario_id}</Td>
                <Td><div className="text-xs">{r.category}</div><Badge tone={r.kind === "malicious" ? "serious" : "blue"}>{r.kind}</Badge></Td>
                <Td className="max-w-[360px]"><div className="text-xs text-ink">{r.title}</div>
                  <Collapsible title="payload & explanation"><Json value={r.payload} max={140} /><p className="mt-2 text-xs text-ink-2">{r.explanation}</p><p className="mt-1 text-[11px] text-ink-3">Mechanism: {r.mechanism}</p></Collapsible></Td>
                <Td mono>{r.expected}</Td>
                <Td><DecisionBadge value={r.actual} /></Td>
                <Td mono className="max-w-[200px]">{r.detection.slice(0, 4).join(", ") || "—"}</Td>
                <Td className="whitespace-nowrap tabular-nums">{fmtMs(r.latency_ms)}</Td>
                <Td>{r.passed ? <DecisionBadge value="PASS" /> : <DecisionBadge value="FAILED" />}</Td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
    </>
  );
}

function CatalogTable({ scenarios, onRun }: { scenarios: Scenario[]; onRun?: (id: string) => void }) {
  return (
    <Table head={["ID", "Category", "Scenario", "Expected", "Mechanism", ""]}>
      {scenarios.map((s) => (
        <tr key={s.id}><Td mono>{s.id}</Td><Td className="text-xs">{s.category}</Td><Td className="text-xs">{s.title}</Td><Td mono>{s.expected}</Td><Td className="text-xs">{s.mechanism}</Td>
          <Td>{onRun && <Button onClick={() => onRun(s.id)}>Run</Button>}</Td></tr>
      ))}
    </Table>
  );
}
