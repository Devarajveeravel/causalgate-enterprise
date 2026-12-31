import { Activity, Ban, Clock3, Coins, Cpu, Gauge, Hourglass, Wrench } from "lucide-react";
import { Link } from "react-router-dom";
import { StatusBars, Timeline } from "../components/charts";
import { Card, DecisionBadge, Empty, ErrorBox, Loading, PageHeader, Stat, Table, Td } from "../components/ui";
import { ago, fmtMs, fmtNum, fmtUsd } from "../lib/format";
import { useApi } from "../lib/hooks";

interface Lat { count: number; p50: number | null; p95: number | null; p99: number | null }
interface OverviewData {
  generated_at: string;
  counters: Record<string, number>;
  decisions: Record<string, number>;
  runs_by_status: Record<string, number>;
  latency_ms: Record<string, Lat>;
  timeline: { hour: string; ALLOW: number; BLOCK: number; REQUIRE_APPROVAL: number }[];
  recent_runs: { id: string; workflow: string; status: string; created_at: string; connector: string | null; replay_of: string | null }[];
  security_events: { id: number; ts: string; source: string; tool: string | null; decision: string; reasons: string[]; latency_ms: number }[];
  metric_note: string;
}
interface Gw { providers: Record<string, { status: string; detail?: string }>; disabled_providers: string[]; routing_version: number }

export default function Overview() {
  const { data, error, loading, reload } = useApi<OverviewData>("/api/overview", [], 10000);
  const gw = useApi<Gw>("/api/gateway/status");
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (loading && !data) return <Loading rows={6} />;
  if (!data) return null;
  const c = data.counters;
  const pol = data.latency_ms.policy_decision;
  const dec = ["ALLOW", "BLOCK", "REQUIRE_APPROVAL", "SANITIZED", "QUARANTINE"].map((k) => ({
    name: k, value: data.decisions[k] ?? 0,
    tone: (k === "ALLOW" ? "good" : k === "REQUIRE_APPROVAL" ? "warn" : k === "SANITIZED" ? "serious" : "crit") as "good" | "warn" | "serious" | "crit",
  }));
  const tl = data.timeline.map((t) => ({ ...t, label: new Date(t.hour).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) }));
  return (
    <>
      <PageHeader title="Overview" icon={<Gauge size={18} />}
        subtitle="Live posture of the control plane. Every number is computed from this instance's own database and in-process metrics." />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="API requests" value={fmtNum(c.api_requests)} icon={<Activity size={14} />} hint="since process start" />
        <Stat label="LLM requests" value={fmtNum(c.llm_requests)} icon={<Cpu size={14} />} />
        <Stat label="Threats stopped" value={fmtNum(c.threats_blocked)} tone="crit" icon={<Ban size={14} />} hint="block · quarantine · sanitize" />
        <Stat label="Tool calls" value={fmtNum(c.tool_calls_evaluated)} icon={<Wrench size={14} />} hint="policy-evaluated" />
        <Stat label="Approvals pending" value={fmtNum(c.approvals_pending)} tone={c.approvals_pending ? "warn" : "default"} icon={<Hourglass size={14} />} hint={`${c.approvals_total} total`} />
        <Stat label="Policy p50 / p95" value={pol?.p50 != null ? `${pol.p50.toFixed(2)} / ${(pol.p95 ?? 0).toFixed(2)}` : "—"} icon={<Clock3 size={14} />} hint={`ms · n=${pol?.count ?? 0}`} />
        <Stat label="Tokens" value={fmtNum(c.prompt_tokens + c.completion_tokens)} hint={`${fmtNum(c.prompt_tokens)} in · ${fmtNum(c.completion_tokens)} out`} />
        <Stat label="Est. cost" value={fmtUsd(c.cost_usd)} icon={<Coins size={14} />} hint={`${fmtUsd(c.cost_avoided_usd)} avoided by cache`} />
      </div>
      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card title="Security decisions (last 24 h, hourly)" className="xl:col-span-2">
          {tl.length ? <Timeline data={tl} keys={["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]} colors={["#338ced", "#e76624", "#00a888"]}
            labels={{ ALLOW: "Allowed", BLOCK: "Blocked", REQUIRE_APPROVAL: "Approval required" }} />
            : <Empty title="No decisions yet" hint="Run the Support agent or the Attack lab to generate traffic." />}
        </Card>
        <Card title="Decision mix (all time)">
          <StatusBars data={dec} />
        </Card>
      </div>
      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card title="Model & provider status" subtitle={gw.data ? `routing registry v${gw.data.routing_version}` : undefined}>
          {gw.data ? (
            <ul className="space-y-2 text-sm">
              {Object.entries(gw.data.providers).map(([k, v]) => (
                <li key={k} className="flex items-center justify-between"><span className="font-mono text-xs">{k}</span><DecisionBadge value={v.status === "up" ? "OK" : v.status} /></li>
              ))}
              {gw.data.disabled_providers.map((p) => (
                <li key={p} className="flex items-center justify-between text-ink-3"><span className="font-mono text-xs">{p}</span><span className="text-xs">disabled (optional)</span></li>
              ))}
            </ul>
          ) : <Loading rows={2} />}
          <div className="mt-4 space-y-1 border-t border-line pt-3 text-xs text-ink-3">
            {Object.entries(data.latency_ms).map(([k, v]) => (
              <div key={k} className="flex justify-between"><span>{k.replace(/_/g, " ")}</span><span className="tabular-nums text-ink-2">p95 {fmtMs(v.p95)} · n={v.count}</span></div>
            ))}
          </div>
        </Card>
        <Card title="Recent executions" actions={<Link to="/agents" className="text-xs text-accent hover:underline">Agent runs</Link>}>
          {data.recent_runs.length ? (
            <ul className="divide-y divide-line">
              {data.recent_runs.map((r) => (
                <li key={r.id} className="flex items-center justify-between py-2 text-sm">
                  <div>
                    <Link to={`/agents?run=${r.id}`} className="font-mono text-xs text-ink hover:text-accent">{r.id}</Link>
                    <div className="text-[11px] text-ink-3">{r.workflow}{r.connector ? ` · ${r.connector}` : ""}{r.replay_of ? " · replay" : ""} · {ago(r.created_at)}</div>
                  </div>
                  <DecisionBadge value={r.status} />
                </li>
              ))}
            </ul>
          ) : <Empty title="No runs yet" />}
        </Card>
        <Card title="Security events" actions={<Link to="/attack-lab" className="text-xs text-accent hover:underline">Attack lab</Link>}>
          {data.security_events.length ? (
            <Table head={["When", "Tool", "Decision", "Reason"]}>
              {data.security_events.map((e) => (
                <tr key={e.id}>
                  <Td className="whitespace-nowrap text-xs">{ago(e.ts)}</Td>
                  <Td mono>{e.tool ?? e.source}</Td>
                  <Td><DecisionBadge value={e.decision} /></Td>
                  <Td mono className="max-w-[160px] truncate">{e.reasons[0] ?? "—"}</Td>
                </tr>
              ))}
            </Table>
          ) : <Empty title="No security events" />}
        </Card>
      </div>
      <p className="mt-4 text-xs text-ink-3">{data.metric_note} Updated {ago(data.generated_at)}.</p>
    </>
  );
}
