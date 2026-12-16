import { Bot, LifeBuoy, Play, RefreshCw, User } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Dag } from "../components/Dag";
import { planNodes, type Run } from "../components/RunView";
import { ActionError, Badge, Button, Card, DecisionBadge, Empty, Field, inputCls, Json, Loading, Notice, PageHeader, Table, Td } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, fmtMs } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";

interface Sample { label: string; message: string }
interface Outcome { run_id: string; status: string; output: { response: string | null; intent: string; ticket_id: string | null; eligibility: { eligible: boolean; amount: number; reasons: string[]; needs_approval?: boolean } | null; refund: Record<string, unknown> | null; approval_id: string | null; citations: { doc_key: string; version: number; title: string; snippet?: string }[]; detail: string | null } }
interface Turn { role: "customer" | "agent"; text: string; outcome?: Outcome }

export default function ResolveOps() {
  const { can, me } = useAuth();
  const samples = useApi<Sample[]>("/api/resolveops/samples");
  const refunds = useApi<{ open_tickets: number; refunds: { refund_id: string; ticket_id: string; amount: number; status: string; created_at: string }[] }>("/api/resolveops/refunds");
  const [msg, setMsg] = useState("Hi, my headphones from order ORD-5001 arrived damaged. Can I get a refund?");
  const [connector, setConnector] = useState("sqlite");
  const [turns, setTurns] = useState<Turn[]>([]);
  const [current, setCurrent] = useState<Outcome | null>(null);
  const run = useApi<Run>(current ? `/api/runs/${current.run_id}` : null, [current?.run_id, current?.status]);
  const ticket = useApi<Record<string, any>>(current?.output.ticket_id ? `/api/resolveops/tickets/${current.output.ticket_id}?connector=${connector}` : null, [current?.output.ticket_id, current?.status]);
  const send = useAction(async () => {
    setTurns((t) => [...t, { role: "customer", text: msg }]);
    const out = await api<Outcome>("/api/resolveops/run", { json: { message: msg, connector } });
    setCurrent(out);
    setTurns((t) => [...t, { role: "agent", text: out.output.response ?? out.output.detail ?? "(no response)", outcome: out }]);
    await refunds.reload();
  });
  const resume = useAction(async () => {
    if (!current) return;
    const out = await api<Outcome>(`/api/resolveops/runs/${current.run_id}/resume`, { method: "POST" });
    setCurrent(out);
    setTurns((t) => [...t, { role: "agent", text: out.output.response ?? "(resumed)", outcome: out }]);
    await refunds.reload();
  });
  return (
    <>
      <PageHeader title="ResolveOps - governed support agent" icon={<LifeBuoy size={18} />}
        subtitle="A LangGraph customer-support and refund agent. Every tool call goes through CausalGate over MCP; refunds above policy thresholds wait for an independent approver; answers cite the current policy." />
      {!can("resolveops:run") && <div className="mb-4"><Notice>Your role ({me?.role}) can view but not run the agent. Sign in as a support agent (Alex Rivera) to try it.</Notice></div>}
      <div className="grid gap-4 xl:grid-cols-5">
        <div className="space-y-4 xl:col-span-3">
          <Card title="Conversation">
            <div className="max-h-[440px] space-y-3 overflow-y-auto pr-1" data-testid="conversation">
              {turns.length === 0 && <Empty title="Send a customer message to start" hint="Pick one of the scenarios below - each exercises a different policy branch." />}
              {turns.map((t, i) => (
                <div key={i} className={`flex gap-3 ${t.role === "customer" ? "" : "flex-row-reverse"}`}>
                  <div className={`grid h-8 w-8 shrink-0 place-items-center rounded-full ${t.role === "customer" ? "bg-surface-3 text-ink-2" : "bg-[#22d3ee]/15 text-accent"}`}>{t.role === "customer" ? <User size={15} /> : <Bot size={15} />}</div>
                  <div className={`max-w-[80%] rounded-xl border px-3 py-2 text-sm ${t.role === "customer" ? "border-line bg-surface-2" : "border-[#22d3ee]/25 bg-[#22d3ee]/5"}`}>
                    <p className="whitespace-pre-wrap">{t.text}</p>
                    {t.outcome && <div className="mt-2 flex flex-wrap gap-1.5 text-[11px]"><DecisionBadge value={t.outcome.status} /><Badge>{t.outcome.output.intent}</Badge>
                      {t.outcome.output.ticket_id && <Badge tone="blue">{t.outcome.output.ticket_id}</Badge>}
                      {t.outcome.output.citations.map((c, j) => <Badge key={j} tone="accent">[S{j + 1}] {c.doc_key} v{c.version}</Badge>)}
                      <Link to={`/agents?run=${t.outcome.run_id}`} className="text-accent underline">trace</Link></div>}
                  </div>
                </div>
              ))}
            </div>
            <div className="mt-4 space-y-3 border-t border-line pt-4">
              <div className="flex flex-wrap gap-1.5">{samples.data?.map((s) => <button key={s.label} onClick={() => setMsg(s.message)} className="rounded-md border border-line bg-surface-2 px-2 py-1 text-[11px] text-ink-2 hover:text-ink">{s.label}</button>)}</div>
              <div className="grid gap-3 sm:grid-cols-[1fr_180px]">
                <Field label="Customer message"><textarea className={inputCls} rows={3} value={msg} onChange={(e) => setMsg(e.target.value)} data-testid="ro-message" /></Field>
                <Field label="Ticketing connector" hint="Same MCP tool contract"><select className={inputCls} value={connector} onChange={(e) => setConnector(e.target.value)}>
                  <option value="sqlite">SQLite helpdesk</option><option value="jira">Mock Jira REST</option></select></Field>
              </div>
              <Button variant="primary" onClick={() => send.run()} busy={send.busy} disabled={!can("resolveops:run")} data-testid="ro-send"><Play size={14} />Run agent</Button>
              <ActionError error={send.error} />
            </div>
          </Card>
          {current?.status === "awaiting_approval" && (
            <Card title="Human approval required">
              <Notice tone="warn">Approval <span className="font-mono">{current.output.approval_id}</span> is waiting in the Governance approval queue. The requester cannot approve it - switch to an approver (Priya Sharma), approve it under Governance, then switch back and resume.</Notice>
              <div className="mt-3 flex gap-2"><Link to="/governance"><Button>Open approval queue</Button></Link>
                <Button variant="primary" onClick={() => resume.run()} busy={resume.busy} data-testid="ro-resume"><RefreshCw size={14} />Resume run</Button></div>
              <ActionError error={resume.error} />
            </Card>
          )}
          {run.data && run.data.plan && (
            <Card title="Plan & tool verdicts" subtitle={`plan ${run.data.plan_hash?.slice(0, 16)}…`}>
              <Dag nodes={planNodes(run.data)} />
              <Table head={["Tool", "Decision", "Reasons", "Latency"]} className="mt-3">
                {run.data.steps.filter((s) => s.kind === "tool").map((s) => <tr key={s.id}><Td mono>{s.name}</Td><Td><DecisionBadge value={s.decision} /></Td>
                  <Td mono>{s.reasons.map((r) => r.code).join(", ") || "—"}</Td><Td>{fmtMs(s.latency_ms)}</Td></tr>)}
              </Table>
            </Card>
          )}
        </div>
        <div className="space-y-4 xl:col-span-2">
          <Card title="Ticket" subtitle="Customer PII is redacted in the dashboard.">
            {!current?.output.ticket_id ? <Empty title="No ticket resolved yet" /> : !ticket.data ? <Loading /> : (
              <div className="space-y-2 text-sm">
                <div className="flex flex-wrap items-center gap-2"><span className="font-mono">{ticket.data.ticket_id}</span><DecisionBadge value={ticket.data.status} /><Badge>{ticket.data.priority}</Badge><Badge tone="blue">{ticket.data.backend}</Badge></div>
                <div className="font-medium">{ticket.data.subject}</div>
                <p className="text-xs text-ink-2">{ticket.data.body}</p>
                {ticket.data.order && <Json value={ticket.data.order} max={150} />}
                <div className="text-xs text-ink-3">{ticket.data.notes?.length ?? 0} internal notes · {ticket.data.refunds?.length ?? 0} refunds</div>
              </div>
            )}
          </Card>
          <Card title="Policy assessment">
            {!current?.output.eligibility ? <Empty title="No assessment yet" /> : (
              <div className="space-y-2 text-sm">
                <DecisionBadge value={current.output.eligibility.eligible ? "ELIGIBLE" : "NOT_ELIGIBLE"} />
                {current.output.eligibility.eligible && <div>Refund amount: <b>${current.output.eligibility.amount.toFixed(2)}</b></div>}
                <ul className="list-disc space-y-1 pl-4 text-xs text-ink-2">{current.output.eligibility.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
                {current.output.refund && <Json value={current.output.refund} max={140} />}
              </div>
            )}
          </Card>
          <Card title={`Recent refunds (${refunds.data?.open_tickets ?? "?"} open tickets)`}>
            {!refunds.data?.refunds.length ? <Empty title="No refunds issued" /> : (
              <Table head={["Refund", "Ticket", "Amount", "When"]}>
                {refunds.data.refunds.slice(0, 8).map((r) => <tr key={r.refund_id}><Td mono>{r.refund_id}</Td><Td mono>{r.ticket_id}</Td><Td>${r.amount.toFixed(2)}</Td><Td className="text-xs">{ago(r.created_at)}</Td></tr>)}
              </Table>
            )}
          </Card>
        </div>
      </div>
    </>
  );
}
