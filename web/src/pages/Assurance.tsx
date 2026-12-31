import { Crosshair, History, Infinity as Loop, Landmark, ReceiptText } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { BudgetGauge } from "../components/assurance";
import { Constellation } from "../components/Constellation";
import { ActionError, Button, Card, DecisionBadge, ErrorBox, Loading, PageHeader, Table, Td } from "../components/ui";
import { api, STATIC_DEMO } from "../lib/api";
import { agentName, MODE_LABEL, short, type AssuranceOverview, type ReceiptRow, type RedTeamRun, type RedTeamSummary } from "../lib/assurance";
import { ago } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";

export default function Assurance() {
  const nav = useNavigate();
  const ov = useApi<AssuranceOverview>("/api/assurance/overview", [], 15000);
  const rc = useApi<{ items: ReceiptRow[] }>("/api/receipts?limit=200");
  const runs = useApi<{ items: RedTeamSummary[] }>("/api/redteam/runs");
  const start = useAction(async () => {
    const run = await api<RedTeamRun>("/api/redteam/runs", { json: { target: "legacy_preset" } });
    nav(`/red-team?run=${run.id}`);
  });
  if (ov.error) return <ErrorBox error={ov.error} onRetry={ov.reload} />;
  if (!ov.data || !rc.data) return <Loading rows={6} />;
  const o = ov.data, receipts = rc.data.items;
  const last = runs.data?.items[0];
  const steps = [
    { n: 1, to: "/red-team", icon: <Crosshair size={16} />, name: "Red team", what: "Attacks the policy with mutated development cases and every risky decision recorded here, then drafts the smallest fix.",
      now: last ? `Last run: ${last.bypasses} bypasses, ${last.remaining} left after ${last.edits} edit${last.edits === 1 ? "" : "s"}` : "Not run yet" },
    { n: 2, to: "/time-machine", icon: <History size={16} />, name: "Time machine", what: "Replays recorded decisions under the drafted policy, after checking each one reproduces under the policy that made it.",
      now: `${o.receipts.decisions} decisions recorded` },
    { n: 3, to: "/governance", icon: <Landmark size={16} />, name: "Approval", what: "The fix becomes a change proposal: two approvers, a golden evaluation, then promotion. Nothing ships on its own.",
      now: "Two approvers required" },
    { n: 4, to: "/receipts", icon: <ReceiptText size={16} />, name: "Receipts and budgets", what: "Every decision gets a signed receipt anyone can verify, and each agent spends autonomy budget on risky actions.",
      now: `${o.receipts.batches} sealed batch${o.receipts.batches === 1 ? "" : "es"}, ${o.budget_modes.approval_only ?? 0} agent${(o.budget_modes.approval_only ?? 0) === 1 ? "" : "s"} on approval only` },
  ];
  return (
    <>
      <PageHeader title="Assurance loop" icon={<Loop size={18} />}
        subtitle="Every governed agent action passes the gate below. The loop finds policy gaps, tests fixes against real history, and proves each decision."
        actions={<Button variant="primary" busy={start.busy} onClick={() => void start.run()}>Run the loop on the legacy preset</Button>} />
      <ActionError error={start.error} />
      <Constellation receipts={receipts} budgets={o.budgets} />

      <ol className="mt-6 grid gap-3 md:grid-cols-2 xl:grid-cols-4" aria-label="The assurance loop">
        {steps.map((s) => (
          <li key={s.n}>
            <Link to={s.to} className="card group flex h-full flex-col gap-2 p-4 transition-colors hover:border-[#22d3ee]/40">
              <div className="flex items-center gap-2.5 text-ink">
                <span className="grid h-7 w-7 place-items-center rounded-full border border-[#22d3ee]/40 font-display text-xs font-semibold text-accent">{s.n}</span>
                <span className="text-accent">{s.icon}</span>
                <span className="font-display text-sm font-semibold">{s.name}</span>
              </div>
              <p className="text-sm text-ink-2">{s.what}</p>
              <p className="mt-auto text-xs text-ink-3">{s.now}</p>
            </Link>
          </li>
        ))}
      </ol>

      <div className="mt-6 grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        <Card title="Agent budgets" subtitle="Remaining autonomy per agent. Ticks mark 60 (supervised) and 25 (approval only)." actions={<Link className="text-xs text-accent hover:underline" to="/autonomy">All budgets</Link>}>
          {o.budgets.length ? (
            <ul className="grid grid-cols-2 gap-3 sm:grid-cols-4 xl:grid-cols-2 2xl:grid-cols-4">
              {o.budgets.map((b) => (
                <li key={b.principal_id} className="flex flex-col items-center gap-1 rounded-xl border border-line bg-[#0a1122]/60 p-3 text-center">
                  <BudgetGauge percent={b.percent} mode={b.mode} size={84} />
                  <span className="text-sm font-medium capitalize text-ink">{agentName(b.principal_id)}</span>
                  <span className="text-xs text-ink-3">{MODE_LABEL[b.mode]}</span>
                </li>
              ))}
            </ul>
          ) : <p className="text-sm text-ink-3">No agent has acted yet. Budgets appear after the first governed tool call.</p>}
        </Card>
        <Card title="Latest receipts" subtitle={`Signed with key ${o.receipts.public_key_id}. Policy v${o.policy.version} (${short(o.policy.sha256, 12)}).`} pad={false}
          actions={<Link className="text-xs text-accent hover:underline" to="/receipts">Verify a receipt</Link>}>
          <Table head={["When", "Agent", "Tool", "Decision", "Receipt"]} label="Latest receipts">
            {receipts.slice(0, 8).map((r) => (
              <tr key={r.id}>
                <Td>{ago(r.ts)}</Td>
                <Td className="capitalize">{agentName(r.principal_id)}</Td>
                <Td mono>{r.tool}</Td>
                <Td><DecisionBadge value={r.action} /></Td>
                <Td><Link to={`/receipts?id=${r.id}`} className="font-mono text-xs text-accent hover:underline">{r.id}</Link>{r.sealed ? "" : <span className="ml-2 text-xs text-ink-3">pending</span>}</Td>
              </tr>
            ))}
          </Table>
        </Card>
      </div>
      {STATIC_DEMO && <p className="mt-4 text-xs text-ink-3">This snapshot replays decisions recorded from a real run. The live demo runs the loop on demand.</p>}
    </>
  );
}
