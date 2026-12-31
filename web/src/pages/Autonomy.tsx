import { BatteryMedium } from "lucide-react";
import { BudgetGauge } from "../components/assurance";
import { Badge, Card, DecisionBadge, Empty, ErrorBox, Loading, PageHeader, Table, Td } from "../components/ui";
import { agentName, MODE_LABEL, MODE_TONE, type Budget } from "../lib/assurance";
import { ago } from "../lib/format";
import { useApi } from "../lib/hooks";

interface Settings { capacity: number; refill_per_minute: number; clean_earn: number; supervised_below: number; approval_only_below: number; costs: Record<string, number> }

export default function Autonomy() {
  const { data, error, reload } = useApi<{ settings: Settings; items: Budget[] }>("/api/autonomy", [], 10000);
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return <Loading rows={5} />;
  const s = data.settings;
  return (
    <>
      <PageHeader title="Autonomy budgets" icon={<BatteryMedium size={18} />}
        subtitle={`Each agent spends budget on risky actions and earns it back with clean ones. Below ${s.supervised_below} it needs a person to approve amber and red actions; below ${s.approval_only_below}, every action.`} />
      {data.items.length === 0 ? <Empty title="No agent has acted yet" hint="Budgets appear after the first governed tool call." /> : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {data.items.map((b) => (
            <Card key={b.principal_id} title={<span className="capitalize">{agentName(b.principal_id)}</span>} subtitle={b.principal_id}
              actions={<Badge tone={MODE_TONE[b.mode]}>{MODE_LABEL[b.mode]}</Badge>}>
              <div className="flex flex-wrap items-center gap-5">
                <BudgetGauge percent={b.percent} mode={b.mode} size={112} supervisedBelow={s.supervised_below} approvalBelow={s.approval_only_below} />
                <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-sm">
                  <dt className="text-ink-3">Balance</dt><dd className="tabular-nums">{b.balance.toFixed(1)} / {b.capacity}</dd>
                  <dt className="text-ink-3">Spent</dt><dd className="tabular-nums">{b.spent_total.toFixed(1)}</dd>
                  <dt className="text-ink-3">Earned back</dt><dd className="tabular-nums">{b.earned_total.toFixed(1)}</dd>
                  <dt className="text-ink-3">Decisions</dt><dd className="tabular-nums">{b.decisions}</dd>
                </dl>
              </div>
              {b.history.length > 0 && (
                <div className="mt-4 -mx-4 -mb-4 border-t border-line">
                  <Table head={["When", "Tool", "Decision", "Cost", "Budget"]} label={`Recent charges for ${b.principal_id}`}>
                    {b.history.slice(0, 6).map((h) => (
                      <tr key={h.decision}>
                        <Td>{ago(h.ts)}</Td>
                        <Td mono>{h.tool}</Td>
                        <Td><DecisionBadge value={h.action} /></Td>
                        <Td className="tabular-nums" >{h.earned ? `−${h.cost} +${h.earned}` : `−${h.cost}`}<span className="ml-1 text-xs text-ink-3">{Object.entries(h.parts).map(([k, v]) => `${k.replace(/_/g, " ")} ${v}`).join(", ")}</span></Td>
                        <Td className="tabular-nums">{h.before} → {h.after}</Td>
                      </tr>
                    ))}
                  </Table>
                </div>
              )}
            </Card>
          ))}
        </div>
      )}
      <Card className="mt-4" title="How costs are counted" subtitle="Set in the policy's autonomy_budget section, so a policy change (and its Policy impact replay) can tune them.">
        <ul className="grid gap-x-8 gap-y-1 text-sm text-ink-2 sm:grid-cols-2">
          <li>Base cost by tool class: green {s.costs.green}, amber {s.costs.amber}, red {s.costs.red}, unknown {s.costs.unknown}</li>
          <li>Each medium finding {s.costs.medium}, each high finding {s.costs.high}</li>
          <li>Amount-bearing tools: amount ÷ {s.costs.amount_divisor}, at most {s.costs.amount_cap}</li>
          <li>Clean allowed action earns {s.clean_earn}; time refills {s.refill_per_minute} per minute up to {s.capacity}</li>
        </ul>
      </Card>
    </>
  );
}
