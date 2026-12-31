import { History } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Change, DiffList, VerdictBanner } from "../components/assurance";
import { ActionError, Button, Card, Collapsible, DecisionBadge, ErrorBox, Field, inputCls, Loading, PageHeader, Stat, Table, Tabs, Td } from "../components/ui";
import { api, STATIC_DEMO } from "../lib/api";
import { agentName, type Action, type ReceiptRow, type RedTeamSummary, type ReplayReport } from "../lib/assurance";
import { ago } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";

type Kind = "preset" | "redteam_run" | "version" | "patch";
const ACTIONS: Action[] = ["ALLOW", "REQUIRE_APPROVAL", "BLOCK"];
const LABEL: Record<Action, string> = { ALLOW: "Allow", REQUIRE_APPROVAL: "Approval", BLOCK: "Block" };
const FLAG: Record<string, string> = { reopens_attack: "Reopens an attack", removes_review: "Removes a review", new_friction: "New friction" };
const EXAMPLE_PATCH = JSON.stringify([{ op: "replace", path: "/tools/issue_refund/approval_threshold_amount", value: 500 }], null, 2);

function Matrix({ r }: { r: ReplayReport }) {
  const get = (a: Action, b: Action) => r.matrix.find((m) => m.from === a && m.to === b)?.count ?? 0;
  const rank = (a: Action) => ACTIONS.indexOf(a);
  return (
    <table className="w-full border-separate border-spacing-1 text-sm" aria-label="Decisions before (rows) and after (columns)">
      <thead><tr><th scope="col" className="p-1 text-left text-xs font-normal text-ink-3">Recorded ↓ · Candidate →</th>{ACTIONS.map((a) => <th key={a} scope="col" className="p-1 text-xs font-medium text-ink-2">{LABEL[a]}</th>)}</tr></thead>
      <tbody>
        {ACTIONS.map((a) => (
          <tr key={a}>
            <th scope="row" className="p-1 text-left text-xs font-medium text-ink-2">{LABEL[a]}</th>
            {ACTIONS.map((b) => {
              const n = get(a, b), same = a === b, looser = rank(b) < rank(a);
              const cls = !n ? "bg-surface-2/50 text-ink-3" : same ? "bg-surface-3 text-ink" : looser ? "bg-[#dc3c3d]/15 text-[#fca5a5] glow-stop" : "bg-[#fbb315]/12 text-[#fcd34d]";
              return <td key={b} className={`rounded-lg p-3 text-center font-display text-lg font-semibold tabular-nums ${cls}`}>{n}<span className="sr-only">{same ? " unchanged" : looser ? " looser" : " stricter"}</span></td>;
            })}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function TimeMachine() {
  const [params] = useSearchParams();
  const [kind, setKind] = useState<Kind>(params.get("redteam") ? "redteam_run" : "preset");
  const [runId, setRunId] = useState(params.get("redteam") ?? "");
  const [version, setVersion] = useState("1");
  const [patch, setPatch] = useState(EXAMPLE_PATCH);
  const [report, setReport] = useState<ReplayReport | null>(null);
  const runs = useApi<{ items: RedTeamSummary[] }>("/api/redteam/runs");
  const recorded = useApi<ReplayReport>(STATIC_DEMO ? "/api/timemachine/recorded/legacy_preset" : null);
  const journal = useApi<{ items: ReceiptRow[] }>("/api/timemachine/journal?limit=200");
  useEffect(() => { if (recorded.data) setReport(recorded.data); }, [recorded.data]);
  useEffect(() => { if (!runId && runs.data?.items.length) setRunId(runs.data.items[0].id); }, [runs.data, runId]);

  const replay = useAction(async () => {
    let candidate: Record<string, unknown>;
    if (kind === "preset") candidate = { kind, preset: "legacy_preset" };
    else if (kind === "redteam_run") candidate = { kind, redteam_run: runId };
    else if (kind === "version") candidate = { kind, version: Number(version) };
    else {
      let ops: unknown;
      try { ops = JSON.parse(patch); } catch { throw new Error("The edit list is not valid JSON."); }
      candidate = { kind, patch: ops };
    }
    setReport(await api<ReplayReport>("/api/timemachine/replay", { json: { candidate, limit: 1000 } }));
  });

  return (
    <>
      <PageHeader title="Policy time machine" icon={<History size={18} />}
        subtitle="Replay recorded decisions under a proposed policy before it goes live. Each decision is first re-run under the policy that made it; only decisions that reproduce are compared." />
      <Card title="Candidate policy" subtitle="What to replay the recorded decisions against."
        actions={<Button variant="primary" busy={replay.busy} onClick={() => void replay.run()} disabled={kind === "redteam_run" && !runId}>Replay history</Button>}>
        <Tabs<Kind> value={kind} onChange={setKind} items={[
          { id: "preset", label: "Legacy preset" }, { id: "redteam_run", label: "Red-team draft" },
          { id: "version", label: "Registry version" }, { id: "patch", label: "Edit the active policy" }]} />
        <div className="mt-4 max-w-2xl">
          {kind === "preset" && <p className="text-sm text-ink-2">A deliberately loose policy (higher injection threshold, no approval for medium findings, refunds up to 1000, data export allowed). Use it to see what replay catches.</p>}
          {kind === "redteam_run" && (
            <Field label="Red-team run" hint="Drafts from your own runs on this deployment.">
              {runs.data?.items.length ? (
                <select className={inputCls} value={runId} onChange={(e) => setRunId(e.target.value)}>
                  {runs.data.items.filter((r) => r.edits > 0).map((r) => <option key={r.id} value={r.id}>{r.id} · {r.target_label} · {r.edits} edit(s)</option>)}
                </select>
              ) : <p className="text-sm text-ink-3">No red-team run with a draft yet. Run one on the Red team page.</p>}
            </Field>
          )}
          {kind === "version" && <Field label="Version of tool_permission/default"><input className={inputCls} inputMode="numeric" value={version} onChange={(e) => setVersion(e.target.value.replace(/\D/g, ""))} /></Field>}
          {kind === "patch" && <Field label="Edits (JSON patch: op, path, value)" hint="Applied to a copy of the active policy; nothing is saved."><textarea className={`${inputCls} h-32 font-mono text-xs`} value={patch} onChange={(e) => setPatch(e.target.value)} spellCheck={false} /></Field>}
        </div>
        <ActionError error={replay.error} />
      </Card>

      {report && (
        <div className="mt-4 space-y-4" data-testid="replay-report">
          <VerdictBanner verdict={report.verdict}>
            <div className="mt-1 text-xs text-ink-3">Candidate: {report.candidate}{STATIC_DEMO ? " (recorded result)" : ""}</div>
          </VerdictBanner>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
            <Stat label="Reproduced" value={`${report.reproduced} / ${report.replayed}`} hint={report.fidelity !== null ? `${Math.round(report.fidelity * 100)}% fidelity` : "nothing to replay"} tone="accent" />
            <Stat label="Would change" value={report.flips} hint={`${report.looser} looser, ${report.stricter} stricter`} />
            <Stat label="Reopened attacks" value={report.reopened_attacks} tone={report.reopened_attacks ? "crit" : "good"} />
            <Stat label="Removed reviews" value={report.removed_reviews} tone={report.removed_reviews ? "warn" : "good"} />
            <Stat label="New friction" value={report.new_friction} tone={report.new_friction ? "warn" : "default"} hint="clean actions now held" />
          </div>
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <Card title="What changes" subtitle="Recorded decision (rows) against the candidate (columns). Red cells got looser."><Matrix r={report} /></Card>
            <Card title="Policy changes" subtitle="Active policy compared with the candidate."><DiffList diff={report.policy_diff ?? []} empty="The candidate equals the active policy." /></Card>
          </div>
          <Card title="Decisions that would change" pad={false}>
            {report.flip_details?.length ? (
              <Table head={["When", "Agent", "Tool", "Change", "Why it matters"]} label="Decisions that would change">
                {report.flip_details.map((f) => (
                  <tr key={f.id}>
                    <Td>{ago(f.ts)}</Td><Td className="capitalize">{agentName(f.principal)}</Td><Td mono>{f.tool}</Td>
                    <Td><Change before={f.before.action} after={f.after.action} /></Td>
                    <Td>{f.flag ? <span className={f.flag === "reopens_attack" ? "text-[#fca5a5]" : "text-[#fcd34d]"}>{FLAG[f.flag]}</span> : <span className="text-ink-3">{f.direction}</span>}<div className="font-mono text-[11px] text-ink-3">{f.before.codes.join(", ") || "no codes"}</div></Td>
                  </tr>
                ))}
              </Table>
            ) : <p className="p-4 text-sm text-ink-3">No recorded decision would change.</p>}
          </Card>
          {report.unreproducible_count > 0 && <Card title={`${report.unreproducible_count} decisions not compared`} subtitle="They did not reproduce under their own policy, so a comparison would be a guess."><ul className="text-sm text-ink-2">{report.unreproducible.map((u) => <li key={u.id}><span className="font-mono text-xs">{u.id}</span>: {u.reason.replace(/_/g, " ")}</li>)}</ul></Card>}
        </div>
      )}

      <div className="mt-4">
        <Collapsible title={`Recorded decisions (${journal.data?.items.length ?? 0})`}>
          {journal.error ? <ErrorBox error={journal.error} /> : !journal.data ? <Loading /> : (
            <Table head={["When", "Agent", "Tool", "Arguments", "Decision", "Policy"]} label="Recorded decisions">
              {journal.data.items.map((e) => (
                <tr key={e.id}>
                  <Td>{ago(e.ts)}</Td><Td className="capitalize">{agentName(e.principal_id)}</Td><Td mono>{e.tool}</Td>
                  <Td mono className="max-w-[22rem] truncate text-xs">{JSON.stringify(e.arguments)}</Td>
                  <Td><DecisionBadge value={e.action} /></Td><Td>v{e.policy_version}</Td>
                </tr>
              ))}
            </Table>
          )}
        </Collapsible>
      </div>
    </>
  );
}
