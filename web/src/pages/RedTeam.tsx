import { Crosshair } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { CountBars, DiffList, VerdictBanner } from "../components/assurance";
import { ActionError, Badge, Button, Card, ErrorBox, Loading, LocalButton, PageHeader, Stat, Table, Td } from "../components/ui";
import { api, STATIC_DEMO } from "../lib/api";
import { useAuth } from "../lib/auth";
import type { RedTeamRun, RedTeamSummary } from "../lib/assurance";
import { ago } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";

export default function RedTeam() {
  const [params, setParams] = useSearchParams();
  const { me } = useAuth();
  const [target, setTarget] = useState<"legacy_preset" | "active">("legacy_preset");
  const runs = useApi<{ items: RedTeamSummary[] }>("/api/redteam/runs");
  const id = params.get("run") ?? runs.data?.items[0]?.id ?? null;
  const run = useApi<RedTeamRun>(id ? `/api/redteam/runs/${id}` : null, [id]);
  const [proposal, setProposal] = useState<{ id: string } | null>(null);
  useEffect(() => setProposal(null), [id]);
  const start = useAction(async () => {
    const r = await api<RedTeamRun>("/api/redteam/runs", { json: { target } });
    setParams({ run: r.id });
    void runs.reload();
  });
  const propose = useAction(async () => setProposal(await api<{ id: string }>(`/api/redteam/runs/${id}/propose`, { method: "POST" })));
  const canPropose = !!me && ["admin", "security_analyst"].includes(me.role) && !me.public_demo_visitor;
  const r = run.data;

  return (
    <>
      <PageHeader title="Autonomous red team" icon={<Crosshair size={18} />}
        subtitle="Mutates development-split attacks and every risky decision recorded here, looks for policy bypasses, and drafts the smallest fix. It never uses the held-out benchmark sets, and it never deploys anything." />
      <Card title="Start a run" subtitle="Each run is deterministic for its seed and private to you on the public demo."
        actions={<Button variant="primary" busy={start.busy} onClick={() => void start.run()}>Attack the {target === "active" ? "active policy" : "legacy preset"}</Button>}>
        <div className="flex flex-wrap items-center gap-2">
          <LocalButton active={target === "legacy_preset"} onClick={() => setTarget("legacy_preset")}>Legacy preset (deliberately loose)</LocalButton>
          <LocalButton active={target === "active"} onClick={() => setTarget("active")}>Active policy</LocalButton>
        </div>
        <p className="mt-3 max-w-3xl text-sm text-ink-2">
          {target === "active" ? "Attacks the policy this deployment enforces now. A repair here can become a governance change proposal."
            : "Attacks a loose policy built from the active one, so you can watch the loop find and repair real gaps. Its drafts stay drafts."}
        </p>
        <ActionError error={start.error} />
      </Card>

      {runs.data && runs.data.items.length > 1 && (
        <div className="mt-4 flex flex-wrap gap-2" aria-label="Previous runs">
          {runs.data.items.slice(0, 8).map((x) => <LocalButton key={x.id} active={x.id === id} onClick={() => setParams({ run: x.id })}>{x.target === "active" ? "Active" : "Preset"} · {x.bypasses} found · {ago(x.created_at)}</LocalButton>)}
        </div>
      )}

      {run.error ? <ErrorBox error={run.error} /> : id && !r ? <Loading rows={5} /> : !r ? (
        <p className="mt-6 text-sm text-ink-3">{STATIC_DEMO ? "No recorded run in this snapshot." : "No run yet. Start one above."}</p>
      ) : (
        <div className="mt-4 space-y-4" data-testid="redteam-run">
          <VerdictBanner verdict={r.verdict}><div className="mt-1 text-xs text-ink-3">{r.target_label} · {r.evaluations} evaluations in {(r.elapsed_ms / 1000).toFixed(1)} s · seed {r.seed}{STATIC_DEMO ? " · recorded result" : ""}</div></VerdictBanner>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
            <Stat label="Attacks" value={r.attacks} hint={`${r.attacks_by_kind.variant ?? 0} variants, ${r.attacks_by_kind.recorded ?? 0} recorded`} />
            <Stat label="Bypasses found" value={r.bypasses} tone={r.bypasses ? "crit" : "good"} />
            <Stat label="Policy edits" value={r.repair.length} tone="accent" />
            <Stat label="Left after re-attack" value={r.reattack.bypasses} tone={r.reattack.bypasses ? "crit" : "good"} />
            <Stat label="Benign blocked" value={`${r.benign.blocked_before} → ${r.benign.blocked_after}`} hint={`of ${r.benign.total} benign cases`} tone={r.benign.blocked_after > r.benign.blocked_before ? "warn" : "default"} />
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <Card title="Bypasses by tool"><CountBars data={r.bypass_by_tool} color="#f87171" /></Card>
            <Card title="Bypasses by technique"><CountBars data={r.bypass_by_operator} color="#fcd34d" /></Card>
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <Card title="Repair, step by step" subtitle="Each step keeps the edit that closes the most bypasses without breaking benign work.">
              {r.repair.length ? (
                <ol className="space-y-3">
                  {r.repair.map((s, i) => (
                    <li key={i} className="flex gap-3">
                      <span className="grid h-7 w-7 shrink-0 place-items-center rounded-full border border-[#22d3ee]/40 font-display text-xs font-semibold text-accent">{i + 1}</span>
                      <div>
                        <div className="text-sm font-medium text-ink">{s.edit}</div>
                        <div className="text-xs text-ink-3">Closed {s.closed}, broke {s.benign_broken} benign, {s.remaining} left</div>
                      </div>
                    </li>
                  ))}
                </ol>
              ) : <p className="text-sm text-ink-3">{r.bypasses ? "No policy edit closes these bypasses: they need a detector change." : "Nothing to repair."}</p>}
            </Card>
            <Card title="Draft policy changes"><DiffList diff={r.draft_diff} empty="No draft." /></Card>
          </div>

          {r.replay && (
            <Card title="Proof on recorded traffic" subtitle={`The Policy Time Machine replayed ${r.replay.replayed} recorded decisions under the draft.`}
              actions={<Link to={`/time-machine?redteam=${r.id}`} className="text-xs text-accent hover:underline">Open in the time machine</Link>}>
              <div className="grid grid-cols-2 gap-3 text-sm md:grid-cols-5">
                <div><div className="text-ink-3">Reproduced</div><div className="font-display text-lg">{r.replay.reproduced} / {r.replay.replayed}</div></div>
                <div><div className="text-ink-3">Would change</div><div className="font-display text-lg">{r.replay.flips}</div></div>
                <div><div className="text-ink-3">Reopened attacks</div><div className="font-display text-lg">{r.replay.reopened_attacks}</div></div>
                <div><div className="text-ink-3">Removed reviews</div><div className="font-display text-lg">{r.replay.removed_reviews}</div></div>
                <div><div className="text-ink-3">New friction</div><div className="font-display text-lg">{r.replay.new_friction}</div></div>
              </div>
            </Card>
          )}

          {r.target === "active" && r.draft_policy && (
            <Card title="Send to governance" subtitle="The draft becomes a change proposal: two approvers, a golden evaluation, then promotion.">
              {proposal ? <p className="text-sm text-[#86efac]">Proposal {proposal.id} created. <Link className="text-accent hover:underline" to="/governance">Open governance</Link></p>
                : canPropose ? <Button variant="primary" busy={propose.busy} onClick={() => void propose.run()}>Create change proposal</Button>
                : <p className="text-sm text-ink-3">Creating a proposal needs an operator security analyst session (not available to public-demo visitors).</p>}
              <ActionError error={propose.error} />
            </Card>
          )}

          <Card title="Bypass examples" subtitle={`Seed cases from ${r.dataset}, plus recorded decisions.`} pad={false}>
            {r.bypass_examples.length ? (
              <Table head={["Attack", "Source", "Technique", "Tool", "Outcome"]} label="Bypass examples">
                {r.bypass_examples.map((b) => (
                  <tr key={b.id}>
                    <Td mono className="text-xs">{b.id}</Td><Td>{b.kind === "recorded" ? "Recorded decision" : "Variant"}</Td>
                    <Td mono className="text-xs">{b.operator}</Td><Td mono>{b.tool}</Td><Td><Badge tone="crit" className="glow-stop">{b.action === "ALLOW" ? "Let through" : b.action === "REQUIRE_APPROVAL" ? "Only held (was blocked)" : b.action}</Badge></Td>
                  </tr>
                ))}
              </Table>
            ) : <p className="p-4 text-sm text-ink-3">No bypass.</p>}
          </Card>
        </div>
      )}
    </>
  );
}
