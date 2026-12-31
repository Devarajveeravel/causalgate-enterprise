import { lazy, Suspense, useMemo, useState } from "react";
import { ACTION_COLOR, MODE_COLOR, agentName, type Action, type Budget, type ReceiptRow } from "../lib/assurance";
import type { GraphAgent, GraphEvent } from "./Constellation3D";

const Constellation3D = lazy(() => import("./Constellation3D"));

function webgl(): boolean {
  try {
    const c = document.createElement("canvas");
    return !!(c.getContext("webgl2") || c.getContext("webgl"));
  } catch {
    return false;
  }
}

const ACTION_WORD: Record<Action, string> = { ALLOW: "allowed", REQUIRE_APPROVAL: "held for approval", BLOCK: "blocked" };

/** 2D stand-in when WebGL is unavailable: agents left, the gate centre, tools right. */
function Flat({ agents, tools, events }: { agents: GraphAgent[]; tools: string[]; events: GraphEvent[] }) {
  const h = Math.max(agents.length, tools.length, 3) * 46 + 40;
  const ay = (i: number) => 30 + i * ((h - 60) / Math.max(agents.length - 1, 1));
  const ty = (i: number) => 30 + i * ((h - 60) / Math.max(tools.length - 1, 1));
  const worst = (agent: string, tool: string): Action | null => {
    const acts = events.filter((e) => e.agent === agent && e.tool === tool).map((e) => e.action);
    return acts.includes("BLOCK") ? "BLOCK" : acts.includes("REQUIRE_APPROVAL") ? "REQUIRE_APPROVAL" : acts.length ? "ALLOW" : null;
  };
  return (
    <svg viewBox={`0 0 640 ${h}`} className="h-full w-full" aria-hidden>
      {agents.map((a, i) => tools.map((t, j) => {
        const w = worst(a.id, t);
        return w && <g key={`${a.id}${t}`} stroke={ACTION_COLOR[w]} strokeOpacity={0.45} fill="none">
          <path d={`M150 ${ay(i)} C 250 ${ay(i)} 260 ${h / 2} 320 ${h / 2}`} /><path d={`M320 ${h / 2} C 380 ${h / 2} 390 ${ty(j)} 490 ${ty(j)}`} />
        </g>;
      }))}
      <circle cx={320} cy={h / 2} r={22} fill="#0e3a4a" stroke="#22d3ee" />
      {agents.map((a, i) => <g key={a.id}><circle cx={140} cy={ay(i)} r={9} fill={MODE_COLOR[a.mode]} /><text x={124} y={ay(i) + 4} textAnchor="end" fill="#a3b1c9" fontSize={12}>{agentName(a.id)}</text></g>)}
      {tools.map((t, j) => <g key={t}><rect x={492} y={ty(j) - 6} width={12} height={12} fill="#a3b1c9" transform={`rotate(45 498 ${ty(j)})`} /><text x={514} y={ty(j) + 4} fill="#a3b1c9" fontSize={12}>{t}</text></g>)}
    </svg>
  );
}

export function Constellation({ receipts, budgets, height = 440 }: { receipts: ReceiptRow[]; budgets: Budget[]; height?: number }) {
  const [now, setNow] = useState<GraphEvent | null>(null);
  const reduced = typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  const can3d = useMemo(() => typeof document !== "undefined" && webgl(), []);
  const { agents, tools, events } = useMemo(() => {
    const byId = new Map(budgets.map((b) => [b.principal_id, b]));
    const ids = [...new Set([...budgets.map((b) => b.principal_id), ...receipts.map((r) => r.principal_id)])].slice(0, 10);
    const agents: GraphAgent[] = ids.map((id) => ({ id, mode: byId.get(id)?.mode ?? "autonomous", percent: byId.get(id)?.percent ?? 100 }));
    const tools = [...new Set(receipts.map((r) => r.tool))].slice(0, 14);
    const events: GraphEvent[] = [...receipts].sort((a, b) => a.ts.localeCompare(b.ts))
      .filter((r) => ids.includes(r.principal_id) && tools.includes(r.tool))
      .map((r) => ({ id: r.id, agent: r.principal_id, tool: r.tool, action: r.action }));
    return { agents, tools, events };
  }, [receipts, budgets]);
  const counts = events.reduce((m, e) => ({ ...m, [e.action]: (m[e.action] ?? 0) + 1 }), {} as Record<string, number>);
  const summary = `${agents.length} agents, ${tools.length} tools, ${events.length} recorded decisions: ${counts.ALLOW ?? 0} allowed, ${counts.REQUIRE_APPROVAL ?? 0} held for approval, ${counts.BLOCK ?? 0} blocked.`;

  return (
    <figure className="relative m-0 overflow-hidden rounded-[18px] border border-line bg-[radial-gradient(ellipse_at_center,#0b1730_0%,#060a13_70%)]" style={{ height }}>
      <p className="sr-only">{summary}</p>
      {can3d ? (
        <Suspense fallback={<div className="grid h-full place-items-center text-sm text-ink-3">Loading the 3D view…</div>}>
          <Constellation3D agents={agents} tools={tools} events={events} animate={!reduced} onEvent={setNow} />
        </Suspense>
      ) : <Flat agents={agents} tools={tools} events={events} />}
      <figcaption className="pointer-events-none absolute inset-x-0 bottom-0 flex flex-wrap items-end justify-between gap-3 bg-gradient-to-t from-[#060a13] via-[#060a13]/70 to-transparent px-5 pb-4 pt-10 text-xs text-ink-2">
        <div className="min-h-[1.25rem]" data-testid="constellation-now">
          {now ? <><span className="font-medium text-ink">{agentName(now.agent)}</span> called <span className="font-mono text-ink">{now.tool}</span>: <span style={{ color: ACTION_COLOR[now.action] }}>{ACTION_WORD[now.action]}</span></>
            : reduced ? "Motion is reduced: showing the gate without replay." : can3d ? "" : "3D is not available in this browser: showing a flat map."}
        </div>
        <div className="flex gap-4" aria-hidden>
          {(["ALLOW", "REQUIRE_APPROVAL", "BLOCK"] as Action[]).map((a) => (
            <span key={a} className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full" style={{ background: ACTION_COLOR[a], boxShadow: `0 0 8px ${ACTION_COLOR[a]}` }} />{ACTION_WORD[a]}</span>
          ))}
        </div>
      </figcaption>
    </figure>
  );
}
