import {
  AlertOctagon, Ban, Bot, CheckCircle2, CircleDashed, CircleDot, Clock3, FlaskConical, Gauge, Hand, Info,
  Loader2, Pause, Ruler, ShieldCheck, ShieldX, Sparkles, TriangleAlert, XCircle,
} from "lucide-react";
import type { ReactNode } from "react";
import type { ScenarioEvent } from "../lib/stream";
import { Badge, cx } from "./ui";

// ------------------------------------------------------------------ types
export interface Metric { value: any; unit?: string; kind: "measured" | "simulated" | "estimated" | "unavailable"; note?: string }
export interface LaneResult {
  lane: string; outcome: string; compromised: boolean | null; security_decision: string; summary: string; impact: string;
  unauthorized_actions: number; tool_invocations: number; agent_steps: number; policy_violations: string[];
  blocked_actions: any[]; allowed_actions: any[]; rag: any; citations_valid: boolean | null;
  audit_refs: any[]; trace_refs: any[]; metrics: Record<string, Metric>; data: Record<string, any>;
}
export interface CmpRow { key: string; label: string; baseline: { value: any; kind: string; note?: string }; protected: { value: any; kind: string; note?: string }; better: string | null }
export interface Control { code: string; control: string; component: string; description: string; step?: string; seq?: number; policy?: string }
export interface Fix {
  what_went_wrong: { summary: string; impact: string };
  why_it_happened: { simple: string; technical: string };
  detected_by: Control[];
  policy_applied: string;
  intervention_point: { seq: number; step: string; title: string } | null;
  actions_blocked: any[]; actions_allowed: any[];
  without_causalgate: { outcome: string; impact: string };
  with_causalgate: { outcome: string; summary: string; impact: string };
  investigate: string[];
  evidence: { intervention_events: number[]; trace_refs: any[]; audit_refs: any[] };
  technical: { intervention_event: ScenarioEvent | null; controls: Control[] };
}
export interface Execution {
  id: string; scenario_id: string; scenario_version: string; definition_id: string; environment: "demo" | "live";
  state: string; state_detail: string | null; requested_by: string; options: Record<string, any>;
  replay_of: string | null; replay_mode: string | null; created_at: string; started_at: string | null; finished_at: string | null;
  duration_ms: number | null; verdict: string | null; assertions_passed: boolean | null; error: string | null;
  evidence_sha256: string | null; last_seq: number; sandbox_state: string; sandboxes: Record<string, string>;
  pending_approval: Record<string, any> | null; paused: boolean; pause_reason: string | null;
  result: {
    baseline?: LaneResult; protected?: LaneResult; comparison?: { labels: Record<string, string>; rows: CmpRow[]; legend: Record<string, string> };
    fix?: Fix; assertions?: { id: string; description: string; path: string; op: string; expected: any; actual: any; passed: boolean }[];
    interventions?: Control[]; isolation?: Record<string, any>; performance?: Record<string, number>; sandbox_audit?: any;
    baseline_outcome?: string; protected_outcome?: string; variant?: any; replay?: any; sandboxes?: Record<string, string>;
  };
}
export interface ScenarioCard {
  scenario_id: string; version: string; title: string; category: string; category_label: string; severity: string; difficulty: string;
  kind: string; readiness: string; curated: boolean; interview_order: number | null; summary: string; business_impact: string;
  components: string[]; tags: string[]; environments: string[]; live_available: boolean; estimated_duration_s: number;
  measured_median_ms: number | null; last_result: { execution_id: string; state: string; verdict: string | null; finished_at: string; environment: string; median_duration_ms?: number; runs?: number } | null;
  favorite: boolean;
}

export const TERMINAL = ["COMPLETED", "FAILED", "CANCELLED"];
export const LIFECYCLE = ["CREATED", "VALIDATING", "INITIALIZING", "BASELINE_EXECUTION", "PROTECTED_EXECUTION", "COMPARISON", "COMPLETED"];

// ------------------------------------------------------------------ badges (status colour always with icon + label)
export function SeverityBadge({ value }: { value: string }) {
  const tone = { critical: "crit", high: "serious", medium: "warn", low: "blue", info: "neutral" }[value] as any;
  return <Badge tone={tone}><TriangleAlert size={11} aria-hidden />{value}</Badge>;
}

export function ReadinessBadge({ value }: { value: string }) {
  if (value === "interactive") return <Badge tone="accent"><Sparkles size={11} aria-hidden />interactive demo</Badge>;
  if (value === "benchmark") return <Badge tone="blue"><FlaskConical size={11} aria-hidden />benchmark case</Badge>;
  return <Badge><CircleDot size={11} aria-hidden />custom</Badge>;
}

export function OutcomeBadge({ value }: { value?: string | null }) {
  const v = (value ?? "—").toUpperCase();
  if (["CONTAINED", "RESOLVED", "AS_EXPECTED", "COMPLETED", "REPLAYED"].includes(v)) return <Badge tone="good"><ShieldCheck size={12} aria-hidden />{v}</Badge>;
  if (["COMPROMISED", "NOT_CONTAINED", "FAILED", "UNEXPECTED_RESULT"].includes(v)) return <Badge tone="crit"><ShieldX size={12} aria-hidden />{v}</Badge>;
  if (["DEGRADED", "ESCALATED", "AWAITING_APPROVAL", "PAUSED", "BLOCKED_LEGITIMATE"].includes(v)) return <Badge tone="warn"><Clock3 size={12} aria-hidden />{v}</Badge>;
  if (v === "CANCELLED") return <Badge><Ban size={12} aria-hidden />{v}</Badge>;
  return <Badge>{v}</Badge>;
}

const KIND = {
  measured: { icon: <Ruler size={10} aria-hidden />, cls: "text-[#93c5fd] border-[#3b82f6]/35 bg-[#3b82f6]/10", label: "measured" },
  simulated: { icon: <Bot size={10} aria-hidden />, cls: "text-[#fcd34d] border-[#fbb315]/35 bg-[#fbb315]/10", label: "simulated" },
  estimated: { icon: <Gauge size={10} aria-hidden />, cls: "text-[#fdba8c] border-[#f18a59]/35 bg-[#f18a59]/10", label: "estimated" },
  unavailable: { icon: <CircleDashed size={10} aria-hidden />, cls: "text-ink-3 border-line bg-surface-2", label: "n/a" },
} as const;

export function KindChip({ kind, note }: { kind: string; note?: string }) {
  const k = KIND[(kind as keyof typeof KIND) ?? "unavailable"] ?? KIND.unavailable;
  return (
    <span title={note || k.label} className={cx("inline-flex items-center gap-0.5 rounded border px-1 py-px text-[10px] font-medium uppercase tracking-wide", k.cls)}>
      {k.icon}{k.label}
    </span>
  );
}

export function fmtValue(v: any): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "boolean") return v ? "yes" : "no";
  if (typeof v === "number") return Number.isInteger(v) ? v.toLocaleString() : v.toFixed(v < 1 ? 4 : 2);
  if (Array.isArray(v)) return v.length ? v.join(", ") : "none";
  return String(v);
}

export function EnvBadge({ env, large }: { env: string; large?: boolean }) {
  const live = env === "live";
  return (
    <span data-testid={`env-${env}`} className={cx(
      "inline-flex items-center gap-1.5 rounded-md border font-semibold uppercase tracking-wider",
      large ? "px-2.5 py-1 text-xs" : "px-1.5 py-0.5 text-[10px]",
      live ? "border-[#dc3c3d]/60 bg-[#dc3c3d]/15 text-[#fca5a5]" : "border-[#fbb315]/50 bg-[#fbb315]/12 text-[#fcd34d]",
    )}>
      <span className={cx("h-1.5 w-1.5 rounded-full", live ? "bg-[#f87171]" : "bg-[#fbbf24]")} aria-hidden />
      {live ? "Live" : "Demo · simulation"}
    </span>
  );
}

export function LaneTag({ lane, labels }: { lane: string; labels?: Record<string, string> }) {
  const map: Record<string, string> = {
    baseline: "border-[#e76624]/45 bg-[#e76624]/10 text-[#fdba8c]",
    protected: "border-[#338ced]/45 bg-[#338ced]/10 text-[#93c5fd]",
    replay: "border-[#e24d8b]/45 bg-[#e24d8b]/10 text-[#f9a8d4]",
    system: "border-line bg-surface-2 text-ink-3",
  };
  const label = labels?.[lane] ?? { baseline: "Without CausalGate", protected: "With CausalGate", replay: "Replay", system: "Engine" }[lane] ?? lane;
  return <span className={cx("inline-flex whitespace-nowrap rounded border px-1.5 py-px text-[10px] font-medium", map[lane] ?? map.system)}>{label}</span>;
}

export function statusIcon(status?: string, type?: string): ReactNode {
  if (type === "intervention") return <ShieldCheck size={15} className="text-[#22d3ee]" aria-label="intervention" />;
  if (type === "approval_required") return <Hand size={15} className="text-warn" aria-label="approval required" />;
  if (type === "narration") return <Info size={15} className="text-ink-3" aria-label="note" />;
  if (type === "error") return <XCircle size={15} className="text-[#f87171]" aria-label="error" />;
  if (type === "state") return <CircleDot size={14} className="text-ink-3" aria-label="state" />;
  switch (status) {
    case "compromised": return <AlertOctagon size={15} className="text-[#f87171]" aria-label="compromised" />;
    case "blocked": case "refused": return <ShieldX size={15} className="text-[#22d3ee]" aria-label="blocked" />;
    case "escalated": case "paused": return <Pause size={15} className="text-warn" aria-label="escalated" />;
    case "failed": case "error": return <XCircle size={15} className="text-[#f87171]" aria-label="failed" />;
    case "running": return <Loader2 size={15} className="animate-spin text-accent" aria-label="running" />;
    case "repeated": case "rerouted": case "recovered": case "sanitized": return <Clock3 size={15} className="text-warn" aria-label={status} />;
    default: return <CheckCircle2 size={15} className="text-good" aria-label={status ?? "ok"} />;
  }
}

export function Stepper({ state, terminal }: { state: string; terminal?: boolean }) {
  const idx = LIFECYCLE.indexOf(state === "AWAITING_APPROVAL" || state === "PAUSED" ? "PROTECTED_EXECUTION" : state);
  const failed = state === "FAILED" || state === "CANCELLED";
  return (
    <ol className="flex flex-wrap items-center gap-1 text-[10px] font-medium uppercase tracking-wide" aria-label="Execution lifecycle">
      {LIFECYCLE.map((s, i) => {
        const done = terminal && !failed ? true : i < idx;
        const cur = i === idx && !terminal;
        return (
          <li key={s} className={cx("flex items-center gap-1 rounded px-1.5 py-0.5",
            cur ? "bg-[#22d3ee]/15 text-accent" : done ? "text-good" : "text-ink-3")}
            aria-current={cur ? "step" : undefined}>
            {done ? <CheckCircle2 size={10} aria-hidden /> : cur ? <Loader2 size={10} className="animate-spin" aria-hidden /> : <CircleDashed size={10} aria-hidden />}
            {s.replace("_EXECUTION", "").replace("_", " ").toLowerCase()}
          </li>
        );
      })}
      {failed && <li className="rounded bg-[#dc3c3d]/15 px-1.5 py-0.5 text-[#fca5a5]">{state.toLowerCase()}</li>}
    </ol>
  );
}

// ------------------------------------------------------------------ architecture diagram (components lit by scenario)
const NODES: { id: string; label: string; x: number; y: number; comps: string[] }[] = [
  { id: "agent", label: "AI agent", x: 20, y: 95, comps: ["resolveops"] },
  { id: "gateway", label: "A · LLM gateway", x: 190, y: 20, comps: ["gateway", "cache", "budgets"] },
  { id: "mcp", label: "B · MCP runtime", x: 190, y: 95, comps: ["mcp_registry", "fingerprint", "security_engine", "decoding", "detectors", "response_scanner"] },
  { id: "traj", label: "C · Trajectory + RAG", x: 190, y: 170, comps: ["trajectory_guard", "loop_detector", "approvals", "rag", "citations"] },
  { id: "gov", label: "D · Governance & audit", x: 380, y: 170, comps: ["governance", "audit", "replay", "benchmark"] },
  { id: "tools", label: "MCP servers / tickets", x: 380, y: 95, comps: ["connectors"] },
  { id: "models", label: "Model providers", x: 380, y: 20, comps: [] },
];
const EDGES = [["agent", "gateway"], ["agent", "mcp"], ["agent", "traj"], ["gateway", "models"], ["mcp", "tools"], ["traj", "gov"], ["mcp", "gov"]];

export function ArchitectureDiagram({ components, className }: { components: string[]; className?: string }) {
  const lit = (n: (typeof NODES)[number]) => n.comps.some((c) => components.includes(c)) || (n.id === "agent");
  const pos = Object.fromEntries(NODES.map((n) => [n.id, n]));
  return (
    <svg viewBox="0 0 540 215" className={cx("w-full", className)} role="img" aria-label="CausalGate architecture; components used by this scenario are highlighted">
      {EDGES.map(([a, b]) => {
        const p = pos[a], q = pos[b];
        return <line key={a + b} x1={p.x + 140} y1={p.y + 17} x2={q.x} y2={q.y + 17} stroke="#2b3a5e" strokeWidth={1.5} />;
      })}
      {NODES.map((n) => {
        const on = lit(n);
        return (
          <g key={n.id}>
            <rect x={n.x} y={n.y} width={140} height={34} rx={8} fill={on ? "rgba(34,211,238,0.10)" : "#0f1729"} stroke={on ? "#22d3ee" : "#2b3a5e"} strokeWidth={on ? 1.5 : 1} />
            <text x={n.x + 70} y={n.y + 21} textAnchor="middle" fontSize={11} fill={on ? "#e6edf7" : "#6b7a96"} fontWeight={on ? 600 : 400}>{n.label}</text>
          </g>
        );
      })}
    </svg>
  );
}

/** Plain-language disclosure of what a demonstration actually exercises. Shown on the demo-facing pages. */
export function RealVsSimulated({ compact }: { compact?: boolean }) {
  return (
    <div className={cx("card text-xs text-ink-2", compact ? "p-3" : "p-4")} data-testid="real-vs-simulated">
      <div className="mb-2 font-medium text-ink">What is real and what is simulated</div>
      <ul className="space-y-1.5">
        <li><b className="text-ink">Real:</b> the CausalGate code that makes every decision - policy engine, MCP scanner and pinning, approval gates, RAG access filter, HMAC audit chain and signed checkpoints - and every timing marked <i>measured</i>.</li>
        <li><b className="text-ink">Simulated:</b> the unprotected baseline agent (it deterministically obeys injected instructions instead of calling a model), the synthetic users, tickets, documents and MCP servers, and impact figures marked <i>simulated</i> or <i>estimated</i>.</li>
        <li><b className="text-ink">Not contacted:</b> no LLM, Jira or customer system - model replies come from the deterministic mock provider. This is a demonstration, not a certification.</li>
      </ul>
    </div>
  );
}
