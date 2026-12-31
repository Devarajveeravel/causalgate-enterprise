import { ArrowRight, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import type { ReactNode } from "react";
import { MODE_COLOR, MODE_LABEL, VERDICTS, type Action, type Mode } from "../lib/assurance";
import { cx, DecisionBadge } from "./ui";

/** Radial gauge for one agent's remaining autonomy budget. The two threshold ticks mark where the mode changes. */
export function BudgetGauge({ percent, mode, size = 96, supervisedBelow = 60, approvalBelow = 25 }: {
  percent: number; mode: Mode; size?: number; supervisedBelow?: number; approvalBelow?: number;
}) {
  const r = 40, c = 2 * Math.PI * r, sweep = 0.75;
  const tick = (p: number) => {
    const a = (135 + 270 * (p / 100)) * (Math.PI / 180);
    return { x1: 50 + Math.cos(a) * 34, y1: 50 + Math.sin(a) * 34, x2: 50 + Math.cos(a) * 47, y2: 50 + Math.sin(a) * 47 };
  };
  return (
    <svg width={size} height={size} viewBox="0 0 100 100" role="img" aria-label={`${Math.round(percent)}% budget left, ${MODE_LABEL[mode]}`}>
      <circle cx={50} cy={50} r={r} fill="none" stroke="#212e4f" strokeWidth={7} strokeDasharray={`${c * sweep} ${c}`} transform="rotate(135 50 50)" strokeLinecap="round" />
      <circle cx={50} cy={50} r={r} fill="none" stroke={MODE_COLOR[mode]} strokeWidth={7} strokeLinecap="round" transform="rotate(135 50 50)"
        strokeDasharray={`${Math.max(0.5, (c * sweep * percent) / 100)} ${c}`} style={{ filter: `drop-shadow(0 0 5px ${MODE_COLOR[mode]}66)` }} />
      {[supervisedBelow, approvalBelow].map((p) => <line key={p} {...tick(p)} stroke="#8995b2" strokeWidth={1.2} />)}
      <text x={50} y={53} textAnchor="middle" fill="#ebf0fa" fontSize={20} fontWeight={600} style={{ fontStretch: "115%" }}>{Math.round(percent)}</text>
      <text x={50} y={68} textAnchor="middle" fill="#8995b2" fontSize={8.5}>of 100</text>
    </svg>
  );
}

export function VerdictBanner({ verdict, children }: { verdict: string; children?: ReactNode }) {
  const v = VERDICTS[verdict] ?? { label: verdict, tone: "neutral" as const, detail: "" };
  const Icon = v.tone === "good" ? ShieldCheck : v.tone === "crit" ? ShieldAlert : ShieldQuestion;
  const cls = {
    good: "border-good/40 bg-good/[0.07] text-good-ink glow-allow",
    warn: "border-warn/40 bg-warn/[0.07] text-warn-ink glow-hold",
    crit: "border-crit/45 bg-crit/[0.08] text-crit-ink glow-stop",
    neutral: "border-line-strong bg-surface-2 text-ink-2",
  }[v.tone];
  return (
    <div className={cx("flex items-start gap-3 rounded-xl border px-4 py-3", cls)} data-testid="verdict">
      <Icon size={20} className="mt-0.5 shrink-0" aria-hidden />
      <div>
        <div className="font-display text-base font-semibold">{v.label}</div>
        <div className="text-sm text-ink-2">{v.detail}</div>
        {children}
      </div>
    </div>
  );
}

export function Change({ before, after }: { before: Action; after: Action }) {
  return <span className="inline-flex items-center gap-1.5"><DecisionBadge value={before} /><ArrowRight size={13} className="text-ink-3" aria-label="becomes" /><DecisionBadge value={after} /></span>;
}

const show = (v: unknown) => (v === undefined ? "—" : typeof v === "string" ? v : JSON.stringify(v));

export function DiffList({ diff, empty = "No changes." }: { diff: { path: string; change?: string; old?: unknown; new?: unknown }[]; empty?: string }) {
  if (!diff.length) return <p className="text-sm text-ink-3">{empty}</p>;
  return (
    <ul className="space-y-1.5 text-sm">
      {diff.map((d) => (
        <li key={d.path} className="rounded-lg border border-line bg-surface-0 px-3 py-2">
          <div className="font-mono text-xs text-accent">{d.path}</div>
          <div className="mt-1 flex min-w-0 flex-wrap items-center gap-2 font-mono text-xs">
            <span className="min-w-0 break-all text-crit-ink line-through decoration-crit-ink/50">{d.change === "added" ? "not set" : show(d.old)}</span>
            <ArrowRight size={12} className="text-ink-3" aria-label="becomes" />
            <span className="min-w-0 break-all text-good-ink">{d.change === "removed" ? "removed" : show(d.new)}</span>
          </div>
        </li>
      ))}
    </ul>
  );
}

/** A horizontal proportion bar list (count by key) with values printed in text, never colour alone. */
export function CountBars({ data, color = "#8f9bff" }: { data: Record<string, number>; color?: string }) {
  const max = Math.max(1, ...Object.values(data));
  const rows = Object.entries(data);
  if (!rows.length) return <p className="text-sm text-ink-3">None.</p>;
  return (
    <ul className="space-y-2">
      {rows.map(([k, n]) => (
        <li key={k} className="grid grid-cols-[minmax(0,10rem)_1fr_2.5rem] items-center gap-3 text-sm">
          <span className="truncate font-mono text-xs text-ink-2" title={k}>{k}</span>
          <span className="h-2 rounded-full bg-surface-3"><span className="block h-2 rounded-full" style={{ width: `${(100 * n) / max}%`, background: color }} /></span>
          <span className="text-right tabular-nums text-ink">{n}</span>
        </li>
      ))}
    </ul>
  );
}
