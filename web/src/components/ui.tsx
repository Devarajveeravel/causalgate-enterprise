import { AlertTriangle, CheckCircle2, CircleSlash, Clock3, Inbox, Loader2, ShieldAlert, ShieldCheck } from "lucide-react";
import { useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { STATIC_DEMO } from "../lib/api";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

export function PageHeader({ title, subtitle, icon, actions }: { title: string; subtitle?: string; icon?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
      <div className="flex items-start gap-3">
        {icon && <div className="mt-0.5 rounded-xl border border-line bg-surface-2 p-2 text-accent">{icon}</div>}
        <div>
          <h1 className="text-2xl font-semibold text-ink">{title}</h1>
          {subtitle && <p className="mt-1 max-w-3xl text-sm text-ink-2">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Card({ title, subtitle, actions, children, className, pad = true }: {
  title?: ReactNode; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean;
}) {
  return (
    <section className={cx("card fade-in", className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-3">
          <div>
            {title && <h2 className="text-sm font-semibold text-ink">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-xs text-ink-3">{subtitle}</p>}
          </div>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={pad ? "p-4" : ""}>{children}</div>
    </section>
  );
}

export function Stat({ label, value, hint, icon, tone = "default" }: {
  label: string; value: ReactNode; hint?: ReactNode; icon?: ReactNode; tone?: "default" | "good" | "warn" | "crit" | "accent";
}) {
  const toneCls = { default: "text-ink", good: "text-good", warn: "text-warn", crit: "text-crit-ink", accent: "text-accent" }[tone];
  return (
    <div className="card fade-in p-4">
      <div className="flex items-center justify-between text-xs font-medium text-ink-3">
        <span>{label}</span>
        {icon && <span className="text-ink-3">{icon}</span>}
      </div>
      <div className={cx("mt-2 text-2xl font-semibold tabular-nums", toneCls)}>{value}</div>
      {hint && <div className="mt-1 text-xs text-ink-3">{hint}</div>}
    </div>
  );
}

type Tone = "neutral" | "good" | "warn" | "crit" | "accent" | "blue" | "serious";
const toneMap: Record<Tone, string> = {
  neutral: "bg-surface-3 text-ink-2 border-line-strong",
  good: "bg-good/12 text-good-ink border-good/35",
  warn: "bg-warn/12 text-warn-ink border-warn/35",
  crit: "bg-crit/14 text-crit-ink border-crit/40",
  serious: "bg-serious/14 text-serious-ink border-serious/40",
  accent: "bg-accent/10 text-accent border-accent/35",
  blue: "bg-accent-2/12 text-[#93c5fd] border-accent-2/35",
};

export function Badge({ children, tone = "neutral", className }: { children: ReactNode; tone?: Tone; className?: string }) {
  return (
    <span className={cx("inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[11px] font-medium", toneMap[tone], className)}>
      {children}
    </span>
  );
}

/** Status colours always ship with an icon + label (never colour alone). */
export function DecisionBadge({ value }: { value?: string | null }) {
  const v = (value ?? "—").toUpperCase();
  if (["ALLOW", "PASS", "PINNED", "ANSWERED", "COMPLETED", "CHAIN_VALID", "ELIGIBLE", "OK", "EXECUTED", "ACTIVE", "APPROVED", "PROMOTED"].includes(v))
    return <Badge tone="good" className="glow-allow"><CheckCircle2 size={12} aria-hidden />{v}</Badge>;
  if (["REQUIRE_APPROVAL", "AWAITING_APPROVAL", "PENDING", "ESCALATED", "NEEDS_INFO", "INSUFFICIENT_EVIDENCE", "SANITIZED", "RUNNING"].includes(v))
    return <Badge tone="warn" className="glow-hold"><Clock3 size={12} aria-hidden />{v}</Badge>;
  if (["BLOCK", "BLOCKED", "QUARANTINE", "QUARANTINED", "REJECTED", "FAILED", "ERROR", "LEAKED", "NOT_ELIGIBLE", "TAMPER_DETECTED"].includes(v))
    return <Badge tone="crit" className="glow-stop"><ShieldAlert size={12} aria-hidden />{v}</Badge>;
  return <Badge>{v}</Badge>;
}

export function Button({ children, variant = "secondary", busy, className, disabled, staticOk, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger"; busy?: boolean; /** usable in the read-only static demo */ staticOk?: boolean;
}) {
  const v = {
    primary: "bg-accent text-on-accent hover:bg-[#a9b2ff] border-transparent font-semibold",
    secondary: "bg-surface-2 text-ink border-line-strong hover:border-[#3a4a73] hover:bg-surface-3",
    ghost: "bg-transparent text-ink-2 border-transparent hover:bg-surface-2 hover:text-ink",
    danger: "bg-crit/15 text-crit-ink border-crit/40 hover:bg-crit/25",
  }[variant];
  const blocked = disabled || busy || (STATIC_DEMO && !staticOk);
  return (
    <button
      {...rest}
      disabled={blocked}
      title={STATIC_DEMO && !staticOk && !disabled ? "Requires a live backend (static demonstration mode)" : rest.title}
      className={cx("inline-flex items-center justify-center gap-1.5 rounded-lg border px-3 py-1.5 text-sm transition-colors disabled:cursor-not-allowed disabled:opacity-50", v, className)}
    >
      {busy && <Loader2 size={14} className="animate-spin" aria-hidden />}
      {children}
    </button>
  );
}

/** A purely client-side control (filters, tabs) - never disabled in static mode. */
export function LocalButton({ active, children, onClick, className }: { active?: boolean; children: ReactNode; onClick: () => void; className?: string }) {
  return (
    <button
      onClick={onClick}
      className={cx("rounded-lg border px-2.5 py-1 text-xs transition-colors", active ? "border-accent/50 bg-accent/10 text-accent" : "border-line bg-surface-2 text-ink-2 hover:text-ink", className)}
    >
      {children}
    </button>
  );
}

export function Loading({ rows = 3 }: { rows?: number }) {
  return (
    <div className="space-y-2" aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }).map((_, i) => <div key={i} className="skeleton h-9" />)}
    </div>
  );
}

export function ErrorBox({ error, onRetry }: { error: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex items-start gap-3 rounded-lg border border-crit/40 bg-crit/10 p-3 text-sm text-crit-ink">
      <AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden />
      <div className="flex-1">{error}</div>
      {onRetry && <button onClick={onRetry} className="text-xs underline">Retry</button>}
    </div>
  );
}

export function Empty({ title, hint, icon }: { title: string; hint?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-10 text-center">
      <div className="rounded-full border border-line bg-surface-2 p-3 text-ink-3">{icon ?? <Inbox size={18} />}</div>
      <div className="text-sm font-medium text-ink-2">{title}</div>
      {hint && <div className="max-w-md text-xs text-ink-3">{hint}</div>}
    </div>
  );
}

export function Table({ head, children, className, label }: { head: ReactNode[]; children: ReactNode; className?: string; label?: string }) {
  return (
    <div className={cx("overflow-x-auto", className)} tabIndex={0} role="region" aria-label={label ?? "Table (scrolls horizontally)"}>
      <table className="w-full border-collapse text-left text-sm">
        <thead>
          <tr className="border-b border-line text-xs font-medium text-ink-3">
            {head.map((h, i) => <th key={i} className="whitespace-nowrap px-3 py-2 font-medium">{h}</th>)}
          </tr>
        </thead>
        <tbody className="divide-y divide-line/70">{children}</tbody>
      </table>
    </div>
  );
}

export function Td({ children, className, mono }: { children: ReactNode; className?: string; mono?: boolean }) {
  return <td className={cx("px-3 py-2 align-top text-ink-2", mono && "font-mono text-xs", className)}>{children}</td>;
}

export function Json({ value, max = 320 }: { value: unknown; max?: number }) {
  return (
    <pre tabIndex={0} aria-label="JSON" className="overflow-auto rounded-lg border border-line bg-surface-0 p-3 font-mono text-[11px] leading-relaxed text-ink-2" style={{ maxHeight: max }}>
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block text-xs">
      <span className="mb-1 block font-medium text-ink-2">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-ink-3">{hint}</span>}
    </label>
  );
}

export const inputCls = "w-full rounded-lg border border-line-strong bg-surface-0 px-3 py-2 text-sm text-ink placeholder:text-ink-3 focus:border-accent focus:outline-none";

export function Tabs<T extends string>({ value, onChange, items }: { value: T; onChange: (v: T) => void; items: { id: T; label: ReactNode }[] }) {
  return (
    <div className="mb-4 flex flex-wrap gap-1 rounded-xl border border-line bg-surface-1 p-1" role="tablist">
      {items.map((it) => (
        <button key={it.id} role="tab" aria-selected={value === it.id} onClick={() => onChange(it.id)}
          className={cx("rounded-lg px-3 py-1.5 text-sm transition-colors", value === it.id ? "bg-surface-3 text-ink shadow-sm" : "text-ink-3 hover:text-ink-2")}>
          {it.label}
        </button>
      ))}
    </div>
  );
}

export function Notice({ children, tone = "accent" }: { children: ReactNode; tone?: "accent" | "warn" }) {
  return (
    <div className={cx("flex items-start gap-2 rounded-lg border p-3 text-xs", tone === "warn" ? "border-warn/35 bg-warn/8 text-warn-ink" : "border-accent/30 bg-accent/6 text-accent-ink")}>
      {tone === "warn" ? <AlertTriangle size={14} className="mt-0.5 shrink-0" /> : <ShieldCheck size={14} className="mt-0.5 shrink-0" />}
      <div>{children}</div>
    </div>
  );
}

export function ActionError({ error }: { error: string | null }) {
  if (!error) return null;
  return <p role="alert" className="mt-2 flex items-center gap-1.5 text-xs text-crit-ink"><CircleSlash size={12} />{error}</p>;
}

export function Collapsible({ title, children, defaultOpen = false }: { title: ReactNode; children: ReactNode; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="rounded-lg border border-line">
      <button onClick={() => setOpen(!open)} className="flex w-full items-center justify-between px-3 py-2 text-left text-xs text-ink-2 hover:text-ink">
        {title}<span className="text-ink-3">{open ? "−" : "+"}</span>
      </button>
      {open && <div className="border-t border-line p-3">{children}</div>}
    </div>
  );
}
