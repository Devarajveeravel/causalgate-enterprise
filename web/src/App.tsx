import {
  Activity, BookLock, Bot, Cpu, FlaskConical, Gauge, GitCompareArrows, Landmark, LifeBuoy, LogOut, Menu, Settings as SettingsIcon,
  ShieldHalf, Swords, X,
} from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { NavLink, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { cx, Loading } from "./components/ui";
import { api, STATIC_DEMO } from "./lib/api";
import { useAuth } from "./lib/auth";
import AgentMonitor from "./pages/AgentMonitor";
import AttackLab from "./pages/AttackLab";
import Benchmark from "./pages/Benchmark";
import Gateway from "./pages/Gateway";
import Governance from "./pages/Governance";
import Knowledge from "./pages/Knowledge";
import Login from "./pages/Login";
import McpSecurity from "./pages/McpSecurity";
import Overview from "./pages/Overview";
import Replay from "./pages/Replay";
import ResolveOps from "./pages/ResolveOps";
import Settings from "./pages/Settings";

export const NAV: { to: string; label: string; icon: ReactNode; el: ReactNode }[] = [
  { to: "/", label: "Overview", icon: <Gauge size={16} />, el: <Overview /> },
  { to: "/gateway", label: "LLM Gateway", icon: <Cpu size={16} />, el: <Gateway /> },
  { to: "/mcp", label: "MCP Security", icon: <ShieldHalf size={16} />, el: <McpSecurity /> },
  { to: "/agents", label: "Agent Monitor", icon: <Bot size={16} />, el: <AgentMonitor /> },
  { to: "/attack-lab", label: "Security Attack Lab", icon: <Swords size={16} />, el: <AttackLab /> },
  { to: "/knowledge", label: "Knowledge & RAG", icon: <BookLock size={16} />, el: <Knowledge /> },
  { to: "/replay", label: "Replay Debugger", icon: <GitCompareArrows size={16} />, el: <Replay /> },
  { to: "/governance", label: "Governance", icon: <Landmark size={16} />, el: <Governance /> },
  { to: "/benchmarks", label: "Benchmark Center", icon: <FlaskConical size={16} />, el: <Benchmark /> },
  { to: "/resolveops", label: "ResolveOps", icon: <LifeBuoy size={16} />, el: <ResolveOps /> },
  { to: "/settings", label: "Settings", icon: <SettingsIcon size={16} />, el: <Settings /> },
];

function HealthDot() {
  const [ok, setOk] = useState<boolean | null>(null);
  useEffect(() => {
    if (STATIC_DEMO) return;
    const check = () => fetch("/health").then((r) => setOk(r.ok)).catch(() => setOk(false));
    check();
    const t = setInterval(check, 15000);
    return () => clearInterval(t);
  }, []);
  if (STATIC_DEMO) return <span className="text-xs text-ink-3">static snapshot</span>;
  return (
    <span className="flex items-center gap-1.5 text-xs text-ink-2" data-testid="health">
      <span className={cx("h-2 w-2 rounded-full", ok == null ? "bg-ink-3" : ok ? "bg-good" : "bg-crit")} aria-hidden />
      {ok == null ? "checking" : ok ? "API healthy" : "API unreachable"}
    </span>
  );
}

export default function App() {
  const { me, ready, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const [env, setEnv] = useState<string>("");
  const loc = useLocation();
  useEffect(() => setOpen(false), [loc.pathname]);
  useEffect(() => {
    if (me) api<{ env: string }>("/api/settings").then((s) => setEnv(s.env)).catch(() => setEnv(""));
  }, [me]);

  if (!ready) return <div className="p-10"><Loading rows={4} /></div>;
  if (!me) return <Login />;

  return (
    <div className="app-glow flex min-h-full">
      <aside className={cx("fixed inset-y-0 left-0 z-40 w-64 border-r border-line bg-[#080e1c]/95 backdrop-blur transition-transform lg:translate-x-0", open ? "translate-x-0" : "-translate-x-full")}>
        <div className="flex h-16 items-center gap-2.5 border-b border-line px-5">
          <div className="grid h-8 w-8 place-items-center rounded-lg bg-gradient-to-br from-[#22d3ee] to-[#3b82f6] text-[#04121a]"><Activity size={17} strokeWidth={2.5} /></div>
          <div>
            <div className="text-sm font-semibold tracking-tight">CausalGate</div>
            <div className="text-[10px] uppercase tracking-[0.18em] text-ink-3">Enterprise</div>
          </div>
          <button className="ml-auto lg:hidden" onClick={() => setOpen(false)} aria-label="Close navigation"><X size={18} /></button>
        </div>
        <nav className="space-y-0.5 p-3" aria-label="Primary">
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.to === "/"}
              className={({ isActive }) => cx("flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors",
                isActive ? "bg-[#22d3ee]/10 text-accent" : "text-ink-2 hover:bg-surface-2 hover:text-ink")}>
              {n.icon}{n.label}
            </NavLink>
          ))}
        </nav>
        <div className="absolute inset-x-0 bottom-0 border-t border-line p-4">
          <div className="text-xs text-ink-3">Signed in as</div>
          <div className="mt-0.5 flex items-center justify-between">
            <div>
              <div className="text-sm font-medium" data-testid="whoami">{me.display_name}</div>
              <div className="text-[11px] text-ink-3">{me.role} · {me.department} · clearance {me.clearance}</div>
            </div>
            {!STATIC_DEMO && <button onClick={logout} className="rounded-md p-1.5 text-ink-3 hover:bg-surface-2 hover:text-ink" aria-label="Switch identity"><LogOut size={15} /></button>}
          </div>
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col lg:pl-64">
        <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-line bg-[#070c18]/80 px-4 backdrop-blur lg:px-8">
          <button className="lg:hidden" onClick={() => setOpen(true)} aria-label="Open navigation"><Menu size={20} /></button>
          <div className="text-sm text-ink-3">The Security &amp; Governance Control Plane for Autonomous AI Agents</div>
          <div className="ml-auto flex items-center gap-4">
            {env && <span className="rounded-md border border-line-strong px-2 py-0.5 text-[11px] uppercase tracking-wide text-ink-2">{env}</span>}
            <HealthDot />
          </div>
        </header>
        {STATIC_DEMO && (
          <div className="border-b border-[#fbb315]/30 bg-[#fbb315]/8 px-4 py-2 text-center text-xs text-[#fcd34d] lg:px-8">
            Static demonstration: every view shows data recorded from a real CausalGate run. Actions are disabled - run the backend locally to use them.
          </div>
        )}
        <main className="mx-auto w-full max-w-[1500px] flex-1 p-4 lg:p-8">
          <Routes>
            {NAV.map((n) => <Route key={n.to} path={n.to} element={n.el} />)}
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
