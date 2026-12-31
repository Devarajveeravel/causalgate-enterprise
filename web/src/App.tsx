import {
  Activity, BarChart3, BatteryMedium, BookLock, Bot, Cpu, Crosshair, FlaskConical, History, Infinity as Loop, Radio, ReceiptText, SlidersHorizontal, Gauge, GitCompareArrows, Landmark, Layers, LifeBuoy, LogOut, Menu, Settings as SettingsIcon,
  ShieldHalf, Swords, Theater, X,
} from "lucide-react";
import { lazy, Suspense, useEffect, useState, type ReactNode } from "react";
import { NavLink, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { EnvSwitch } from "./components/EnvSwitch";
import { cx, Loading } from "./components/ui";
import { api, STATIC_DEMO } from "./lib/api";
import { useAuth } from "./lib/auth";
import Login from "./pages/Login";

// Route-level code splitting: each page (and heavy dependencies such as the chart library) loads on first visit.
const AgentMonitor = lazy(() => import("./pages/AgentMonitor"));
const AttackLab = lazy(() => import("./pages/AttackLab"));
const Benchmark = lazy(() => import("./pages/Benchmark"));
const Gateway = lazy(() => import("./pages/Gateway"));
const Interview = lazy(() => import("./pages/Interview"));
const ScenarioDetail = lazy(() => import("./pages/ScenarioDetail"));
const ScenarioRun = lazy(() => import("./pages/ScenarioRun"));
const Scenarios = lazy(() => import("./pages/Scenarios"));
const Governance = lazy(() => import("./pages/Governance"));
const Knowledge = lazy(() => import("./pages/Knowledge"));
const McpSecurity = lazy(() => import("./pages/McpSecurity"));
const Overview = lazy(() => import("./pages/Overview"));
const Replay = lazy(() => import("./pages/Replay"));
const ResolveOps = lazy(() => import("./pages/ResolveOps"));
const Settings = lazy(() => import("./pages/Settings"));
const Sso = lazy(() => import("./pages/Sso"));
const Playground = lazy(() => import("./pages/Playground"));
const LiveStream = lazy(() => import("./pages/LiveStream"));
const Evaluation = lazy(() => import("./pages/Evaluation"));
const Assurance = lazy(() => import("./pages/Assurance"));
const RedTeam = lazy(() => import("./pages/RedTeam"));
const TimeMachine = lazy(() => import("./pages/TimeMachine"));
const Receipts = lazy(() => import("./pages/Receipts"));
const Autonomy = lazy(() => import("./pages/Autonomy"));

export const NAV: { to: string; label: string; icon: ReactNode; el: ReactNode; group?: string }[] = [
  { to: "/", label: "Overview", icon: <Gauge size={16} />, el: <Overview /> },
  { to: "/assurance", label: "Loop overview", icon: <Loop size={16} />, el: <Assurance />, group: "Assurance loop" },
  { to: "/red-team", label: "Red team", icon: <Crosshair size={16} />, el: <RedTeam />, group: "Assurance loop" },
  { to: "/time-machine", label: "Policy impact", icon: <History size={16} />, el: <TimeMachine />, group: "Assurance loop" },
  { to: "/receipts", label: "Decision receipts", icon: <ReceiptText size={16} />, el: <Receipts />, group: "Assurance loop" },
  { to: "/autonomy", label: "Autonomy budgets", icon: <BatteryMedium size={16} />, el: <Autonomy />, group: "Assurance loop" },
  { to: "/gateway", label: "LLM gateway", icon: <Cpu size={16} />, el: <Gateway />, group: "Runtime protection" },
  { to: "/mcp", label: "MCP security", icon: <ShieldHalf size={16} />, el: <McpSecurity />, group: "Runtime protection" },
  { to: "/knowledge", label: "Knowledge access", icon: <BookLock size={16} />, el: <Knowledge />, group: "Runtime protection" },
  { to: "/live", label: "Live decisions", icon: <Radio size={16} />, el: <LiveStream />, group: "Monitoring" },
  { to: "/agents", label: "Agent runs", icon: <Bot size={16} />, el: <AgentMonitor />, group: "Monitoring" },
  { to: "/replay", label: "Run replay", icon: <GitCompareArrows size={16} />, el: <Replay />, group: "Monitoring" },
  { to: "/scenarios", label: "Scenario library", icon: <Layers size={16} />, el: <Scenarios />, group: "Testing" },
  { to: "/attack-lab", label: "Attack lab", icon: <Swords size={16} />, el: <AttackLab />, group: "Testing" },
  { to: "/playground", label: "Policy playground", icon: <SlidersHorizontal size={16} />, el: <Playground />, group: "Testing" },
  { to: "/resolveops", label: "Support agent", icon: <LifeBuoy size={16} />, el: <ResolveOps />, group: "Testing" },
  { to: "/benchmarks", label: "Benchmarks", icon: <FlaskConical size={16} />, el: <Benchmark />, group: "Testing" },
  { to: "/evaluation", label: "Evaluations", icon: <BarChart3 size={16} />, el: <Evaluation />, group: "Testing" },
  { to: "/governance", label: "Governance", icon: <Landmark size={16} />, el: <Governance />, group: "Administration" },
  { to: "/settings", label: "Settings", icon: <SettingsIcon size={16} />, el: <Settings />, group: "Administration" },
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
  const { me, ready, logout, env } = useAuth();
  const [open, setOpen] = useState(false);
  const [deployEnv, setDeployEnv] = useState<string>("");
  const loc = useLocation();
  useEffect(() => setOpen(false), [loc.pathname]);
  useEffect(() => {
    // The badge shows the deployment's own profile (a public demo is "production" even though its demo plane runs
    // with simulation settings). The static GitHub Pages build has no deployment at all - the health slot already
    // says "static snapshot" - so no badge there.
    if (STATIC_DEMO) return;
    if (me)
      api<{ env: string; deployment_env?: string }>("/api/settings")
        .then((s) => setDeployEnv(s.deployment_env ?? s.env))
        .catch(() => setDeployEnv(""));
  }, [me]);

  if (loc.pathname === "/sso") return <Suspense fallback={<Loading />}><Sso /></Suspense>;
  if (!ready) return <div className="p-10"><Loading rows={4} /></div>;
  if (!me) return <Login />;
  if (loc.pathname === "/interview") return <Suspense fallback={<Loading />}><Interview /></Suspense>;
  const live = env === "live";

  return (
    <div className={cx("app-glow flex min-h-full", live && "border-t-[3px] border-crit")} data-env={env}>
      <aside className={cx("fixed inset-y-0 left-0 z-40 w-64 border-r border-line bg-[#0c1224]/95 backdrop-blur transition-transform lg:translate-x-0", open ? "translate-x-0" : "-translate-x-full")}>
        <div className="flex h-16 items-center gap-2.5 border-b border-line px-5">
          <div className="grid h-8 w-8 place-items-center rounded-lg bg-gradient-to-br from-accent to-accent-2 text-on-accent"><Activity size={17} strokeWidth={2.5} /></div>
          <div>
            <div className="font-display text-sm font-semibold">CausalGate</div>
            <div className="text-[11px] text-ink-3">Enterprise</div>
          </div>
          <button className="ml-auto lg:hidden" onClick={() => setOpen(false)} aria-label="Close navigation"><X size={18} /></button>
        </div>
        <nav className="absolute inset-x-0 top-16 bottom-[84px] space-y-0.5 overflow-y-auto p-3" aria-label="Primary">
          <NavLink to="/interview" className="mb-2 flex items-center gap-2.5 rounded-lg border border-accent/30 bg-accent/[0.06] px-3 py-2 text-sm text-accent hover:bg-accent/15">
            <Theater size={16} />Guided demo
          </NavLink>
          {NAV.map((n, i) => (
            <div key={n.to}>
            {n.group && NAV[i - 1]?.group !== n.group && <div className="mt-4 px-3 pb-1 text-[11px] font-medium text-ink-3">{n.group}</div>}
            <NavLink to={n.to} end={n.to === "/"}
              className={({ isActive }) => cx("relative flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors",
                isActive ? "bg-accent/10 text-accent before:absolute before:inset-y-2 before:left-0 before:w-[3px] before:rounded-full before:bg-accent" : "text-ink-2 hover:bg-surface-2 hover:text-ink")}>
              {n.icon}{n.label}
            </NavLink>
            </div>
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
        <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-line bg-[#0b1122]/80 px-4 backdrop-blur lg:px-8">
          <button className="lg:hidden" onClick={() => setOpen(true)} aria-label="Open navigation"><Menu size={20} /></button>
          <div className="hidden text-sm text-ink-3 md:block">The Security &amp; Governance Control Plane for Autonomous AI Agents</div>
          <div className="ml-auto flex items-center gap-4">
            {deployEnv && <span className="hidden rounded-md border border-line-strong px-2 py-0.5 text-[11px] uppercase tracking-wide text-ink-2 sm:inline" title="Deployment profile">{deployEnv}</span>}
            {!STATIC_DEMO && !me?.public_demo_visitor && <EnvSwitch />}
            <HealthDot />
          </div>
        </header>
        {live && (
          <div className="border-b border-crit/40 bg-crit/10 px-4 py-1.5 text-center text-xs font-medium text-crit-ink lg:px-8" data-testid="live-banner">
            LIVE ENVIRONMENT - real control plane, real audit events and approvals. Scenario runs are restricted to read-only checks.
          </div>
        )}
        {me?.public_demo_visitor && (
          <div className="border-b border-accent/30 bg-accent/8 px-4 py-2 text-center text-xs text-accent lg:px-8" data-testid="public-demo-banner">
            Public demo - the shared workspace is read-only for visitors. Scenario runs and benchmark runs execute in your own throwaway sandboxes and are visible only to you.
          </div>
        )}
        {STATIC_DEMO && (
          <div className="border-b border-warn/30 bg-warn/8 px-4 py-2 text-center text-xs text-warn-ink lg:px-8">
            Static demonstration: every view shows data recorded from a real CausalGate run. Actions are disabled - run the backend locally to use them.
          </div>
        )}
        <main className="mx-auto w-full max-w-[1500px] flex-1 p-4 lg:p-8">
          <Suspense fallback={<Loading />}>
          <Routes>
            {NAV.map((n) => <Route key={n.to} path={n.to} element={n.el} />)}
            <Route path="/scenarios/run/:id" element={<ScenarioRun />} />
            <Route path="/scenarios/:id" element={<ScenarioDetail />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
          </Suspense>
        </main>
      </div>
    </div>
  );
}
