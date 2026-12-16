import { Activity, ArrowRight } from "lucide-react";
import { useState } from "react";
import { Badge, ErrorBox, Loading } from "../components/ui";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";

interface DemoUser { username: string; display_name: string; role: string; department: string; clearance: number }

export default function Login() {
  const { login } = useAuth();
  const users = useApi<DemoUser[]>("/api/auth/demo-users");
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const go = async (u: string) => {
    setBusy(u);
    setErr(null);
    try { await login(u); } catch (e) { setErr(e instanceof Error ? e.message : String(e)); } finally { setBusy(null); }
  };
  return (
    <div className="app-glow grid min-h-full place-items-center p-6">
      <div className="w-full max-w-2xl">
        <div className="mb-8 flex items-center gap-3">
          <div className="grid h-11 w-11 place-items-center rounded-xl bg-gradient-to-br from-[#22d3ee] to-[#3b82f6] text-[#04121a]"><Activity size={22} strokeWidth={2.5} /></div>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">CausalGate Enterprise</h1>
            <p className="text-sm text-ink-2">Choose a synthetic demo identity. Every permission is enforced server-side.</p>
          </div>
        </div>
        {users.error && <ErrorBox error={`Cannot reach the API: ${users.error}`} onRetry={users.reload} />}
        {users.loading && <Loading rows={5} />}
        {users.data && users.data.length === 0 && <ErrorBox error="Demo login is disabled on this server (CG_DEMO_MODE=false). Use `causalgate auth issue-token`." />}
        <div className="grid gap-2 sm:grid-cols-2">
          {users.data?.map((u) => (
            <button key={u.username} onClick={() => go(u.username)} disabled={!!busy} data-testid={`login-${u.username}`}
              className="card flex items-center justify-between p-4 text-left transition-colors hover:border-[#22d3ee]/50 disabled:opacity-60">
              <div>
                <div className="font-medium">{u.display_name}</div>
                <div className="mt-1 flex flex-wrap gap-1"><Badge tone="accent">{u.role}</Badge><Badge>{u.department}</Badge><Badge>clearance {u.clearance}</Badge></div>
              </div>
              <ArrowRight size={16} className={busy === u.username ? "animate-pulse text-accent" : "text-ink-3"} />
            </button>
          ))}
        </div>
        {err && <div className="mt-4"><ErrorBox error={err} /></div>}
      </div>
    </div>
  );
}
