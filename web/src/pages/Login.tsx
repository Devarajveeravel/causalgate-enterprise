import { Activity, ArrowRight, KeyRound, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { EnvBadge, RealVsSimulated } from "../components/scenario";
import { Badge, Button, cx, ErrorBox, inputCls, Loading } from "../components/ui";
import { useAuth } from "../lib/auth";
import { apiBase } from "../lib/api";
import { useApi } from "../lib/hooks";

interface DemoUser { username: string; display_name: string; role: string; department: string; clearance: number }
interface EnvDesc { environments: { name: string; enabled: boolean; description: string }[] }

export default function Login() {
  const { login, loginWithToken, pendingEnv, env, cancelSwitch } = useAuth();
  const [tab, setTab] = useState<"demo" | "live">(pendingEnv ?? (env === "live" ? "live" : "demo"));
  const users = useApi<DemoUser[]>("/api/auth/demo-users");
  const envs = useApi<EnvDesc>("/api/environment");
  const sso = useApi<{ enabled: boolean; login_path: string | null }>("/api/auth/oidc/config");
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [token, setToken] = useState("");
  const go = async (u: string) => {
    setBusy(u);
    setErr(null);
    try { await login(u); } catch (e) { setErr(e instanceof Error ? e.message : String(e)); } finally { setBusy(null); }
  };
  const goLive = async () => {
    setBusy("live");
    setErr(null);
    try { await loginWithToken(token); } catch (e) { setErr(e instanceof Error ? e.message : String(e)); } finally { setBusy(null); }
  };
  const liveEnabled = envs.data?.environments.find((e) => e.name === "live")?.enabled ?? true;
  return (
    <div className="app-glow grid min-h-full place-items-center p-6">
      <div className="w-full max-w-2xl">
        <div className="mb-6 flex items-center gap-3">
          <div className="grid h-11 w-11 place-items-center rounded-xl bg-gradient-to-br from-[#22d3ee] to-[#3b82f6] text-[#04121a]"><Activity size={22} strokeWidth={2.5} /></div>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">CausalGate Enterprise</h1>
            <p className="text-sm text-ink-2">Two controlled environments, one product. Every permission is enforced server-side.</p>
          </div>
        </div>
        <div className={cx("mb-4 grid gap-2", liveEnabled ? "grid-cols-2" : "grid-cols-1")} role="tablist" aria-label="Environment">
          {(liveEnabled ? (["demo", "live"] as const) : (["demo"] as const)).map((e) => (
            <button key={e} role="tab" aria-selected={tab === e} onClick={() => setTab(e)} data-testid={`login-tab-${e}`}
              className={cx("card flex flex-col items-start gap-1 p-3 text-left", tab === e && (e === "live" ? "border-[#dc3c3d]/60" : "border-[#fbb315]/50"))}>
              <EnvBadge env={e} />
              <span className="text-xs text-ink-2">{e === "demo" ? (liveEnabled ? "Synthetic identities, data and tools. Safe to explore." : "Synthetic identities, data and tools. This deployment has no Live plane.") : "This deployment's real control plane. Operator token required."}</span>
            </button>
          ))}
        </div>
        {tab === "demo" && (
          <>
            {users.error && <ErrorBox error={`Cannot reach the API: ${users.error}`} onRetry={users.reload} />}
            {users.loading && <Loading rows={5} />}
            {users.data && users.data.length === 0 && <ErrorBox error="The demo environment is disabled on this deployment. Use a Live operator session." />}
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
            {users.data && users.data.length > 0 && <div className="mt-4"><RealVsSimulated compact /></div>}
          </>
        )}
        {tab === "live" && (
          <div className="card space-y-3 p-5">
            <div className="flex items-start gap-2 text-sm text-[#fca5a5]"><ShieldAlert size={16} className="mt-0.5 shrink-0" />
              <span>Live sessions are issued by an operator (demo identities are rejected cryptographically): <code className="text-ink">causalgate auth issue-token &lt;user&gt; --env live</code></span></div>
            {!liveEnabled && <ErrorBox error="The live environment is disabled on this deployment." />}
            {sso.data?.enabled && sso.data.login_path && liveEnabled && (
              <div className="rounded-lg border border-line p-3">
                <Button variant="primary" onClick={() => window.location.assign(`${apiBase}${sso.data!.login_path}?next=/`)} data-testid="sso-login">
                  <KeyRound size={14} />Sign in with SSO
                </Button>
                <p className="mt-2 text-xs text-ink-3">OpenID Connect (code flow + PKCE). Your CausalGate role decides what you can do; approver and admin roles require multi-factor authentication at your identity provider.</p>
              </div>
            )}
            <label className="block text-sm text-ink-2" htmlFor="live-token">Operator session token</label>
            <textarea id="live-token" className={cx(inputCls, "font-mono text-xs")} rows={3} value={token} onChange={(e) => setToken(e.target.value)} placeholder="cgs.…" data-testid="live-token" />
            <div className="flex items-center gap-2">
              <Button variant="danger" onClick={goLive} busy={busy === "live"} disabled={!token.trim() || !liveEnabled} data-testid="live-login"><KeyRound size={14} />Enter Live</Button>
              {pendingEnv && <Button variant="ghost" onClick={cancelSwitch}>Cancel switch</Button>}
            </div>
            <p className="text-xs text-ink-3">The token is kept in this tab's session storage only and sent as a bearer header; it never appears in URLs or logs.</p>
          </div>
        )}
        {err && <div className="mt-4"><ErrorBox error={err} /></div>}
      </div>
    </div>
  );
}
