import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { api, apiBase, ApiError, session, STATIC_DEMO, type EnvName } from "./api";

export interface Me {
  id: string;
  username: string;
  display_name: string;
  role: string;
  department: string;
  clearance: number;
  permissions: string[];
  environment?: EnvName;
  auth_method?: string;
  public_demo_visitor?: boolean;
  session_id?: string | null;
  mfa?: boolean;
}

interface AuthState {
  me: Me | null;
  ready: boolean;
  env: EnvName;
  /** environment the login screen should offer (set when the user asks to switch) */
  pendingEnv: EnvName | null;
  login: (username: string) => Promise<void>;
  loginWithToken: (token: string) => Promise<void>;
  /** redeem the one-time code the SSO callback put in the URL fragment; returns the path to continue to */
  completeSso: (code: string) => Promise<void>;
  logout: () => void;
  switchEnv: (target: EnvName) => Promise<"activated" | "needs_login">;
  cancelSwitch: () => void;
  can: (perm: string) => boolean;
}

const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [ready, setReady] = useState(false);
  const [env, setEnv] = useState<EnvName>(session.env);
  const [pendingEnv, setPendingEnv] = useState<EnvName | null>(null);

  const refresh = useCallback(async () => {
    if (!STATIC_DEMO && !session.token) {
      setMe(null);
      setReady(true);
      return;
    }
    try {
      const m = await api<Me>("/api/auth/me");
      setMe(m);
      if (m.environment) setEnv(m.environment);
    } catch {
      session.clear();
      setMe(null);
    } finally {
      setReady(true);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const onLogout = () => setMe(null);
    window.addEventListener("cg:logout", onLogout);
    return () => window.removeEventListener("cg:logout", onLogout);
  }, [refresh]);

  const login = useCallback(
    async (username: string) => {
      const res = await api<{ token: string }>("/api/auth/demo-login", { json: { username } });
      session.set(res.token, username, "demo");
      setEnv("demo");
      setPendingEnv(null);
      await refresh();
    },
    [refresh],
  );

  /** Live sessions come only from operator-issued tokens; the server tells us which environment it belongs to. */
  const loginWithToken = useCallback(
    async (token: string) => {
      // Same API base as every other request, so a separately hosted backend (VITE_API_BASE_URL) works too.
      const r = await fetch(`${apiBase}/api/auth/me`, { headers: { Authorization: `Bearer ${token.trim()}` } });
      if (!r.ok) throw new ApiError(r.status, r.status === 401 ? "Token rejected by the server (expired, forged or a demo credential)." : `Sign-in failed (${r.status})`);
      const m = (await r.json()) as Me;
      const e = (m.environment ?? "live") as EnvName;
      session.set(token.trim(), m.username, e);
      setEnv(e);
      setPendingEnv(null);
      await refresh();
    },
    [refresh],
  );

  const completeSso = useCallback(
    async (code: string) => {
      const res = await api<{ token: string }>("/api/auth/oidc/complete", { json: { code } });
      await loginWithToken(res.token);
    },
    [loginWithToken],
  );

  const logout = useCallback(() => {
    // Revoke the session server-side (best effort), then forget it locally either way.
    if (!STATIC_DEMO && session.token) void api("/api/auth/logout", { method: "POST" }).catch(() => undefined);
    session.clear();
    setMe(null);
  }, []);

  const switchEnv = useCallback(
    async (target: EnvName) => {
      if (session.has(target)) {
        session.activate(target);
        setEnv(target);
        setReady(false);
        await refresh();
        return "activated" as const;
      }
      setPendingEnv(target);
      session.activate(target);
      setEnv(target);
      setMe(null);
      return "needs_login" as const;
    },
    [refresh],
  );

  const cancelSwitch = useCallback(() => {
    const back: EnvName = pendingEnv === "live" ? "demo" : "live";
    setPendingEnv(null);
    if (session.has(back)) {
      session.activate(back);
      setEnv(back);
      setReady(false);
      void refresh();
    }
  }, [pendingEnv, refresh]);

  const can = useCallback(
    (perm: string) => !!me && (me.permissions.includes("*") || me.permissions.includes(perm)),
    [me],
  );

  return (
    <Ctx.Provider value={{ me, ready, env, pendingEnv, login, loginWithToken, completeSso, logout, switchEnv, cancelSwitch, can }}>
      {children}
    </Ctx.Provider>
  );
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}
