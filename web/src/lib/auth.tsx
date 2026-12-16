import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { api, session, STATIC_DEMO } from "./api";

export interface Me {
  id: string;
  username: string;
  display_name: string;
  role: string;
  department: string;
  clearance: number;
  permissions: string[];
}

interface AuthState {
  me: Me | null;
  ready: boolean;
  login: (username: string) => Promise<void>;
  logout: () => void;
  can: (perm: string) => boolean;
}

const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [ready, setReady] = useState(false);

  const refresh = useCallback(async () => {
    if (!STATIC_DEMO && !session.token) {
      setMe(null);
      setReady(true);
      return;
    }
    try {
      setMe(await api<Me>("/api/auth/me"));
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
      session.set(res.token, username);
      await refresh();
    },
    [refresh],
  );

  const logout = useCallback(() => {
    session.clear();
    setMe(null);
  }, []);

  const can = useCallback(
    (perm: string) => !!me && (me.permissions.includes("*") || me.permissions.includes(perm)),
    [me],
  );

  return <Ctx.Provider value={{ me, ready, login, logout, can }}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}
