import { Fingerprint, LogOut, Settings as SettingsIcon } from "lucide-react";
import { useState } from "react";
import { ActionError, Badge, Button, Card, ErrorBox, Json, Loading, PageHeader, Table, Td } from "../components/ui";
import { api, STATIC_DEMO } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";

interface SessionRow { jti: string; user_id: string; auth_method: string; mfa: boolean; user_agent: string | null; issued_at: string; expires_at: string; current?: boolean }

function Sessions() {
  const { me, logout, can } = useAuth();
  const mine = useApi<SessionRow[]>(STATIC_DEMO ? null : "/api/auth/sessions");
  const all = useApi<SessionRow[]>(!STATIC_DEMO && can("*") ? "/api/admin/sessions" : null);
  const [err, setErr] = useState<string | null>(null);
  const act = async (fn: () => Promise<unknown>, after?: () => void) => {
    setErr(null);
    try { await fn(); after?.(); mine.reload(); all.reload(); } catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
  };
  return (
    <Card title={<span className="flex items-center gap-2"><Fingerprint size={14} />Sessions</span>}
      subtitle="Every token is a recorded session. Logging out revokes it on the server; other processes see it within seconds."
      actions={!STATIC_DEMO && !me?.public_demo_visitor && <Button variant="danger" onClick={() => act(() => api("/api/auth/sessions/revoke-mine", { method: "POST" }), logout)} data-testid="revoke-mine">Sign out everywhere</Button>}>
      {mine.error && <ErrorBox error={mine.error} />}
      {!mine.data ? (STATIC_DEMO ? <p className="text-xs text-ink-3">Requires a live backend.</p> : <Loading rows={2} />) : (
        <Table head={["Session", "Method", "MFA", "Issued", "Expires"]}>
          {mine.data.map((r) => <tr key={r.jti}><Td mono>{r.jti.slice(0, 10)}…{r.current && <Badge tone="accent" className="ml-1">this tab</Badge>}</Td><Td>{r.auth_method}</Td>
            <Td>{r.mfa ? <Badge tone="good">yes</Badge> : <Badge>no</Badge>}</Td><Td className="text-xs">{new Date(r.issued_at).toLocaleString()}</Td><Td className="text-xs">{new Date(r.expires_at).toLocaleString()}</Td></tr>)}
        </Table>
      )}
      {all.data && (
        <div className="mt-4">
          <div className="mb-2 text-xs text-ink-3">All active sessions on this plane (administrator)</div>
          <Table head={["User", "Session", "Method", "Issued", ""]}>
            {all.data.slice(0, 50).map((r) => <tr key={r.jti}><Td mono>{r.user_id}</Td><Td mono>{r.jti.slice(0, 10)}…</Td><Td>{r.auth_method}</Td><Td className="text-xs">{new Date(r.issued_at).toLocaleString()}</Td>
              <Td><Button variant="ghost" onClick={() => act(() => api(`/api/admin/sessions/${r.jti}/revoke`, { method: "POST" }))}>Revoke</Button></Td></tr>)}
          </Table>
        </div>
      )}
      <ActionError error={err} />
    </Card>
  );
}

export default function Settings() {
  const { me, logout } = useAuth();
  const s = useApi<Record<string, unknown>>("/api/settings");
  const origin = typeof window !== "undefined" ? window.location.origin : "";
  return (
    <>
      <PageHeader title="Settings" icon={<SettingsIcon size={18} />} subtitle="Non-secret runtime configuration. Secrets (keys, tokens, provider credentials) are never sent to the browser." />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Your identity" actions={!STATIC_DEMO && <button onClick={logout} className="flex items-center gap-1 text-xs text-accent"><LogOut size={13} />Switch identity</button>}>
          {me && <div className="space-y-2 text-sm"><div className="font-medium">{me.display_name} <span className="font-mono text-xs text-ink-3">({me.username})</span></div>
            <div className="flex flex-wrap gap-1"><Badge tone="accent">{me.role}</Badge><Badge>{me.department}</Badge><Badge>clearance {me.clearance}</Badge></div>
            <div className="flex flex-wrap gap-1">{me.permissions.map((p) => <Badge key={p}>{p}</Badge>)}</div></div>}
        </Card>
        <Card title="Connect an MCP client">
          <p className="text-sm text-ink-2">Point any MCP client (Streamable HTTP) at the gateway. It negotiates protocol 2026-07-28 or falls back to the initialize handshake.</p>
          <Json value={{ url: `${origin}/mcp/`, headers: { Authorization: "Bearer <session token or cgk_ virtual key>", "X-CausalGate-Run-Id": "<optional run binding>" },
            tools: "<server>__<tool>, e.g. helpdesk-sqlite__get_ticket" }} max={180} />
        </Card>
        <Sessions />
        <Card title="Runtime configuration" className="xl:col-span-2">
          {s.error && <ErrorBox error={s.error} />}
          {!s.data ? <Loading /> : (
            <Table head={["Setting", "Value"]}>
              {Object.entries(s.data).map(([k, v]) => <tr key={k}><Td mono>{k}</Td><Td mono>{typeof v === "object" ? JSON.stringify(v) : String(v)}</Td></tr>)}
              <tr><Td mono>frontend_mode</Td><Td mono>{STATIC_DEMO ? "static demonstration snapshot" : "live backend"}</Td></tr>
            </Table>
          )}
        </Card>
      </div>
    </>
  );
}
