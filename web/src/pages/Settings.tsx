import { LogOut, Settings as SettingsIcon } from "lucide-react";
import { Badge, Card, ErrorBox, Json, Loading, PageHeader, Table, Td } from "../components/ui";
import { STATIC_DEMO } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";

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
