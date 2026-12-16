import { Copy, Cpu, KeyRound, RefreshCw, Send, Zap } from "lucide-react";
import { useState } from "react";
import { GroupedBars } from "../components/charts";
import {
  ActionError, Badge, Button, Card, DecisionBadge, Empty, ErrorBox, Field, inputCls, Json, Loading, Notice, PageHeader, Stat, Table, Tabs, Td,
} from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtMs, fmtNum, fmtPct, fmtUsd } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";

interface Model { id: string; provider: string; tier: string; input_per_1k: number; output_per_1k: number; price_basis: string; fallbacks: string[]; provider_enabled: boolean }
interface Status {
  routing_version: number; providers: Record<string, { status: string }>; disabled_providers: string[]; models: Model[];
  routes: { auto: Record<string, string[]> }; circuits: { key: string; state: string; consecutive_failures: number; total_failures: number; total_successes: number; cooldown_remaining_s: number | null }[];
  cache: { hits: number; misses: number; semantic_hits: number; bypass_pii: number; bypass_nondeterministic: number; hit_rate: number | null; entries: number; semantic_enabled: boolean };
  injected_faults: Record<string, number[]>;
}
interface Key { id: string; team: string; name: string; key_prefix: string; revoked: boolean; token_budget: number | null; request_budget: number | null; tokens_used: number; requests_used: number; allowed_models: string[] }
interface Usage {
  totals: { requests: number; prompt_tokens: number; completion_tokens: number; cost_usd: number; cost_avoided_usd: number };
  by_team: { team: string; requests: number; tokens: number; cost_usd: number; cost_avoided_usd: number }[];
  by_model: { model: string; provider: string; requests: number; cost_usd: number; avg_provider_latency_ms: number }[];
  by_cache_status: Record<string, number>;
  provider_latency_ms: Record<string, { p50: number | null; p95: number | null; p99: number | null; count: number }>;
  gateway_overhead_ms: { p50: number | null; p95: number | null; p99: number | null; count: number };
  recent: { ts: string; model_requested: string; model_used: string | null; cache_status: string; status: string; latency_ms: number; cost_usd: number; fallback_used: boolean; tier: string | null }[];
}
type Tab = "status" | "playground" | "keys" | "usage";

export default function Gateway() {
  const [tab, setTab] = useState<Tab>("status");
  return (
    <>
      <PageHeader title="LLM Gateway" icon={<Cpu size={18} />}
        subtitle="OpenAI-compatible endpoint (/v1/chat/completions) with complexity routing, retries, fallback, circuit breaking, tenant-scoped caching with PII bypass, budgets and cost attribution." />
      <Tabs value={tab} onChange={setTab} items={[
        { id: "status", label: "Routing & resilience" }, { id: "playground", label: "Playground" }, { id: "keys", label: "Virtual keys" }, { id: "usage", label: "Usage & cost" },
      ]} />
      {tab === "status" && <StatusTab />}
      {tab === "playground" && <PlaygroundTab />}
      {tab === "keys" && <KeysTab />}
      {tab === "usage" && <UsageTab />}
    </>
  );
}

function StatusTab() {
  const { can } = useAuth();
  const s = useApi<Status>("/api/gateway/status", [], 8000);
  const [faultModel, setFaultModel] = useState("mock-small");
  const [faults, setFaults] = useState("503,503,503");
  const inject = useAction(async () => {
    await api("/api/gateway/faults", { json: { model: faultModel, statuses: faults.split(",").map((x) => Number(x.trim())).filter(Boolean) } });
    await s.reload();
  });
  const reset = useAction(async () => { await api("/api/gateway/circuits/reset", { method: "POST" }); await s.reload(); });
  const clear = useAction(async () => { await api("/api/gateway/cache/clear", { method: "POST" }); await s.reload(); });
  if (s.error) return <ErrorBox error={s.error} onRetry={s.reload} />;
  if (!s.data) return <Loading rows={5} />;
  const d = s.data;
  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Card title={`Model catalogue (routing registry v${d.routing_version})`} className="xl:col-span-2"
        subtitle="Prices for mock models are DEMONSTRATION values used to exercise cost attribution offline.">
        <Table head={["Model", "Provider", "Tier", "$ / 1k in", "$ / 1k out", "Basis", "Fallbacks", "Enabled"]}>
          {d.models.map((m) => (
            <tr key={m.id}>
              <Td mono>{m.id}</Td><Td>{m.provider}</Td><Td><Badge tone={m.tier === "large" ? "blue" : "neutral"}>{m.tier}</Badge></Td>
              <Td className="tabular-nums">{m.input_per_1k}</Td><Td className="tabular-nums">{m.output_per_1k}</Td>
              <Td><Badge tone={m.price_basis === "demonstration" ? "warn" : "neutral"}>{m.price_basis}</Badge></Td>
              <Td mono>{m.fallbacks.join(" → ") || "—"}</Td><Td>{m.provider_enabled ? <DecisionBadge value="OK" /> : <span className="text-xs text-ink-3">optional, off</span>}</Td>
            </tr>
          ))}
        </Table>
        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          {Object.entries(d.routes.auto).map(([tier, models]) => (
            <div key={tier} className="rounded-lg border border-line p-3 text-xs">
              <div className="mb-1 font-medium text-ink-2">model = "auto" · {tier} tier</div>
              <div className="font-mono text-ink">{models.join("  →  ")}</div>
            </div>
          ))}
        </div>
      </Card>
      <Card title="Exact & semantic cache" actions={can("gateway:manage") && <Button onClick={() => clear.run()} busy={clear.busy}>Clear</Button>}>
        <div className="grid grid-cols-2 gap-3 text-sm">
          <Mini label="Hit rate" value={fmtPct(d.cache.hit_rate)} /><Mini label="Entries" value={fmtNum(d.cache.entries)} />
          <Mini label="Hits" value={fmtNum(d.cache.hits)} /><Mini label="Misses" value={fmtNum(d.cache.misses)} />
          <Mini label="PII bypass" value={fmtNum(d.cache.bypass_pii)} /><Mini label="Non-deterministic bypass" value={fmtNum(d.cache.bypass_nondeterministic)} />
        </div>
        <p className="mt-3 text-xs text-ink-3">Keys include the team id (tenant isolation). Only temperature=0 requests are cached unless a client sends X-CausalGate-Cache: force. Semantic cache: {d.cache.semantic_enabled ? "enabled" : "disabled (opt-in)"}.</p>
        <ActionError error={clear.error} />
      </Card>
      <Card title="Circuit breakers" className="xl:col-span-2" actions={can("gateway:manage") && <Button onClick={() => reset.run()} busy={reset.busy}><RefreshCw size={14} />Reset</Button>}>
        {d.circuits.length ? (
          <Table head={["Model", "State", "Consecutive failures", "Failures", "Successes", "Cooldown"]}>
            {d.circuits.map((c) => (
              <tr key={c.key}><Td mono>{c.key}</Td><Td><DecisionBadge value={c.state === "closed" ? "OK" : c.state === "open" ? "BLOCKED" : "PENDING"} /> <span className="text-xs text-ink-3">{c.state}</span></Td>
                <Td>{c.consecutive_failures}</Td><Td>{c.total_failures}</Td><Td>{c.total_successes}</Td><Td>{c.cooldown_remaining_s != null ? `${c.cooldown_remaining_s}s` : "—"}</Td></tr>
            ))}
          </Table>
        ) : <Empty title="No traffic yet" hint="Breakers are created on first use of a model." />}
        <ActionError error={reset.error} />
      </Card>
      <Card title="Fault injection (mock provider)" subtitle="Queue real HTTP-style failures to watch retry, fallback and the breaker work. Disabled in production.">
        {can("gateway:manage") ? (
          <div className="space-y-3">
            <Field label="Model"><select className={inputCls} value={faultModel} onChange={(e) => setFaultModel(e.target.value)}>
              {d.models.filter((m) => m.provider === "mock").map((m) => <option key={m.id}>{m.id}</option>)}</select></Field>
            <Field label="Status codes (comma separated)"><input className={inputCls} value={faults} onChange={(e) => setFaults(e.target.value)} /></Field>
            <Button variant="primary" onClick={() => inject.run()} busy={inject.busy}><Zap size={14} />Inject</Button>
            <ActionError error={inject.error} />
            {Object.keys(d.injected_faults).length > 0 && <Json value={d.injected_faults} max={120} />}
          </div>
        ) : <Notice>Requires the gateway:manage permission (admin).</Notice>}
      </Card>
    </div>
  );
}

function Mini({ label, value }: { label: string; value: string }) {
  return <div className="rounded-lg border border-line bg-surface-2 p-2.5"><div className="text-[11px] text-ink-3">{label}</div><div className="mt-0.5 font-semibold tabular-nums">{value}</div></div>;
}

function PlaygroundTab() {
  const { can } = useAuth();
  const keys = useApi<Key[]>("/api/gateway/keys");
  const status = useApi<Status>("/api/gateway/status");
  const [keyId, setKeyId] = useState("");
  const [model, setModel] = useState("auto");
  const [temp, setTemp] = useState(0);
  const [cacheMode, setCacheMode] = useState("auto");
  const [msg, setMsg] = useState("Compare the trade-offs of two refund approval designs step by step.");
  const [resp, setResp] = useState<Record<string, any> | null>(null);
  const send = useAction(async () => {
    const kid = keyId || keys.data?.find((k) => !k.revoked)?.id;
    const r = await api<Record<string, any>>("/api/gateway/playground", {
      json: { key_id: kid, cache_mode: cacheMode, request: { model, temperature: temp, messages: [{ role: "user", content: msg }] } },
    });
    setResp(r);
  });
  if (!can("gateway:use")) return <Notice>Your role cannot send gateway traffic. Switch to a support agent or admin identity.</Notice>;
  const meta = resp?.causalgate;
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="Request">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Virtual key (team attribution)"><select className={inputCls} value={keyId} onChange={(e) => setKeyId(e.target.value)}>
            {keys.data?.filter((k) => !k.revoked).map((k) => <option key={k.id} value={k.id}>{k.team} / {k.name}</option>)}</select></Field>
          <Field label="Model"><select className={inputCls} value={model} onChange={(e) => setModel(e.target.value)}>
            <option value="auto">auto (complexity routing)</option>{status.data?.models.map((m) => <option key={m.id}>{m.id}</option>)}</select></Field>
          <Field label={`Temperature: ${temp}`}><input type="range" min={0} max={1.5} step={0.1} value={temp} onChange={(e) => setTemp(Number(e.target.value))} className="w-full accent-[#22d3ee]" /></Field>
          <Field label="Cache mode"><select className={inputCls} value={cacheMode} onChange={(e) => setCacheMode(e.target.value)}>
            <option value="auto">auto</option><option value="force">force</option><option value="bypass">bypass</option></select></Field>
        </div>
        <div className="mt-3"><Field label="User message" hint="Try adding an email address to see the PII cache bypass."><textarea className={inputCls} rows={5} value={msg} onChange={(e) => setMsg(e.target.value)} /></Field></div>
        <div className="mt-3 flex items-center gap-2"><Button variant="primary" onClick={() => send.run()} busy={send.busy} data-testid="gw-send"><Send size={14} />Send through gateway</Button></div>
        <ActionError error={send.error} />
      </Card>
      <Card title="Response">
        {!resp ? <Empty title="No request sent yet" /> : (
          <div className="space-y-3" data-testid="gw-response">
            <div className="rounded-lg border border-line bg-[#0a1122] p-3 text-sm text-ink">{resp.choices?.[0]?.message?.content}</div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <Mini label="Model used" value={meta.model_used} /><Mini label="Cache" value={meta.cache} />
              <Mini label="Gateway latency" value={fmtMs(meta.latency_ms)} /><Mini label="Cost (demo prices)" value={fmtUsd(meta.cost_usd)} />
              <Mini label="Tier" value={meta.route?.tier ?? "—"} /><Mini label="Complexity" value={meta.route?.complexity != null ? String(meta.route.complexity) : "explicit"} />
              <Mini label="Fallback" value={meta.fallback_used ? "yes" : "no"} /><Mini label="Tokens" value={String(resp.usage?.total_tokens ?? 0)} />
            </div>
            {meta.route?.features && <Json value={{ complexity_features: meta.route.features, attempts: meta.attempts }} max={220} />}
          </div>
        )}
      </Card>
    </div>
  );
}

function KeysTab() {
  const { can } = useAuth();
  const keys = useApi<Key[]>("/api/gateway/keys");
  const [team, setTeam] = useState("growth-team");
  const [name, setName] = useState("analytics-bot");
  const [budget, setBudget] = useState("10000");
  const [created, setCreated] = useState<string | null>(null);
  const create = useAction(async () => {
    const r = await api<{ key: string }>("/api/gateway/keys", { json: { team, name, token_budget: budget ? Number(budget) : null } });
    setCreated(r.key);
    await keys.reload();
  });
  const revoke = useAction(async (id: string) => { await api(`/api/gateway/keys/${id}/revoke`, { method: "POST" }); await keys.reload(); });
  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Card title="Team-scoped virtual keys" className="xl:col-span-2" subtitle="Only SHA-256 hashes are stored. Keys are shown once at creation.">
        {keys.error && <ErrorBox error={keys.error} />}
        {!keys.data ? <Loading /> : (
          <Table head={["Team", "Name", "Prefix", "Requests", "Tokens", "Models", "State", ""]}>
            {keys.data.map((k) => (
              <tr key={k.id}>
                <Td>{k.team}</Td><Td>{k.name}</Td><Td mono>{k.key_prefix}…</Td>
                <Td className="tabular-nums">{k.requests_used}{k.request_budget ? ` / ${k.request_budget}` : ""}</Td>
                <Td className="tabular-nums">{fmtNum(k.tokens_used)}{k.token_budget ? ` / ${fmtNum(k.token_budget)}` : ""}</Td>
                <Td mono>{k.allowed_models.join(", ") || "all"}</Td>
                <Td>{k.revoked ? <DecisionBadge value="REJECTED" /> : <DecisionBadge value="ACTIVE" />}</Td>
                <Td>{!k.revoked && can("gateway:manage") && <Button variant="danger" onClick={() => revoke.run(k.id)}>Revoke</Button>}</Td>
              </tr>
            ))}
          </Table>
        )}
        <ActionError error={revoke.error} />
      </Card>
      <Card title="Create key">
        {can("gateway:manage") ? (
          <div className="space-y-3">
            <Field label="Team"><input className={inputCls} value={team} onChange={(e) => setTeam(e.target.value)} /></Field>
            <Field label="Key name"><input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} /></Field>
            <Field label="Token budget (empty = unlimited)"><input className={inputCls} value={budget} onChange={(e) => setBudget(e.target.value)} inputMode="numeric" /></Field>
            <Button variant="primary" onClick={() => create.run()} busy={create.busy}><KeyRound size={14} />Create</Button>
            <ActionError error={create.error} />
            {created && (
              <Notice tone="warn">
                <div className="mb-1 font-medium">Copy this key now - it will not be shown again.</div>
                <div className="flex items-center gap-2"><code className="break-all font-mono text-[11px]">{created}</code>
                  <button onClick={() => navigator.clipboard.writeText(created)} aria-label="Copy key"><Copy size={13} /></button></div>
              </Notice>
            )}
          </div>
        ) : <Notice>Requires gateway:manage (admin).</Notice>}
      </Card>
    </div>
  );
}

function UsageTab() {
  const u = useApi<Usage>("/api/gateway/usage", [], 10000);
  if (u.error) return <ErrorBox error={u.error} onRetry={u.reload} />;
  if (!u.data) return <Loading rows={5} />;
  const d = u.data;
  const teamData = d.by_team.map((t) => ({ name: t.team, cost: t.cost_usd * 1000, avoided: t.cost_avoided_usd * 1000 }));
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <Stat label="Requests" value={fmtNum(d.totals.requests)} />
        <Stat label="Prompt tokens" value={fmtNum(d.totals.prompt_tokens)} />
        <Stat label="Completion tokens" value={fmtNum(d.totals.completion_tokens)} />
        <Stat label="Est. cost" value={fmtUsd(d.totals.cost_usd)} hint="demonstration prices" />
        <Stat label="Avoided by cache" value={fmtUsd(d.totals.cost_avoided_usd)} tone="good" />
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Cost attribution by team (milli-dollars)">
          {teamData.length ? <GroupedBars data={teamData} keys={["cost", "avoided"]} labels={{ cost: "Spend (m$)", avoided: "Avoided by cache (m$)" }} /> : <Empty title="No usage yet" />}
        </Card>
        <Card title="Latency: gateway overhead vs provider" subtitle="Overhead = gateway time minus provider time, per request.">
          <Table head={["Component", "p50", "p95", "p99", "n"]}>
            <tr><Td>Gateway overhead</Td><Td>{fmtMs(d.gateway_overhead_ms.p50)}</Td><Td>{fmtMs(d.gateway_overhead_ms.p95)}</Td><Td>{fmtMs(d.gateway_overhead_ms.p99)}</Td><Td>{d.gateway_overhead_ms.count}</Td></tr>
            {Object.entries(d.provider_latency_ms).map(([p, v]) => (
              <tr key={p}><Td>Provider: {p}</Td><Td>{fmtMs(v.p50)}</Td><Td>{fmtMs(v.p95)}</Td><Td>{fmtMs(v.p99)}</Td><Td>{v.count}</Td></tr>
            ))}
          </Table>
          <div className="mt-3 flex flex-wrap gap-1.5">{Object.entries(d.by_cache_status).map(([k, v]) => <Badge key={k}>{k}: {v}</Badge>)}</div>
        </Card>
      </div>
      <Card title="Recent requests">
        <Table head={["Requested", "Used", "Tier", "Cache", "Status", "Latency", "Cost", "Fallback"]}>
          {d.recent.map((r, i) => (
            <tr key={i}><Td mono>{r.model_requested}</Td><Td mono>{r.model_used ?? "—"}</Td><Td>{r.tier ?? "—"}</Td><Td><Badge>{r.cache_status}</Badge></Td>
              <Td><DecisionBadge value={r.status === "ok" ? "OK" : "ERROR"} /></Td><Td>{fmtMs(r.latency_ms)}</Td><Td>{fmtUsd(r.cost_usd)}</Td><Td>{r.fallback_used ? "yes" : "no"}</Td></tr>
          ))}
        </Table>
      </Card>
    </div>
  );
}
