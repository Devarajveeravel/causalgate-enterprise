import { CheckCircle2, Download, FileSignature, FlaskConical, Landmark, Rocket, ShieldCheck, ThumbsDown, ThumbsUp } from "lucide-react";
import { useEffect, useState } from "react";
import { GroupedBars } from "../components/charts";
import {
  ActionError, Badge, Button, Card, Collapsible, DecisionBadge, Empty, ErrorBox, Field, inputCls, Json, Loading, Notice, PageHeader, Table, Tabs, Td,
} from "../components/ui";
import { api, download } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, fmtMs, fmtUsd } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";

interface Approval { id: string; run_id: string | null; tool_name: string; args: Record<string, unknown>; reason: string; risk: string; status: string; requested_by: string; decided_by: string | null; created_at: string; comment: string | null }
interface Proposal { id: string; kind: string; name: string; base_version: number | null; target_env: string; status: string; author: string; rationale: string; content: unknown; diff: { path: string; change: string; old?: unknown; new?: unknown }[]; resulting_version: number | null; created_at: string; approvals: { approver: string; decision: string; comment: string }[]; approvals_required: number; golden_eval: { passed: boolean; pass_rate: number; total: number; details: { case: string; passed: boolean; expected: unknown; actual: unknown }[] } | null }
interface Catalog { kind: string; name: string; latest_version: number; deployments: Record<string, number> }
interface Verify { ok: boolean; records_checked: number; head_seq: number; head_mac: string; error_count: number; errors: { seq: number; type: string; detail: string }[]; checkpoints: { id: number; seq: number; signature_valid: boolean; matches_chain: boolean; ts: string }[]; audit_key_id: string; checkpoint_key_id: string; verified_at: string }
interface AuditRow { seq: number; ts: string; actor: string; action: string; resource_type: string; resource_id: string; mac: string }
type Tab = "approvals" | "changes" | "registry" | "audit" | "access";

export default function Governance() {
  const [tab, setTab] = useState<Tab>("approvals");
  return (
    <>
      <PageHeader title="Enterprise Governance Center" icon={<Landmark size={18} />}
        subtitle="Runtime approvals, versioned registries per environment, two-person change control with a golden-evaluation gate, and a tamper-evident (HMAC-chained, Ed25519-checkpointed) audit log." />
      <Tabs value={tab} onChange={setTab} items={[
        { id: "approvals", label: "Approval queue" }, { id: "changes", label: "Change proposals" }, { id: "registry", label: "Registries" },
        { id: "audit", label: "Audit & evidence" }, { id: "access", label: "Roles & usage" },
      ]} />
      {tab === "approvals" && <Approvals />}
      {tab === "changes" && <Changes />}
      {tab === "registry" && <Registry />}
      {tab === "audit" && <Audit />}
      {tab === "access" && <Access />}
    </>
  );
}

function Approvals() {
  const { can, me } = useAuth();
  const q = useApi<Approval[]>("/api/approvals", [], 8000);
  const [comment, setComment] = useState("");
  const decide = useAction(async (id: string, approve: boolean) => { await api(`/api/approvals/${id}/decide`, { json: { approve, comment } }); await q.reload(); });
  if (q.error) return <ErrorBox error={q.error} onRetry={q.reload} />;
  if (!q.data) return <Loading />;
  const pending = q.data.filter((a) => a.status === "pending");
  return (
    <div className="space-y-4">
      <Card title={`Pending approvals (${pending.length})`} subtitle="Independent-approver rule: the requester (or the run owner) can never approve their own action. Approvals are single-use and bound to the exact arguments.">
        {!can("approvals:decide") && <div className="mb-3"><Notice>You can see the queue; deciding requires approvals:decide (approver or admin).</Notice></div>}
        {pending.length === 0 ? <Empty title="Nothing waiting for a human" icon={<CheckCircle2 size={18} />} /> : (
          <>
            <div className="mb-3 max-w-md"><Field label="Comment (recorded in the audit log)"><input className={inputCls} value={comment} onChange={(e) => setComment(e.target.value)} /></Field></div>
            <Table head={["Requested", "Tool", "Arguments (redacted)", "Reason", "Risk", "Requester", ""]}>
              {pending.map((a) => (
                <tr key={a.id} data-testid="approval-row">
                  <Td className="whitespace-nowrap text-xs">{ago(a.created_at)}</Td><Td mono>{a.tool_name}</Td>
                  <Td className="max-w-[260px]"><code className="text-[11px]">{JSON.stringify(a.args)}</code></Td>
                  <Td className="max-w-[240px] text-xs">{a.reason}</Td><Td><Badge tone={a.risk === "red" ? "crit" : "warn"}>{a.risk.toUpperCase()}</Badge></Td>
                  <Td mono>{a.requested_by}{a.requested_by === me?.id ? " (you)" : ""}</Td>
                  <Td className="whitespace-nowrap">{can("approvals:decide") && <div className="flex gap-1">
                    <Button variant="primary" onClick={() => decide.run(a.id, true)} busy={decide.busy} data-testid="approve"><ThumbsUp size={13} />Approve</Button>
                    <Button variant="danger" onClick={() => decide.run(a.id, false)}><ThumbsDown size={13} />Reject</Button></div>}</Td>
                </tr>
              ))}
            </Table>
          </>
        )}
        <ActionError error={decide.error} />
      </Card>
      <Card title="Decision history">
        <Table head={["Created", "Tool", "Status", "Requested by", "Decided by", "Comment", "Run"]}>
          {q.data.filter((a) => a.status !== "pending").slice(0, 40).map((a) => (
            <tr key={a.id}><Td className="text-xs">{ago(a.created_at)}</Td><Td mono>{a.tool_name}</Td><Td><DecisionBadge value={a.status} /></Td>
              <Td mono>{a.requested_by}</Td><Td mono>{a.decided_by ?? "—"}</Td><Td className="text-xs">{a.comment ?? ""}</Td><Td mono>{a.run_id?.slice(0, 14) ?? "—"}</Td></tr>
          ))}
        </Table>
      </Card>
    </div>
  );
}

function Changes() {
  const { can, me } = useAuth();
  const list = useApi<Proposal[]>("/api/governance/proposals", [], 10000);
  const [kind, setKind] = useState("tool_permission");
  const [name, setName] = useState("default");
  const [env, setEnv] = useState("production");
  const [content, setContent] = useState("");
  const [why, setWhy] = useState("Lower the refund approval threshold to $50 after fraud review");
  const hist = useApi<{ versions: { version: number; content: unknown }[] }>(`/api/governance/registry/${kind}/${name}`, [kind, name]);
  useEffect(() => { if (hist.data?.versions[0]) setContent(JSON.stringify(hist.data.versions[0].content, null, 2)); }, [hist.data]);
  const propose = useAction(async () => { await api("/api/governance/proposals", { json: { kind, name, target_env: env, rationale: why, content: JSON.parse(content) } }); await list.reload(); });
  const act = useAction(async (path: string, body?: unknown) => { await api(path, body !== undefined ? { json: body } : { method: "POST" }); await list.reload(); });
  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <div className="space-y-4 xl:col-span-2">
        {list.error && <ErrorBox error={list.error} />}
        {!list.data ? <Loading /> : list.data.length === 0 ? <Card><Empty title="No change proposals yet" /></Card> : list.data.map((p) => (
          <Card key={p.id} title={<span className="flex items-center gap-2"><span className="font-mono">{p.kind}/{p.name}</span><DecisionBadge value={p.status} /><Badge>→ {p.target_env}</Badge></span>}
            subtitle={`${p.id} · by ${p.author} · ${ago(p.created_at)}${p.resulting_version ? ` · became v${p.resulting_version}` : ""}`}>
            <p className="text-sm text-ink-2">{p.rationale}</p>
            <div className="mt-3 grid gap-3 md:grid-cols-2">
              <div><div className="mb-1 text-xs text-ink-3">Diff vs v{p.base_version}</div>
                {p.diff.length ? p.diff.slice(0, 8).map((d) => <div key={d.path} className="font-mono text-[11px]"><span className="text-ink">{d.path}</span>: <span className="text-[#fca5a5]">{JSON.stringify(d.old)}</span> → <span className="text-good">{JSON.stringify(d.new)}</span></div>) : <span className="text-xs text-ink-3">no changes</span>}</div>
              <div className="text-xs">
                <div className="mb-1 text-ink-3">Approvals {p.approvals.filter((a) => a.decision === "approve").length}/{p.approvals_required}</div>
                {p.approvals.map((a) => <div key={a.approver}><span className="font-mono">{a.approver}</span> {a.decision}</div>)}
                <div className="mt-2">{p.golden_eval ? <span className="flex items-center gap-1">Golden eval: <DecisionBadge value={p.golden_eval.passed ? "PASS" : "FAILED"} /> {(p.golden_eval.pass_rate * 100).toFixed(0)}% of {p.golden_eval.total}</span> : <span className="text-ink-3">Golden eval not run{p.target_env === "production" ? " (required for production)" : ""}</span>}</div>
              </div>
            </div>
            {p.golden_eval && <div className="mt-2"><Collapsible title="Golden evaluation cases">{p.golden_eval.details.map((d) => <div key={d.case} className="text-[11px]"><span className={d.passed ? "text-good" : "text-[#fca5a5]"}>{d.passed ? "✓" : "✕"}</span> <span className="font-mono">{d.case}</span> expected {JSON.stringify(d.expected)} got {JSON.stringify(d.actual)}</div>)}</Collapsible></div>}
            <div className="mt-3 flex flex-wrap gap-2">
              {p.status === "pending" && can("governance:approve") && p.author !== me?.id && <>
                <Button variant="primary" onClick={() => act.run(`/api/governance/proposals/${p.id}/decide`, { approve: true, comment: "reviewed" })}><ThumbsUp size={13} />Approve</Button>
                <Button variant="danger" onClick={() => act.run(`/api/governance/proposals/${p.id}/decide`, { approve: false, comment: "rejected" })}>Reject</Button></>}
              {["pending", "approved"].includes(p.status) && <Button onClick={() => act.run(`/api/governance/proposals/${p.id}/golden-eval`)}><FlaskConical size={13} />Run golden eval</Button>}
              {p.status === "approved" && <Button variant="primary" onClick={() => act.run(`/api/governance/proposals/${p.id}/promote`)}><Rocket size={13} />Promote to {p.target_env}</Button>}
            </div>
          </Card>
        ))}
        <ActionError error={act.error} />
      </div>
      <Card title="Propose a change" subtitle="Author ≠ approver; two independent approvals; production also needs a passing golden evaluation.">
        {can("governance:propose") ? (
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-2">
              <Field label="Registry"><select className={inputCls} value={kind} onChange={(e) => { setKind(e.target.value); setName(e.target.value === "prompt" ? "rag_answer" : "default"); }}>
                <option value="tool_permission">tool_permission</option><option value="routing">routing</option><option value="prompt">prompt</option></select></Field>
              <Field label="Name"><input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} /></Field>
            </div>
            <Field label="Target environment"><select className={inputCls} value={env} onChange={(e) => setEnv(e.target.value)}><option>development</option><option>staging</option><option>production</option></select></Field>
            <Field label="Rationale"><input className={inputCls} value={why} onChange={(e) => setWhy(e.target.value)} /></Field>
            <Field label="Proposed content (prefilled with the latest version)"><textarea className={`${inputCls} font-mono text-[11px]`} rows={12} value={content} onChange={(e) => setContent(e.target.value)} /></Field>
            <Button variant="primary" onClick={() => propose.run()} busy={propose.busy}><FileSignature size={14} />Submit proposal</Button>
            <ActionError error={propose.error} />
          </div>
        ) : <Notice>Requires governance:propose (security analyst or admin).</Notice>}
      </Card>
    </div>
  );
}

function Registry() {
  const cat = useApi<Catalog[]>("/api/governance/registry");
  const [sel, setSel] = useState<Catalog | null>(null);
  const hist = useApi<{ versions: { version: number; content_hash: string; change_note: string; created_by: string; created_at: string; content: unknown }[]; deployments: Record<string, number> }>(sel ? `/api/governance/registry/${sel.kind}/${sel.name}` : null, [sel?.kind, sel?.name]);
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="Versioned registries">
        {!cat.data ? <Loading /> : (
          <Table head={["Kind", "Name", "Latest", "development", "staging", "production"]}>
            {cat.data.map((c) => (
              <tr key={`${c.kind}/${c.name}`} onClick={() => setSel(c)} className="cursor-pointer hover:bg-surface-2">
                <Td><Badge tone="blue">{c.kind}</Badge></Td><Td mono>{c.name}</Td><Td>v{c.latest_version}</Td>
                {["development", "staging", "production"].map((e) => <Td key={e}>{c.deployments[e] ? `v${c.deployments[e]}` : "—"}</Td>)}
              </tr>
            ))}
          </Table>
        )}
      </Card>
      <Card title={sel ? `${sel.kind}/${sel.name} history` : "Version history"}>
        {!sel ? <Empty title="Select a registry entry" /> : !hist.data ? <Loading /> : (
          <div className="space-y-2">
            {hist.data.versions.map((v) => (
              <Collapsible key={v.version} title={<span>v{v.version} · {v.change_note || "no note"} · <span className="font-mono text-ink-3">{v.content_hash.slice(0, 12)}</span> · {v.created_by} · {ago(v.created_at)}
                {Object.entries(hist.data!.deployments).filter(([, ver]) => ver === v.version).map(([env]) => <Badge key={env} tone="good" className="ml-1">{env}</Badge>)}</span>}>
                <Json value={v.content} max={260} />
              </Collapsible>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

function Audit() {
  const { can } = useAuth();
  const recent = useApi<AuditRow[]>("/api/governance/audit?limit=40", [], 15000);
  const [rep, setRep] = useState<Verify | null>(null);
  const verify = useAction(async () => { setRep(await api<Verify>("/api/governance/audit/verify", { method: "POST" })); await recent.reload(); });
  const checkpoint = useAction(async () => { await api("/api/governance/audit/checkpoint", { method: "POST" }); await verify.run(); });
  const evidence = useAction(async () => download("/api/governance/evidence", "causalgate-evidence.zip"));
  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Card title="Chain verification" subtitle="Recomputes every HMAC-SHA256 link and checks Ed25519 checkpoint signatures. Tamper-evident, not tamper-proof - see docs/THREAT_MODEL.md.">
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" onClick={() => verify.run()} busy={verify.busy} disabled={!can("audit:verify")} data-testid="verify-audit"><ShieldCheck size={14} />Verify chain</Button>
          <Button onClick={() => checkpoint.run()} busy={checkpoint.busy} disabled={!can("audit:verify")}><FileSignature size={14} />Signed checkpoint</Button>
        </div>
        <ActionError error={verify.error ?? checkpoint.error} />
        {rep && (
          <div className="mt-4 space-y-2 text-sm" data-testid="audit-report">
            <DecisionBadge value={rep.ok ? "CHAIN_VALID" : "TAMPER_DETECTED"} />
            <div className="text-xs text-ink-2">{rep.records_checked} records · head seq {rep.head_seq} · {rep.checkpoints.length} checkpoints · {rep.error_count} errors</div>
            <div className="font-mono text-[11px] text-ink-3">head {rep.head_mac.slice(0, 32)}… · audit key {rep.audit_key_id} · signing key {rep.checkpoint_key_id}</div>
            {rep.errors.slice(0, 8).map((e, i) => <div key={i} className="text-xs text-[#fca5a5]">seq {e.seq}: {e.type} - {e.detail}</div>)}
            {rep.checkpoints.slice(-4).map((c) => <div key={c.id} className="text-xs">checkpoint #{c.id} @seq {c.seq}: signature {c.signature_valid ? "valid" : "INVALID"}, chain {c.matches_chain ? "matches" : "MISMATCH"}</div>)}
          </div>
        )}
      </Card>
      <Card title="Compliance evidence" subtitle="ZIP of verification report, registries, approvals, golden evals, attack-lab results, drift events and the checkpoint public key. Engineering evidence - not a certification.">
        <Button onClick={() => evidence.run()} busy={evidence.busy} disabled={!can("evidence:export")}><Download size={14} />Export evidence bundle</Button>
        {!can("evidence:export") && <p className="mt-2 text-xs text-ink-3">Requires evidence:export.</p>}
        <ActionError error={evidence.error} />
        <p className="mt-4 text-xs text-ink-3">Mapping to NIST AI RMF and EU AI Act obligations: docs/GOVERNANCE_MRM.md.</p>
      </Card>
      <Card title="Recent audit records">
        {!recent.data ? <Loading /> : (
          <ul className="max-h-[420px] space-y-1.5 overflow-y-auto text-xs">
            {recent.data.map((r) => (
              <li key={r.seq} className="rounded-md border border-line px-2 py-1.5">
                <div className="flex justify-between"><span className="font-mono text-ink">#{r.seq} {r.action}</span><span className="text-ink-3">{ago(r.ts)}</span></div>
                <div className="text-ink-3">{r.actor} → {r.resource_type}:{r.resource_id.slice(0, 24)} · mac {r.mac}</div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

function Access() {
  const users = useApi<{ username: string; display_name: string; role: string; department: string; clearance: number; permissions: string[] }[]>("/api/users");
  const stats = useApi<{ tool_usage: Record<string, number | string>[]; approvals: Record<string, number>; model_usage: { model: string; provider: string; requests: number; cost_usd: number; avg_provider_latency_ms: number }[]; team_costs: { team: string; requests: number; cost_usd: number }[]; gateway_overhead_ms: { p50: number | null; p95: number | null } }>("/api/governance/stats");
  const tools = (stats.data?.tool_usage ?? []).slice(0, 10).map((t) => ({ name: String(t.tool), ALLOW: Number(t.ALLOW ?? 0), BLOCK: Number(t.BLOCK ?? 0), REQUIRE_APPROVAL: Number(t.REQUIRE_APPROVAL ?? 0) }));
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="Roles & permissions (server-enforced)">
        {!users.data ? <Loading /> : (
          <Table head={["User", "Role", "Dept", "Clearance", "Permissions"]}>
            {users.data.map((u) => <tr key={u.username}><Td>{u.display_name}</Td><Td><Badge tone="accent">{u.role}</Badge></Td><Td>{u.department}</Td><Td>{u.clearance}</Td>
              <Td className="max-w-[320px] text-[11px]">{u.permissions.join(", ")}</Td></tr>)}
          </Table>
        )}
      </Card>
      <Card title="Tool usage by decision">
        {tools.length ? <GroupedBars data={tools} keys={["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]} labels={{ ALLOW: "Allowed", BLOCK: "Blocked", REQUIRE_APPROVAL: "Approval" }} height={280} /> : <Empty title="No tool traffic yet" />}
      </Card>
      <Card title="Model usage & latency">
        {stats.error && <ErrorBox error={stats.error} />}
        <Table head={["Model", "Provider", "Requests", "Cost", "Avg provider latency"]}>
          {stats.data?.model_usage.map((m) => <tr key={m.model}><Td mono>{m.model}</Td><Td>{m.provider}</Td><Td>{m.requests}</Td><Td>{fmtUsd(m.cost_usd)}</Td><Td>{fmtMs(m.avg_provider_latency_ms)}</Td></tr>)}
        </Table>
        <p className="mt-2 text-xs text-ink-3">Gateway overhead p50 {fmtMs(stats.data?.gateway_overhead_ms.p50)} · p95 {fmtMs(stats.data?.gateway_overhead_ms.p95)}</p>
      </Card>
      <Card title="Cost by team (demonstration prices)">
        <Table head={["Team", "Requests", "Cost"]}>
          {stats.data?.team_costs.map((t) => <tr key={t.team}><Td>{t.team}</Td><Td>{t.requests}</Td><Td>{fmtUsd(t.cost_usd)}</Td></tr>)}
        </Table>
      </Card>
    </div>
  );
}
