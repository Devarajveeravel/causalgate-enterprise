import { CheckCircle2, Download, FlaskConical, ReceiptText, ShieldCheck, XCircle } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Button, Card, Collapsible, DecisionBadge, Empty, ErrorBox, Loading, LocalButton, PageHeader, Table, Td } from "../components/ui";
import { agentName, MODE_LABEL, short, type ReceiptRow } from "../lib/assurance";
import { ago } from "../lib/format";
import { useApi } from "../lib/hooks";
import { verifyBundle, type Bundle, type Verification } from "../lib/receipts";

interface PublicKey { algorithm: string; public_key: string; key_id: string; pem: string; note: string }
type Pending = { type: "pending"; receipt: string; detail: string };

function Steps({ v }: { v: Verification }) {
  return (
    <ul className="space-y-1.5" aria-label="Verification checks">
      {v.checks.map((c) => (
        <li key={c.check} className="flex items-start gap-2 text-sm">
          {c.ok ? <CheckCircle2 size={16} className="mt-0.5 shrink-0 text-good" aria-label="passed" /> : <XCircle size={16} className="mt-0.5 shrink-0 text-[#f87171]" aria-label="failed" />}
          <span><span className="text-ink">{c.check}</span>{c.detail && <span className="ml-2 text-xs text-ink-3">{c.detail}</span>}</span>
        </li>
      ))}
    </ul>
  );
}

/** The inclusion proof as a chain: the receipt's leaf hash, each recomputed parent, and the signed root. */
function MerklePath({ v, root }: { v: Verification; root: string }) {
  if (!v.steps.length) return null;
  const last = v.steps[v.steps.length - 1];
  return (
    <ol className="relative space-y-2 border-l border-line-strong pl-4" aria-label="Merkle path from the receipt to the signed root">
      {v.steps.map((h, i) => (
        <li key={i} className="relative">
          <span className="absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border border-[#22d3ee]/60 bg-[#060a13]" />
          <span className="text-xs text-ink-3">{i === 0 ? "Receipt leaf hash" : `Level ${i}`}</span>
          <div className="font-mono text-[11px] text-ink-2 break-all">{h}</div>
        </li>
      ))}
      <li className="relative">
        <span className={`absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full ${last === root ? "bg-good glow-allow" : "bg-[#f87171] glow-stop"}`} />
        <span className="text-xs text-ink-3">Signed batch root {last === root ? "(matches)" : "(does not match)"}</span>
        <div className="font-mono text-[11px] text-ink break-all">{root}</div>
      </li>
    </ol>
  );
}

export default function Receipts() {
  const [params, setParams] = useSearchParams();
  const [filter, setFilter] = useState<"all" | "ALLOW" | "REQUIRE_APPROVAL" | "BLOCK">("all");
  const list = useApi<{ items: ReceiptRow[] }>("/api/receipts?limit=200");
  const key = useApi<PublicKey>("/api/receipts/public-key");
  // Open on the newest sealed receipt: the newest ones may still be waiting for their batch to be sealed.
  const selected = params.get("id") ?? (list.data?.items.find((r) => r.sealed) ?? list.data?.items[0])?.id ?? null;
  const bundle = useApi<Bundle | Pending>(selected ? `/api/receipts/${selected}` : null, [selected]);
  const [result, setResult] = useState<{ v: Verification; tampered: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => setResult(null), [selected]);
  const rows = useMemo(() => (list.data?.items ?? []).filter((r) => filter === "all" || r.action === filter), [list.data, filter]);

  const verify = async (tamper: boolean) => {
    const b = bundle.data;
    if (!b || b.type === "pending") return;
    setBusy(true);
    try {
      let receipt = b.receipt;
      if (tamper) {
        const obj = JSON.parse(receipt);
        obj.decision.action = obj.decision.action === "ALLOW" ? "BLOCK" : "ALLOW";
        receipt = JSON.stringify(obj);
      }
      setResult({ v: await verifyBundle({ ...(b as Bundle), receipt }, key.data?.public_key), tampered: tamper });
    } finally {
      setBusy(false);
    }
  };
  const download = () => {
    if (!bundle.data) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(bundle.data, null, 2)], { type: "application/json" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: `${selected}.receipt.json` });
    a.click();
    URL.revokeObjectURL(url);
  };

  if (list.error) return <ErrorBox error={list.error} onRetry={list.reload} />;
  if (!list.data) return <Loading rows={6} />;
  const b = bundle.data;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const rec: any = b ? JSON.parse(b.receipt) : null;
  const head = b && b.type !== "pending" ? JSON.parse((b as Bundle).head) : null;
  return (
    <>
      <PageHeader title="Decision receipts" icon={<ReceiptText size={18} />}
        subtitle="Each governed decision gets a receipt, sealed into a signed Merkle batch. Check any receipt here in your browser, or offline with: causalgate receipts verify <file>." />
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,7fr)_minmax(0,5fr)]">
        <Card title="Receipts" subtitle={`${list.data.items.length} most recent`} pad={false}
          actions={<div className="flex flex-wrap gap-1">{(["all", "ALLOW", "REQUIRE_APPROVAL", "BLOCK"] as const).map((f) => (
            <LocalButton key={f} active={filter === f} onClick={() => setFilter(f)}>{f === "all" ? "All" : f === "REQUIRE_APPROVAL" ? "Approval" : f === "ALLOW" ? "Allowed" : "Blocked"}</LocalButton>))}</div>}>
          {rows.length ? (
            <Table head={["Receipt", "Agent and tool", "Decision", "When"]} label="Receipts">
              {rows.map((r) => (
                <tr key={r.id} className={r.id === selected ? "bg-[#22d3ee]/[0.06]" : undefined}>
                  <Td><button className="font-mono text-xs text-accent hover:underline" aria-current={r.id === selected} onClick={() => setParams({ id: r.id })}>{r.id}</button>{!r.sealed && <div className="text-[11px] text-ink-3">waiting to be sealed</div>}</Td>
                  <Td><div className="capitalize">{agentName(r.principal_id)}</div><div className="font-mono text-xs text-ink-3">{r.tool}</div></Td>
                  <Td><DecisionBadge value={r.action} /></Td>
                  <Td className="whitespace-nowrap text-ink-3">{ago(r.ts)}</Td>
                </tr>
              ))}
            </Table>
          ) : <div className="p-4"><Empty title="No receipts match" hint="Governed agent decisions appear here as they happen." /></div>}
        </Card>

        <div className="space-y-4">
          <Card title={selected ? `Receipt ${selected}` : "Receipt"} actions={b && b.type !== "pending" && (
            <div className="flex gap-2">
              <Button staticOk onClick={download}><Download size={14} />Download bundle</Button>
              <Button staticOk variant="primary" busy={busy} onClick={() => void verify(false)}><ShieldCheck size={14} />Verify in this browser</Button>
            </div>)}>
            {bundle.error ? <ErrorBox error={bundle.error} /> : !rec ? <Loading rows={3} /> : (
              <div className="space-y-4">
                {b?.type === "pending" && <p className="text-sm text-[#fcd34d]">Waiting to be sealed into a batch (at most about a minute). It can be verified after that.</p>}
                <dl className="grid grid-cols-[8.5rem_1fr] gap-x-3 gap-y-1.5 text-sm">
                  <dt className="text-ink-3">Decision</dt><dd className="flex flex-wrap items-center gap-2"><DecisionBadge value={rec.decision.action} />{rec.decision.engine_action !== rec.decision.action && <span className="text-xs text-ink-3">engine said {rec.decision.engine_action}</span>}</dd>
                  <dt className="text-ink-3">Agent</dt><dd><span className="capitalize">{agentName(rec.principal.id)}</span> <span className="text-ink-3">({rec.principal.role})</span></dd>
                  <dt className="text-ink-3">Tool</dt><dd className="font-mono">{rec.tool}</dd>
                  <dt className="text-ink-3">Reason codes</dt><dd className="font-mono text-xs">{rec.decision.codes.join(", ") || "none"}</dd>
                  <dt className="text-ink-3">Policy</dt><dd>v{rec.policy.version} <span className="font-mono text-xs text-ink-3">{short(rec.policy.sha256, 16)}</span></dd>
                  <dt className="text-ink-3">Autonomy mode</dt><dd>{rec.autonomy_mode ? MODE_LABEL[rec.autonomy_mode as keyof typeof MODE_LABEL] : "not tracked"}</dd>
                  <dt className="text-ink-3">Input</dt><dd><span className="font-mono text-xs">{short(rec.input_commitment, 16)}</span> <span className="text-xs text-ink-3">salted commitment, not the arguments</span></dd>
                  {head && <><dt className="text-ink-3">Batch</dt><dd>#{head.batch}, leaf {(b as Bundle).proof.leaf_index + 1} of {head.size}{(b as Bundle).audit_seq ? `, audit record ${(b as Bundle).audit_seq}` : ""}</dd></>}
                </dl>
                {result && (
                  <div className="space-y-4 border-t border-line pt-4" data-testid="receipt-verification">
                    <div className={`flex items-center gap-2 font-display text-base font-semibold ${result.v.valid ? "text-[#86efac]" : "text-[#fca5a5]"}`}>
                      {result.v.valid ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
                      {result.v.valid ? "Valid: unchanged since it was sealed" : result.tampered ? "Invalid: the edited receipt no longer matches its seal" : "Invalid"}
                    </div>
                    <Steps v={result.v} />
                    {head && <MerklePath v={result.v} root={head.root} />}
                  </div>
                )}
                {b && b.type !== "pending" && (
                  <div className="flex flex-wrap items-center gap-3 rounded-xl border border-line bg-[#0a1122] px-3 py-2.5 text-sm">
                    <FlaskConical size={15} className="text-accent" aria-hidden />
                    <span className="text-ink-2">Try tampering: flip this receipt's decision locally and verify it again.</span>
                    <Button staticOk variant="ghost" busy={busy} onClick={() => void verify(true)}>Flip the decision and verify</Button>
                  </div>
                )}
              </div>
            )}
          </Card>
          {key.data && (
            <Card title="Signing key" subtitle="Compare it with the key in this deployment's audit anchors before trusting a receipt.">
              <div className="font-mono text-xs break-all text-ink-2">{key.data.public_key}</div>
              <div className="mt-1 text-xs text-ink-3">{key.data.algorithm}, key id {key.data.key_id}</div>
              <div className="mt-3"><Collapsible title="Public key (PEM)"><pre tabIndex={0} aria-label="Public key in PEM format" className="overflow-x-auto text-[11px] text-ink-2">{key.data.pem}</pre></Collapsible></div>
            </Card>
          )}
        </div>
      </div>
    </>
  );
}

