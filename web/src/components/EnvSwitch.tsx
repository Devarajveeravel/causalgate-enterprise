import { AlertTriangle, ArrowRightLeft, ShieldAlert } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, type EnvName } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { EnvBadge } from "./scenario";
import { ActionError, Button, cx } from "./ui";

interface EnvInfo { name: EnvName; enabled: boolean; label: string; description: string; data: string; identities: string; providers: string[]; side_effects: string; database?: string; mcp_upstreams?: string[]; deployment_env?: string }

/**
 * Header environment switch. It never grants anything: the server validates and audits the request, and the
 * target environment still requires its own credential (demo identity or operator-issued live session).
 */
export function EnvSwitch() {
  const { env, switchEnv } = useAuth();
  const info = useApi<{ environments: EnvInfo[] }>("/api/environment");
  const [target, setTarget] = useState<EnvName | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (target) dialog.current?.showModal();
    else dialog.current?.close();
  }, [target]);
  const other: EnvName = env === "live" ? "demo" : "live";
  const t = info.data?.environments.find((e) => e.name === target);

  const confirm = async () => {
    if (!target) return;
    setBusy(true);
    setErr(null);
    try {
      await api("/api/environment/switch", { json: { target, confirm: true } });
      setTarget(null);
      await switchEnv(target);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const otherInfo = info.data?.environments.find((e) => e.name === other);
  return (
    <>
      <button onClick={() => setTarget(other)} disabled={otherInfo ? !otherInfo.enabled : false}
        className="flex items-center gap-2 rounded-lg border border-line px-2 py-1 hover:border-line-strong disabled:opacity-50"
        aria-label={`Current environment ${env}. Switch to ${other}`} data-testid="env-switch">
        <EnvBadge env={env} />
        <ArrowRightLeft size={13} className="text-ink-3" aria-hidden />
      </button>
      <dialog ref={dialog} onClose={() => setTarget(null)} className="w-[520px] max-w-[92vw] rounded-2xl border border-line-strong bg-surface-1 p-0 text-ink backdrop:bg-black/60" data-testid="env-dialog">
        {t && (
          <div className="p-5">
            <div className="flex items-center gap-2 text-lg font-semibold">
              {target === "live" ? <ShieldAlert size={18} className="text-[#f87171]" /> : <ArrowRightLeft size={18} className="text-accent" />}
              Switch to <EnvBadge env={target!} large />
            </div>
            <p className="mt-2 text-sm text-ink-2">{t.description}</p>
            <dl className="mt-3 grid grid-cols-[120px_1fr] gap-x-3 gap-y-1 text-sm">
              <dt className="text-ink-3">Data</dt><dd>{t.data}</dd>
              <dt className="text-ink-3">Identities</dt><dd>{t.identities}</dd>
              <dt className="text-ink-3">Model providers</dt><dd>{t.providers.join(", ")}</dd>
              {t.database && <><dt className="text-ink-3">Database</dt><dd>{t.database}</dd></>}
              {t.mcp_upstreams && <><dt className="text-ink-3">MCP upstreams</dt><dd className="font-mono text-xs">{t.mcp_upstreams.join(", ")}</dd></>}
              <dt className="text-ink-3">Side effects</dt><dd>{t.side_effects}</dd>
            </dl>
            {target === "live" && (
              <div className={cx("mt-4 flex gap-2 rounded-lg border border-[#dc3c3d]/40 bg-[#dc3c3d]/10 p-3 text-sm text-[#fca5a5]")}>
                <AlertTriangle size={16} className="mt-0.5 shrink-0" />
                <span>Actions in Live use real audit events and approvals and can change this deployment's state. Demo identities are rejected: you will need an operator-issued live session token.</span>
              </div>
            )}
            <ActionError error={err} />
            <div className="mt-5 flex justify-end gap-2">
              <Button variant="ghost" onClick={() => setTarget(null)}>Stay in {env}</Button>
              <Button variant={target === "live" ? "danger" : "primary"} onClick={confirm} busy={busy} data-testid="env-confirm">I understand - switch</Button>
            </div>
          </div>
        )}
      </dialog>
    </>
  );
}
