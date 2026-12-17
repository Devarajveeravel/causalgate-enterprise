import { Activity, ShieldAlert } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Button, Loading } from "../components/ui";
import { useAuth } from "../lib/auth";

/** Landing page after OIDC single sign-on. The callback puts a one-time code (never a token) in the URL fragment;
 *  it is redeemed once for a Live session and removed from the address bar immediately. */
export default function Sso() {
  const { completeSso } = useAuth();
  const [error, setError] = useState<string | null>(null);
  const done = useRef(false);
  useEffect(() => {
    if (done.current) return;
    done.current = true;
    const params = new URLSearchParams(window.location.hash.replace(/^#/, ""));
    window.history.replaceState(null, "", "/sso"); // drop the code from the URL and history
    const err = params.get("error");
    const code = params.get("code");
    const next = params.get("next") || "/";
    if (err) return setError(err);
    if (!code) return setError("No sign-in code was received.");
    completeSso(code)
      .then(() => window.location.replace(next.startsWith("/") && !next.startsWith("//") ? next : "/"))
      .catch((e) => setError(e instanceof Error ? e.message : String(e)));
  }, [completeSso]);
  return (
    <div className="app-glow grid min-h-full place-items-center p-6">
      <div className="card w-full max-w-md space-y-4 p-6" data-testid="sso-page">
        <div className="flex items-center gap-2"><Activity size={18} className="text-accent" /><span className="font-semibold">Single sign-on</span></div>
        {!error ? <><p className="text-sm text-ink-2">Completing sign-in…</p><Loading rows={2} /></> : (
          <>
            <div className="flex items-start gap-2 text-sm text-[#fca5a5]"><ShieldAlert size={16} className="mt-0.5 shrink-0" /><span data-testid="sso-error">{error}</span></div>
            <Button onClick={() => window.location.replace("/")}>Back to sign-in</Button>
          </>
        )}
      </div>
    </div>
  );
}
