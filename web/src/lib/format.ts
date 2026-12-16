export const fmtMs = (v: number | null | undefined, d = 2) => (v == null ? "—" : `${v.toFixed(d)} ms`);
export const fmtPct = (v: number | null | undefined, d = 1) => (v == null ? "—" : `${(v * 100).toFixed(d)}%`);
export const fmtNum = (v: number | null | undefined) => (v == null ? "—" : v.toLocaleString());
export const fmtUsd = (v: number | null | undefined) =>
  v == null ? "—" : v < 0.01 && v > 0 ? `$${v.toFixed(5)}` : `$${v.toFixed(4)}`;
export const fmtTime = (iso?: string | null) => (iso ? new Date(iso).toLocaleString() : "—");
export const ago = (iso?: string | null) => {
  if (!iso) return "—";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return `${Math.max(0, Math.floor(s))}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
};
export const short = (s?: string | null, n = 12) => (!s ? "—" : s.length > n ? `${s.slice(0, n)}…` : s);
