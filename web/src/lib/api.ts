// API client. In static demo mode GET requests are served from recorded snapshots in /demo-data and
// mutations are refused with a clear message (never faked).
export const STATIC_DEMO = import.meta.env.VITE_STATIC_DEMO === "true";
const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") ?? "";
const TOKEN_KEY = "cg.session";
const USER_KEY = "cg.user";

export class ApiError extends Error {
  status: number;
  detail: unknown;
  constructor(status: number, message: string, detail?: unknown) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}

export const session = {
  get token(): string | null {
    return sessionStorage.getItem(TOKEN_KEY);
  },
  get username(): string | null {
    return sessionStorage.getItem(USER_KEY);
  },
  set(token: string, username: string) {
    sessionStorage.setItem(TOKEN_KEY, token);
    sessionStorage.setItem(USER_KEY, username);
  },
  clear() {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(USER_KEY);
  },
};

function snapshotKey(path: string): string {
  return path.replace(/^\//, "").replace(/[?&=/]+/g, "_").replace(/_+$/, "") || "index";
}

function messageFrom(status: number, body: unknown): string {
  if (body && typeof body === "object") {
    const b = body as Record<string, unknown>;
    const d = b.detail ?? b.error;
    if (typeof d === "string") return d;
    if (d && typeof d === "object") {
      const dd = d as Record<string, unknown>;
      if (typeof dd.message === "string") return `${dd.code ?? ""} ${dd.message}`.trim();
      if (Array.isArray(d)) return (d as { msg?: string }[]).map((x) => x.msg).join("; ");
    }
    if (typeof b.message === "string") return b.message;
  }
  return `Request failed (${status})`;
}

export async function api<T = unknown>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  const method = (init.method ?? (init.json !== undefined ? "POST" : "GET")).toUpperCase();
  if (STATIC_DEMO) {
    if (method !== "GET") {
      throw new ApiError(0, "This is a static demonstration snapshot. Connect a CausalGate backend to run actions.");
    }
    const r = await fetch(`/demo-data/${snapshotKey(path)}.json`);
    if (!r.ok) throw new ApiError(r.status, "This view has no recorded snapshot in the static demo.");
    return (await r.json()) as T;
  }
  const headers = new Headers(init.headers);
  if (session.token) headers.set("Authorization", `Bearer ${session.token}`);
  let body = init.body;
  if (init.json !== undefined) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(init.json);
  }
  const res = await fetch(`${BASE}${path}`, { ...init, method, headers, body });
  const ct = res.headers.get("content-type") ?? "";
  const data = ct.includes("application/json") ? await res.json() : await res.text();
  if (res.status === 401 && session.token) {
    session.clear();
    window.dispatchEvent(new Event("cg:logout"));
  }
  if (!res.ok) throw new ApiError(res.status, messageFrom(res.status, data), data);
  return data as T;
}

export async function download(path: string, filename: string): Promise<void> {
  if (STATIC_DEMO) throw new ApiError(0, "Downloads require a live backend.");
  const res = await fetch(`${BASE}${path}`, { headers: session.token ? { Authorization: `Bearer ${session.token}` } : {} });
  if (!res.ok) throw new ApiError(res.status, `Download failed (${res.status})`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function saveJson(data: unknown, filename: string) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
