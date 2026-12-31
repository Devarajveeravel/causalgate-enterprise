// In-browser verification of a CausalGate Decision Receipt bundle - the same checks as
// causalgate.assurance.receipts.verify_bundle, using WebCrypto SHA-256 and @noble/ed25519 (Ed25519 over WebCrypto
// SHA-512). Nothing is sent anywhere: the bundle is checked entirely in this tab.
import { verifyAsync } from "@noble/ed25519";

export type Bundle = {
  type: string;
  receipt: string;
  proof: { leaf_index: number; tree_size: number; path: string[] };
  head: string;
  signature: string;
  public_key: string;
  audit_seq?: number | null;
};
export type Check = { check: string; ok: boolean; detail: string };
export type Verification = { valid: boolean; checks: Check[]; receipt?: Record<string, unknown>; head?: Record<string, unknown>; steps: string[] };

const enc = new TextEncoder();
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
function unhex(h: string): Uint8Array {
  if (!/^([0-9a-f]{2})*$/i.test(h)) throw new Error("not hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}
async function sha256(...parts: Uint8Array[]): Promise<Uint8Array> {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
}
export const leafHash = (data: Uint8Array) => sha256(new Uint8Array([0]), data);
const nodeHash = (l: Uint8Array, r: Uint8Array) => sha256(new Uint8Array([1]), l, r);

/** RFC 9162 section 2.1.3.2; also returns each intermediate hash so the UI can draw the path. */
export async function verifyInclusion(leaf: Uint8Array, index: number, size: number, path: Uint8Array[], root: Uint8Array): Promise<{ ok: boolean; steps: string[] }> {
  const steps = [hex(leaf)];
  if (index < 0 || index >= size) return { ok: false, steps };
  let fn = index, sn = size - 1, r = leaf;
  for (const p of path) {
    if (sn === 0) return { ok: false, steps };
    if ((fn & 1) === 1 || fn === sn) {
      r = await nodeHash(p, r);
      if ((fn & 1) === 0) while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else {
      r = await nodeHash(r, p);
    }
    steps.push(hex(r));
    fn >>= 1; sn >>= 1;
  }
  return { ok: sn === 0 && hex(r) === hex(root), steps };
}

export async function verifyBundle(bundle: Bundle, trustedKey?: string): Promise<Verification> {
  const checks: Check[] = [];
  const add = (check: string, ok: boolean, detail = "") => { checks.push({ check, ok, detail }); return ok; };
  let receipt: Record<string, unknown> | undefined, head: Record<string, unknown> | undefined;
  try { receipt = JSON.parse(bundle.receipt); head = JSON.parse(bundle.head); } catch { /* reported below */ }
  if (!add("Receipt and tree head parse", !!receipt && !!head)) return { valid: false, checks, steps: [] };
  add("Receipt type", receipt!.type === "causalgate.decision_receipt.v1", String(receipt!.type));
  add("Tree head type", head!.type === "causalgate.receipt_batch.v1", String(head!.type));
  const { leaf_index, tree_size, path } = bundle.proof ?? ({} as Bundle["proof"]);
  add("Proof size matches the tree head", tree_size === head!.size, `proof ${tree_size} · head ${String(head!.size)}`);
  let steps: string[] = [];
  try {
    const res = await verifyInclusion(await leafHash(enc.encode(bundle.receipt)), leaf_index, tree_size, path.map(unhex), unhex(String(head!.root)));
    steps = res.steps;
    add("Receipt is included in the sealed batch", res.ok, `leaf ${leaf_index + 1} of ${tree_size}, ${path.length} hashes`);
  } catch (e) {
    add("Receipt is included in the sealed batch", false, String(e));
  }
  let sigOk = false;
  try { sigOk = await verifyAsync(unhex(bundle.signature), enc.encode(bundle.head), unhex(bundle.public_key)); } catch { sigOk = false; }
  add("Tree head signature (Ed25519)", sigOk, `key ${bundle.public_key.slice(0, 16)}…`);
  if (trustedKey) add("Signed by the deployment's published key", bundle.public_key.toLowerCase() === trustedKey.toLowerCase(), "compared with /api/receipts/public-key");
  return { valid: checks.every((c) => c.ok), checks, receipt, head, steps };
}
