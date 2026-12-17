// Writes web/vercel.json for one of the two supported Vercel deployments. Commit the result before deploying.
//
//   node scripts/configure-vercel.mjs static                                   # Profile A: recorded showcase
//   node scripts/configure-vercel.mjs backend --api-origin https://api.example.com   # Profile B frontend
//
// "backend" builds the normal app and allows exactly the API origin in CSP connect-src - never a wildcard. Also set
// the Vercel project environment variable VITE_API_BASE_URL to the same origin, and list the Vercel origin in the
// backend's CG_CORS_ORIGINS (exact match). Options:
//   --out <file>             write somewhere else (used by the cross-origin browser tests)
//   --allow-insecure-local   accept http://127.0.0.1 / http://localhost origins (local testing only)
import { writeFileSync } from "node:fs";

const args = process.argv.slice(2);
const mode = args[0];
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
const out = opt("--out") ?? new URL("../vercel.json", import.meta.url);
if (!["static", "backend"].includes(mode ?? "")) { console.error("usage: configure-vercel.mjs static|backend [--api-origin URL]"); process.exit(2); }

let apiOrigin = "";
if (mode === "backend") {
  const raw = opt("--api-origin") ?? process.env.CG_API_ORIGIN ?? "";
  let u;
  try { u = new URL(raw); } catch { console.error(`invalid --api-origin: ${raw || "(missing)"}`); process.exit(2); }
  const local = ["127.0.0.1", "localhost"].includes(u.hostname);
  if (u.protocol !== "https:" && !(local && args.includes("--allow-insecure-local"))) { console.error("--api-origin must be https://"); process.exit(2); }
  if (u.pathname !== "/" || u.search || u.hash || raw.includes("*")) { console.error("--api-origin must be a bare origin (scheme://host[:port]) without path or wildcard"); process.exit(2); }
  apiOrigin = u.origin;
}

const csp = [
  "default-src 'self'", "script-src 'self'", "style-src 'self' 'unsafe-inline'", "img-src 'self' data: blob:",
  "font-src 'self' data:", `connect-src 'self'${apiOrigin ? ` ${apiOrigin}` : ""}`, "frame-ancestors 'none'",
  "base-uri 'self'", "form-action 'self'", "object-src 'none'",
].join("; ");

const config = {
  $schema: "https://openapi.vercel.sh/vercel.json",
  buildCommand: mode === "static" ? "npm run build:static" : "npm run build",
  outputDirectory: "dist",
  cleanUrls: false,
  rewrites: [{ source: "/((?!assets/|demo-data/).*)", destination: "/index.html" }],
  headers: [
    {
      source: "/(.*)",
      headers: [
        { key: "Content-Security-Policy", value: csp },
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "X-Frame-Options", value: "DENY" },
        { key: "Referrer-Policy", value: "no-referrer" },
        { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
      ],
    },
    { source: "/assets/(.*)", headers: [{ key: "Cache-Control", value: "public, max-age=31536000, immutable" }] },
    { source: "/demo-data/(.*)", headers: [{ key: "Cache-Control", value: "public, max-age=300" }] },
  ],
};
writeFileSync(out, JSON.stringify(config, null, 2) + "\n");
console.log(`wrote ${out} (${mode}${apiOrigin ? `, connect-src ${apiOrigin}` : ""})`);
