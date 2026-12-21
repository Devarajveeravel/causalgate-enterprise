// Serves a build like the Vercel deployment (vercel.json): SPA rewrite and the same security headers.
// With --pages it emulates GitHub Pages instead: files under --base (e.g. /causalgate-enterprise/), no custom
// response headers, and unknown paths answered with 404.html and status 404 (the SPA fallback Pages allows).
// usage: npm run build:static && npm run preview:static
//        node scripts/serve-static.mjs <port> [--dist <dir>] [--config <vercel.json>] [--pages --base /repo/]
import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const web = fileURLToPath(new URL("..", import.meta.url));
const argv = process.argv.slice(2);
const flag = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const root = join(web, flag("--dist") ?? "dist");
const port = Number(argv[0] && !argv[0].startsWith("--") ? argv[0] : process.env.PORT ?? 4180);
const vercel = JSON.parse(await readFile(flag("--config") ?? join(web, "vercel.json"), "utf8"));
const headers = Object.fromEntries(vercel.headers[0].headers.map((h) => [h.key, h.value]));
const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml" };

const pages = argv.includes("--pages");
const base = flag("--base") ?? "/";

async function servePages(url, res) {
  if (!url.pathname.startsWith(base)) { res.writeHead(404).end("not found"); return; }
  let file = normalize(join(root, decodeURIComponent(url.pathname.slice(base.length - 1))));
  if (!file.startsWith(root)) { res.writeHead(400).end(); return; }
  try { if ((await stat(file)).isDirectory()) file = join(file, "index.html"); await stat(file); }
  catch { res.writeHead(404, { "Content-Type": types[".html"] }); res.end(await readFile(join(root, "404.html"))); return; }
  res.writeHead(200, { "Content-Type": types[extname(file)] ?? "application/octet-stream" });
  res.end(await readFile(file));
}

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://x");
  if (pages) { await servePages(url, res); return; }
  let file = normalize(join(root, decodeURIComponent(url.pathname)));
  if (!file.startsWith(root)) { res.writeHead(400).end(); return; }
  const isAsset = /^\/(assets|demo-data)\//.test(url.pathname);
  try { if (!(await stat(file)).isFile()) throw new Error("dir"); }
  catch { if (isAsset) { res.writeHead(404, headers).end("not found"); return; } file = join(root, "index.html"); }
  res.writeHead(200, { ...headers, "Content-Type": types[extname(file)] ?? "application/octet-stream" });
  res.end(await readFile(file));
}).listen(port, "127.0.0.1", () => console.log(`static demo on http://127.0.0.1:${port}`));
