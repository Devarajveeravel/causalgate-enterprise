// Serves web/dist like the Vercel deployment (vercel.json): SPA rewrite, security headers, no backend.
// usage: npm run build:static && npm run preview:static
import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(fileURLToPath(new URL("..", import.meta.url)), "dist");
const port = Number(process.argv[2] ?? process.env.PORT ?? 4180);
const vercel = JSON.parse(await readFile(new URL("../vercel.json", import.meta.url), "utf8"));
const headers = Object.fromEntries(vercel.headers[0].headers.map((h) => [h.key, h.value]));
const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml" };

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://x");
  let file = normalize(join(root, decodeURIComponent(url.pathname)));
  if (!file.startsWith(root)) { res.writeHead(400).end(); return; }
  const isAsset = /^\/(assets|demo-data)\//.test(url.pathname);
  try { if (!(await stat(file)).isFile()) throw new Error("dir"); }
  catch { if (isAsset) { res.writeHead(404, headers).end("not found"); return; } file = join(root, "index.html"); }
  res.writeHead(200, { ...headers, "Content-Type": types[extname(file)] ?? "application/octet-stream" });
  res.end(await readFile(file));
}).listen(port, "127.0.0.1", () => console.log(`static demo on http://127.0.0.1:${port}`));
