import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const backend = process.env.CG_BACKEND_URL ?? "http://127.0.0.1:8000";
// Sub-path hosting (GitHub Pages project sites serve from /<repo>/). Default "/" for every other build.
const base = process.env.CG_BASE_PATH ?? "/";
const staticDemo = process.env.VITE_STATIC_DEMO === "true";

// Static hosts without response headers (GitHub Pages) still get a Content-Security-Policy via <meta>. Vercel and the
// API send the full policy as a header as well; frame-ancestors only works as a header, so it is not repeated here.
const metaCsp: Plugin = {
  name: "causalgate-meta-csp",
  transformIndexHtml(html) {
    if (!staticDemo) return html;
    const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; " +
      "font-src 'self' data:; connect-src 'self'; base-uri 'self'; form-action 'self'; object-src 'none'";
    return html.replace("<head>", `<head>\n    <meta http-equiv="Content-Security-Policy" content="${csp}" />`);
  },
};

export default defineConfig({
  base,
  plugins: [react(), tailwindcss(), metaCsp],
  server: {
    port: 5173,
    proxy: {
      "/api": backend,
      "/v1": backend,
      "/health": backend,
      "/ready": backend,
      "/metrics": backend,
    },
  },
  preview: {
    port: 4173,
    proxy: { "/api": backend, "/v1": backend, "/health": backend, "/ready": backend },
  },
  build: { outDir: "dist", sourcemap: false, chunkSizeWarningLimit: 1200 },
});
