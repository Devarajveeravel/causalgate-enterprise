import { defineConfig, devices } from "@playwright/test";

// The static showcase as GitHub Pages serves it: under /<repo>/, no response headers, 404.html as SPA fallback.
// Build first: CG_BASE_PATH=/causalgate-enterprise/ npm run build:static && cp dist/index.html dist/404.html
const PORT = 4190;
export const BASE = "/causalgate-enterprise/";
export default defineConfig({
  testDir: "./e2e-pages",
  timeout: 60_000,
  retries: 0,
  use: { baseURL: `http://127.0.0.1:${PORT}`, ...devices["Desktop Chrome"], channel: process.env.PW_CHANNEL ?? "chrome" },
  webServer: { command: `node scripts/serve-static.mjs ${PORT} --pages --base ${BASE}`, url: `http://127.0.0.1:${PORT}${BASE}`, timeout: 20_000, reuseExistingServer: false },
});
