import { defineConfig } from "@playwright/test";

// Read-only static demo (the Vercel build): run `npm run build:static` first.
const PORT = Number(process.env.E2E_STATIC_PORT ?? 4180);
export default defineConfig({
  testDir: "./e2e-static",
  timeout: 45_000,
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: `http://127.0.0.1:${PORT}`, channel: process.env.PW_CHANNEL ?? "chrome", viewport: { width: 1440, height: 900 }, launchOptions: { args: ["--no-sandbox"] } },
  webServer: { command: `node scripts/serve-static.mjs ${PORT}`, url: `http://127.0.0.1:${PORT}/`, timeout: 20_000, reuseExistingServer: false },
});
