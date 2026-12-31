import { defineConfig } from "@playwright/test";
import os from "node:os";
import path from "node:path";

// End-to-end tests run against the real FastAPI backend serving the production build (web/dist).
// Build first: `npm run build`. Uses an installed Chrome (`channel: "chrome"`) so no browser download is needed;
// set PW_CHANNEL="" to use Playwright's bundled Chromium instead.
const PORT = Number(process.env.E2E_PORT ?? 8799);
const python = process.env.E2E_PYTHON ?? ".venv/bin/python"; // resolved from the repository root
// A known data directory lets tests mint operator (live) sessions with the CLI, exactly as an operator would.
const DATA = process.env.E2E_DATA_DIR ?? path.join(os.tmpdir(), `cg-e2e-${PORT}-${process.pid}`);
process.env.E2E_DATA_DIR = DATA;
process.env.E2E_PYTHON_BIN = python;

export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"], ["json", { outputFile: "test-results/e2e-results.json" }]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    channel: process.env.PW_CHANNEL ?? "chrome",
    viewport: { width: 1440, height: 900 },
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    launchOptions: { args: ["--no-sandbox"] },
  },
  webServer: {
    command: `bash -c 'mkdir -p ${DATA} && cd .. && CG_DATA_DIR=${DATA} CG_ENV=test CG_LOG_LEVEL=WARNING CG_LIVE_SCENARIOS_ENABLED=true CG_DEMO_TRAFFIC=true CG_WEB_DIST=web/dist ${python} -m uvicorn causalgate.app:app_factory --factory --port ${PORT}'`,
    url: `http://127.0.0.1:${PORT}/health`,
    timeout: 60_000,
    reuseExistingServer: false,
  },
});
