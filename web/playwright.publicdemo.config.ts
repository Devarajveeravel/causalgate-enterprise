import { defineConfig } from "@playwright/test";
import os from "node:os";
import path from "node:path";

// Profile B in a real browser: production settings, Live plane disabled, CG_PUBLIC_DEMO=true, serving web/dist.
const PORT = Number(process.env.E2E_PD_PORT ?? 8797);
const python = process.env.E2E_PYTHON ?? ".venv/bin/python";
const DATA = process.env.E2E_PD_DATA_DIR ?? path.join(os.tmpdir(), `cg-e2e-public-${process.pid}`);
process.env.E2E_PD_DATA_DIR = DATA;

export default defineConfig({
  testDir: "./e2e-publicdemo",
  timeout: 60_000,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    channel: process.env.PW_CHANNEL ?? "chrome",
    viewport: { width: 1440, height: 900 },
    launchOptions: { args: ["--no-sandbox"] },
  },
  webServer: {
    command: `bash -c 'mkdir -p ${DATA} && cd .. && CG_ENV=production CG_DATA_DIR=${DATA} CG_LIVE_ENVIRONMENT_ENABLED=false CG_PUBLIC_DEMO=true CG_DEMO_MODE=true CG_LOG_LEVEL=WARNING CG_WEB_DIST=web/dist ${python} -m uvicorn causalgate.app:app_factory --factory --port ${PORT}'`,
    url: `http://127.0.0.1:${PORT}/health`,
    timeout: 60_000,
    reuseExistingServer: false,
  },
});
