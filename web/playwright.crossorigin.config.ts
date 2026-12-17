import { defineConfig } from "@playwright/test";
import os from "node:os";
import path from "node:path";

// Frontend and backend on DIFFERENT origins, as with a Vercel frontend and a separately hosted API:
//   backend  http://127.0.0.1:8798  (CG_CORS_ORIGINS lists only the frontend origin)
//   frontend http://127.0.0.1:4181  (built with VITE_API_BASE_URL, CSP connect-src = exactly the backend origin)
//   other    http://127.0.0.1:4182  (same build, but an origin the backend does NOT allow)
const API = Number(process.env.E2E_XO_API_PORT ?? 8798);
const FE = Number(process.env.E2E_XO_FE_PORT ?? 4181);
const OTHER = Number(process.env.E2E_XO_OTHER_PORT ?? 4182);
const python = process.env.E2E_PYTHON ?? ".venv/bin/python";
const DATA = process.env.E2E_DATA_DIR ?? path.join(os.tmpdir(), `cg-e2e-xo-${process.pid}`); // stable across workers
const CFG = path.join(os.tmpdir(), `cg-vercel-xo-${process.pid}.json`);
process.env.E2E_DATA_DIR = DATA;
process.env.E2E_PYTHON_BIN = python;
process.env.E2E_XO_API = `http://127.0.0.1:${API}`;
process.env.E2E_XO_OTHER = `http://127.0.0.1:${OTHER}`;

export default defineConfig({
  testDir: "./e2e-crossorigin",
  timeout: 60_000,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${FE}`,
    channel: process.env.PW_CHANNEL ?? "chrome",
    viewport: { width: 1440, height: 900 },
    launchOptions: { args: ["--no-sandbox"] },
  },
  webServer: [
    {
      command: `bash -c 'mkdir -p ${DATA} && cd .. && CG_DATA_DIR=${DATA} CG_ENV=test CG_LOG_LEVEL=WARNING CG_LIVE_SCENARIOS_ENABLED=true CG_CORS_ORIGINS='"'"'["http://127.0.0.1:${FE}"]'"'"' ${python} -m uvicorn causalgate.app:app_factory --factory --port ${API}'`,
      url: `http://127.0.0.1:${API}/health`,
      timeout: 60_000,
      reuseExistingServer: false,
    },
    {
      command: `bash -c 'VITE_API_BASE_URL=http://127.0.0.1:${API} npx vite build --outDir dist-crossorigin --emptyOutDir >/dev/null && node scripts/configure-vercel.mjs backend --api-origin http://127.0.0.1:${API} --allow-insecure-local --out ${CFG} && node scripts/serve-static.mjs ${FE} --dist dist-crossorigin --config ${CFG}'`,
      url: `http://127.0.0.1:${FE}/`,
      timeout: 120_000,
      reuseExistingServer: false,
    },
    {
      command: `bash -c 'until [ -f dist-crossorigin/index.html ]; do sleep 0.5; done; node scripts/serve-static.mjs ${OTHER} --dist dist-crossorigin --config ${CFG}'`,
      url: `http://127.0.0.1:${OTHER}/`,
      timeout: 120_000,
      reuseExistingServer: false,
    },
  ],
});
