// Screenshots of the public-demo profile (docs/screenshots/public-demo-*.png) from a real backend:
//
//   CG_ENV=production CG_LIVE_ENVIRONMENT_ENABLED=false CG_PUBLIC_DEMO=true CG_DATA_DIR=/tmp/cg-pd \
//     CG_WEB_DIST=web/dist causalgate serve --port 8812 &
//   cd web && BASE=http://127.0.0.1:8812 node scripts/screenshots-public-demo.mjs
import { chromium } from "@playwright/test";
import path from "node:path";
import { fileURLToPath } from "node:url";

const B = process.env.BASE ?? "http://127.0.0.1:8812";
const OUT = process.env.OUT ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "docs", "screenshots");
const browser = await chromium.launch({ channel: process.env.PW_CHANNEL ?? "chrome", args: ["--no-sandbox"] });
const page = await (await browser.newContext({ viewport: { width: 1440, height: 900 } })).newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
await page.goto(B + "/");
await page.getByTestId("real-vs-simulated").waitFor();
await page.waitForTimeout(500);
await page.screenshot({ path: path.join(OUT, "public-demo-login.png") });
console.log("saved public-demo-login");
await page.getByTestId("login-sam.security").click();
await page.getByTestId("public-demo-banner").waitFor();
await page.goto(B + "/scenarios");
await page.getByTestId("real-vs-simulated").waitFor();
await page.waitForTimeout(700);
await page.screenshot({ path: path.join(OUT, "public-demo-scenarios.png") });
console.log("saved public-demo-scenarios");
await browser.close();
if (errors.length) { console.error(errors); process.exit(1); }
