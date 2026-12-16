// Reproducible documentation screenshots (docs/screenshots/*.png) from a running backend.
//
//   CG_DATA_DIR=/tmp/cg-shots CG_WEB_DIST=web/dist causalgate serve --port 8811 &      # a FRESH data dir
//   CG_DATA_DIR=/tmp/cg-shots causalgate auth issue-token sam.security --env live > /tmp/live.tok
//   cd web && BASE=http://127.0.0.1:8811 LIVE_TOKEN_FILE=/tmp/live.tok node scripts/screenshots.mjs
//
// The ResolveOps view is captured first on the fresh server; then the script drives realistic demo traffic
// (scripts/export_static_demo.py --url) so the other pages have data. Every screen is a real page driven
// through its UI; nothing is mocked. The script fails on any page error or mobile overflow.
import { chromium } from "@playwright/test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const B = process.env.BASE ?? "http://127.0.0.1:8811";
const OUT = process.env.OUT ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "docs", "screenshots");
const liveToken = process.env.LIVE_TOKEN_FILE ? fs.readFileSync(process.env.LIVE_TOKEN_FILE, "utf8").trim() : null;
fs.mkdirSync(OUT, { recursive: true });

const browser = await chromium.launch({ channel: process.env.PW_CHANNEL ?? "chrome", args: ["--no-sandbox"] });
const errors = [];
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
let page = await ctx.newPage();
page.on("pageerror", (e) => errors.push(String(e)));
const shot = async (name, p = page) => { await p.waitForTimeout(700); await p.screenshot({ path: path.join(OUT, `${name}.png`) }); console.log("saved", name); };
const login = async (user) => {
  await page.goto(B + "/");
  await page.getByTestId("whoami").or(page.getByTestId(`login-${user}`)).waitFor(); // session lookup settled
  if (await page.getByTestId("whoami").isVisible()) await page.getByRole("button", { name: "Switch identity" }).click();
  await page.getByTestId(`login-${user}`).click();
  await page.getByTestId("whoami").waitFor();
};

// ---- ResolveOps on the fresh server (a first-time refund), then demo traffic for every other page ------------
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
await login("alex.agent");
await page.goto(B + "/resolveops"); await page.getByRole("button", { name: /Damaged headphones/i }).click();
await page.getByTestId("ro-send").click(); await page.getByTestId("conversation").getByText(/refund/i).first().waitFor({ timeout: 30000 });
await shot("resolveops");
execFileSync(process.env.PYTHON ?? path.join(ROOT, ".venv", "bin", "python"), [path.join(ROOT, "scripts", "export_static_demo.py"), "--url", B], { cwd: ROOT, stdio: "inherit" });

// ---- classic pages ------------------------------------------------------------------------------------------
await login("sam.security");
await page.goto(B + "/"); await page.locator("main h1").first().waitFor(); await shot("overview");
await page.goto(B + "/attack-lab"); await page.getByText("SCENARIOS PASSED", { exact: false }).first().waitFor(); await shot("attack-lab");
await page.goto(B + "/mcp"); await page.getByRole("tab", { name: "Tool-call evaluator" }).click();
await page.getByRole("button", { name: "SSRF: cloud metadata" }).click(); await page.getByTestId("evaluate").click();
await page.getByTestId("decision").waitFor(); await shot("mcp-evaluator");
await page.goto(B + "/benchmarks"); await page.locator("main h1").first().waitFor(); await shot("benchmark-center");

await login("priya.approver");
await page.goto(B + "/agents"); await page.getByTestId("run-row").first().waitFor(); await page.getByTestId("run-row").first().click(); await shot("agent-monitor");
await page.goto(B + "/governance"); await page.locator("main h1").first().waitFor(); await shot("governance");
await page.goto(B + "/replay"); await page.getByTestId("replay-run").first().waitFor();
await page.getByTestId("replay-run").filter({ hasNotText: "replay of" }).first().click();
const policy = page.getByRole("combobox").first();
const opts = await policy.locator("option").allTextContents();
const v2 = opts.find((o) => o.startsWith("v2"));
if (v2) await policy.selectOption({ label: v2 });
await page.getByTestId("replay-btn").click(); await page.getByText("Original vs replay").waitFor(); await shot("replay-debugger");

// ---- Scenario Center ----------------------------------------------------------------------------------------
await login("sam.security");
await page.goto(B + "/scenarios"); await page.getByTestId("card-mcp-rug-pull").waitFor(); await shot("scenario-library");
await page.goto(B + "/scenarios/unauthorized-refund"); await page.getByTestId("scenario-title").waitFor(); await shot("scenario-detail");
await page.getByTestId("run-scenario").click();
await page.getByTestId("approval-card").waitFor({ timeout: 30000 }); await shot("scenario-approval");
await page.getByTestId("reject-approval").click();
await page.getByTestId("comparison").waitFor({ timeout: 30000 }); await page.evaluate(() => window.scrollTo(0, 0)); await shot("scenario-control-center");
await page.getByTestId("comparison").scrollIntoViewIfNeeded(); await shot("scenario-before-after");
await page.getByRole("tab", { name: "Fix explanation" }).click(); await page.getByTestId("fix").scrollIntoViewIfNeeded(); await shot("scenario-fix-explanation");
await page.getByRole("tab", { name: "Time-travel replay" }).click(); await page.getByTestId("replay-reevaluate").click();
await page.getByTestId("replay-result").waitFor(); await page.getByTestId("replay-result").scrollIntoViewIfNeeded(); await shot("scenario-replay");
await page.goto(B + "/interview"); await page.getByTestId("iv-title").waitFor(); await shot("interview-mode");
await page.getByTestId("iv-run").click(); await page.getByTestId("comparison").waitFor({ timeout: 30000 }); await shot("interview-mode-run");
await page.goto(B + "/benchmarks"); await page.getByTestId("bench-scope").selectOption("category"); await page.getByTestId("bench-start").click();
await page.getByTestId("bench-run-detail").waitFor({ timeout: 90000 }); await page.getByTestId("bench-run-detail").scrollIntoViewIfNeeded(); await shot("benchmark-runs");
await page.goto(B + "/scenarios"); await page.getByTestId("env-switch").click(); await page.getByTestId("env-dialog").waitFor(); await shot("environment-switch");
if (liveToken) {
  await page.getByTestId("env-confirm").click();
  await page.getByTestId("live-token").fill(liveToken); await page.getByTestId("live-login").click(); await page.getByTestId("live-banner").waitFor();
  await page.goto(B + "/scenarios/rag-cross-department-leakage"); await page.getByTestId("run-scenario").click();
  await page.getByTestId("comparison").waitFor({ timeout: 30000 }); await page.evaluate(() => window.scrollTo(0, 0)); await shot("live-environment-run");
}

// ---- mobile -------------------------------------------------------------------------------------------------
const m = await browser.newContext({ viewport: { width: 390, height: 844 } });
const mp = await m.newPage(); mp.on("pageerror", (e) => errors.push(String(e)));
await mp.goto(B + "/"); await mp.getByTestId("login-sam.security").click(); await mp.getByTestId("whoami").waitFor({ state: "attached" });
await mp.goto(B + "/scenarios/mcp-rug-pull"); await mp.getByTestId("run-scenario").click(); await mp.getByTestId("comparison").waitFor({ timeout: 30000 });
await mp.evaluate(() => window.scrollTo(0, 0)); await shot("mobile-scenario-run", mp);
const overflow = await mp.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);

await browser.close();
if (errors.length || overflow > 0) {
  console.error("page errors:", errors, "mobile horizontal overflow px:", overflow);
  process.exit(1);
}
console.log("all screenshots saved to", OUT);
