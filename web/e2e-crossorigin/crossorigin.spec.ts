import { execFileSync } from "node:child_process";
import { expect, test } from "@playwright/test";

const API = process.env.E2E_XO_API!;
const OTHER = process.env.E2E_XO_OTHER!;

function liveToken(user: string): string {
  return execFileSync(process.env.E2E_PYTHON_BIN!, ["-m", "causalgate.cli", "auth", "issue-token", user, "--env", "live"], {
    cwd: "..",
    env: { ...process.env, CG_DATA_DIR: process.env.E2E_DATA_DIR!, CG_ENV: "test", CG_LOG_LEVEL: "ERROR" },
  }).toString().trim().split("\n").pop()!;
}

test("separate frontend and backend origins: demo login, API calls, SSE, download, logout", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  const apiCalls: string[] = [];
  page.on("request", (r) => { if (r.url().startsWith(API)) apiCalls.push(r.url()); });

  await page.goto("/");
  await page.getByTestId("login-sam.security").click();
  await expect(page.getByTestId("whoami")).toBeVisible();
  expect(apiCalls.some((u) => u.includes("/api/auth/demo-login"))).toBe(true); // went to the backend origin

  await page.goto("/scenarios/mcp-rug-pull");
  await page.getByTestId("run-scenario").click();
  await expect(page.getByTestId("comparison")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByTestId("stream-status")).toContainText(/stream complete|streaming/); // SSE, cross-origin
  expect(apiCalls.some((u) => u.includes("/stream?after="))).toBe(true);

  const [dl] = await Promise.all([page.waitForEvent("download"), page.getByTestId("export-json").click()]);
  expect(dl.suggestedFilename()).toMatch(/^causalgate-scenario-sx_.*\.json$/);

  await page.getByRole("button", { name: "Switch identity" }).click();
  await expect(page.getByTestId("login-sam.security")).toBeVisible();
  expect(errors).toEqual([]);
});

test("separate origins: operator live-token login uses the configured API base", async ({ page }) => {
  await page.goto("/");
  await page.getByTestId("login-sam.security").click();
  await page.getByTestId("env-switch").click();
  await page.getByTestId("env-confirm").click();
  await page.getByTestId("live-token").fill(liveToken("sam.security"));
  await page.getByTestId("live-login").click();
  await expect(page.getByTestId("live-banner")).toBeVisible();
  await expect(page.getByTestId("env-live")).toBeVisible();
});

test("CSP allows only the configured API origin", async ({ page }) => {
  await page.goto("/");
  const result = await page.evaluate(async (api) => {
    const violations: string[] = [];
    document.addEventListener("securitypolicyviolation", (e) => violations.push(e.blockedURI));
    const ok = await fetch(`${api}/health`).then((r) => r.status).catch(() => -1);
    const blocked = await fetch("https://example.com/").then(() => "fetched").catch(() => "blocked");
    const otherLocal = await fetch(api.replace("127.0.0.1", "localhost") + "/health").then(() => "fetched").catch(() => "blocked");
    await new Promise((r) => setTimeout(r, 200));
    return { ok, blocked, otherLocal, violations };
  }, API);
  expect(result.ok).toBe(200);
  expect(result.blocked).toBe("blocked");
  expect(result.otherLocal).toBe("blocked"); // same port, different host name: not the exact origin
  expect(result.violations.length).toBeGreaterThanOrEqual(2);
});

test("CORS: the backend refuses an origin that is not configured", async ({ page, request }) => {
  const allowed = await request.fetch(`${API}/api/auth/demo-users`, {
    method: "OPTIONS",
    headers: { Origin: "http://127.0.0.1:4181", "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization" },
  });
  expect(allowed.headers()["access-control-allow-origin"]).toBe("http://127.0.0.1:4181");
  const refused = await request.fetch(`${API}/api/auth/demo-users`, {
    method: "OPTIONS",
    headers: { Origin: OTHER, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization" },
  });
  expect(refused.headers()["access-control-allow-origin"]).toBeUndefined();
  // and in a real browser on the unapproved origin, the app cannot talk to the backend at all
  await page.goto(`${OTHER}/`);
  const outcome = await page.evaluate(async (api) => fetch(`${api}/api/auth/demo-users`).then(() => "read").catch(() => "blocked"), API);
  expect(outcome).toBe("blocked");
});
