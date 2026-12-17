import { expect, test } from "@playwright/test";

test("public demo: no Live tab, no administrator, disclosure and visitor banner shown", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByTestId("login-sam.security")).toBeVisible();
  await expect(page.getByTestId("login-tab-live")).toHaveCount(0);
  await expect(page.getByTestId("login-admin")).toHaveCount(0);
  await expect(page.getByTestId("real-vs-simulated")).toBeVisible();
  await page.getByTestId("login-sam.security").click();
  await expect(page.getByTestId("public-demo-banner")).toBeVisible();
  await expect(page.getByTestId("env-switch")).toHaveCount(0);
});

test("public demo: one visitor's execution is invisible to another visitor", async ({ browser }) => {
  const a = await browser.newContext();
  const pa = await a.newPage();
  await pa.goto("/");
  await pa.getByTestId("login-sam.security").click();
  await expect(pa.getByTestId("whoami")).toBeVisible();
  await pa.goto("/scenarios/mcp-rug-pull");
  await pa.getByTestId("run-scenario").click();
  await expect(pa.getByTestId("comparison")).toBeVisible({ timeout: 30_000 });
  const runUrl = pa.url();
  expect(runUrl).toMatch(/\/scenario-executions\/sx_|\/runs\/sx_|sx_[0-9a-f]+/);
  const executionId = runUrl.match(/sx_[0-9a-f]+/)![0];

  // Same demo identity, different visitor session: the execution does not exist for them.
  const b = await browser.newContext();
  const pb = await b.newPage();
  await pb.goto("/");
  await pb.getByTestId("login-sam.security").click();
  await expect(pb.getByTestId("whoami")).toBeVisible();
  const status = await pb.evaluate(async (id) => {
    const token = sessionStorage.getItem("cg.token") ?? Object.values(sessionStorage).find((v) => String(v).startsWith("cgs.")) ?? "";
    const own = await fetch("/api/auth/me", { headers: { Authorization: `Bearer ${token}` } });
    const r = await fetch(`/api/scenario-executions/${id}`, { headers: { Authorization: `Bearer ${token}` } });
    return { me: own.status, execution: r.status };
  }, executionId);
  expect(status).toEqual({ me: 200, execution: 404 }); // authenticated, yet the other visitor's run does not exist
  await pb.goto(runUrl);
  await expect(pb.getByTestId("comparison")).toHaveCount(0);
  await a.close();
  await b.close();
});

test("public demo: shared workspace writes are refused for visitors", async ({ page }) => {
  await page.goto("/");
  await page.getByTestId("login-sam.security").click();
  await expect(page.getByTestId("whoami")).toBeVisible();
  const res = await page.evaluate(async () => {
    const token = sessionStorage.getItem("cg.token") ?? Object.values(sessionStorage).find((v) => String(v).startsWith("cgs.")) ?? "";
    const r = await fetch("/api/mcp/servers/partner-analytics/approve", { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: "{}" });
    return { status: r.status, body: await r.text(), hasToken: token.length > 0 };
  });
  expect(res.hasToken).toBe(true);
  expect(res.status).toBe(403);
  expect(res.body).toContain("read-only public demo");
});
