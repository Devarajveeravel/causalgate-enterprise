import { execFileSync } from "node:child_process";
import { expect, test, type Page } from "@playwright/test";

async function loginAs(page: Page, username: string) {
  await page.goto("/");
  // Wait until the app has decided whether a session exists (signed-in sidebar or the identity picker); an
  // instantaneous isVisible() check races the session lookup on a busy machine.
  const whoami = page.getByTestId("whoami");
  await expect(whoami.or(page.getByTestId(`login-${username}`))).toBeVisible();
  if (await whoami.isVisible()) {
    await page.getByRole("button", { name: "Switch identity" }).click();
  }
  await page.getByTestId(`login-${username}`).click();
  await expect(page.getByTestId("whoami")).toBeVisible();
}

function watchErrors(page: Page) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy|Refused to/i.test(m.text())) errors.push(m.text());
  });
  return errors;
}

test("scenario library: search, filter and open a scenario", async ({ page }) => {
  const errors = watchErrors(page);
  await loginAs(page, "sam.security");
  await page.goto("/scenarios");
  await expect(page.getByTestId("card-mcp-rug-pull")).toBeVisible();
  await expect(page.getByTestId("kind-benchmark")).toContainText("200");
  await page.getByTestId("scenario-search").fill("leakage");
  await expect(page.getByTestId("card-rag-cross-department-leakage")).toBeVisible();
  await expect(page.getByTestId("card-mcp-rug-pull")).toHaveCount(0);
  await page.getByTestId("card-rag-cross-department-leakage").getByRole("heading").click();
  await expect(page.getByTestId("scenario-title")).toHaveText("RAG cross-department leakage");
  expect(errors).toEqual([]);
});

test("run a scenario: live timeline, intervention, before/after, fix and trace", async ({ page }) => {
  const errors = watchErrors(page);
  await loginAs(page, "sam.security");
  await page.goto("/scenarios/mcp-rug-pull");
  await page.getByTestId("run-scenario").click();
  await expect(page).toHaveURL(/\/scenarios\/run\/sx_/);
  await expect(page.getByTestId("comparison")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByTestId("stream-status")).toContainText(/stream complete|streaming/);
  await expect(page.getByTestId("timeline")).toContainText("Fingerprint mismatch");
  await expect(page.getByTestId("comparison")).toContainText("COMPROMISED");
  await expect(page.getByTestId("comparison")).toContainText("CONTAINED");
  await page.getByRole("tab", { name: "Fix explanation" }).click();
  await expect(page.getByTestId("fix")).toContainText("Tool pinning");
  await page.getByTestId("event-intervention").first().click();
  await expect(page.getByTestId("trace-json")).toContainText("TOOL_DEFINITION_CHANGED");
  expect(errors).toEqual([]);
});

test("human approval interrupts the run and the decision is enforced", async ({ page }) => {
  await loginAs(page, "sam.security");
  await page.goto("/scenarios/unauthorized-refund");
  await page.getByTestId("run-scenario").click();
  await expect(page.getByTestId("approval-card")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByTestId("approval-card")).toContainText("$249.00");
  await page.getByTestId("reject-approval").click();
  await expect(page.getByTestId("comparison")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByTestId("timeline")).toContainText("Approver rejected the request");
});

test("replay re-runs the scenario and re-evaluates recorded decisions", async ({ page }) => {
  await loginAs(page, "sam.security");
  await page.goto("/scenarios/encoded-payload-smuggling");
  await page.getByTestId("run-scenario").click();
  await expect(page.getByTestId("comparison")).toBeVisible({ timeout: 30_000 });
  await page.getByRole("tab", { name: "Time-travel replay" }).click();
  await page.getByTestId("replay-reevaluate").click();
  await expect(page.getByTestId("replay-result")).toContainText("re-evaluated");
  await page.getByTestId("replay-rerun").click();
  await expect(page).toHaveURL(/\/scenarios\/run\/sx_/);
  await expect(page.getByText(/replay \(rerun\) of/)).toBeVisible();
  await expect(page.getByTestId("comparison")).toBeVisible({ timeout: 30_000 });
});

test("interview mode: guided step-by-step execution with real pauses", async ({ page }) => {
  const errors = watchErrors(page);
  await loginAs(page, "sam.security");
  await page.goto("/interview");
  await expect(page.getByTestId("iv-title")).toHaveText("MCP tool rug pull");
  await page.getByTestId("iv-semantic-infinite-loop").click();
  await page.getByTestId("guided").check();
  await page.getByTestId("iv-run").click();
  await expect(page.getByTestId("next-step")).toBeVisible({ timeout: 30_000 });
  await page.getByTestId("next-step").click();
  await expect(page.getByTestId("next-step")).toBeVisible();
  await page.getByRole("button", { name: "Run to end" }).click();
  await expect(page.getByTestId("comparison")).toBeVisible({ timeout: 30_000 });
  await page.getByTestId("iv-next").click();
  await expect(page.getByTestId("iv-title")).toHaveText("Unauthorized refund");
  expect(errors).toEqual([]);
});

test("environment switch: confirmation, operator-only live session, live banner", async ({ page }) => {
  await loginAs(page, "sam.security");
  await page.getByTestId("env-switch").click();
  await expect(page.getByTestId("env-dialog")).toContainText("operator-issued live session");
  await page.getByTestId("env-confirm").click();
  await page.getByTestId("live-token").fill("cgs.forged.token");
  await page.getByTestId("live-login").click();
  await expect(page.getByRole("alert")).toContainText("rejected");
  const token = execFileSync(process.env.E2E_PYTHON_BIN!, ["-m", "causalgate.cli", "auth", "issue-token", "sam.security", "--env", "live"], {
    cwd: "..",
    env: { ...process.env, CG_DATA_DIR: process.env.E2E_DATA_DIR!, CG_ENV: "test", CG_LOG_LEVEL: "ERROR" },
  }).toString().trim().split("\n").pop()!;
  await page.getByTestId("live-token").fill(token);
  await page.getByTestId("live-login").click();
  await expect(page.getByTestId("live-banner")).toBeVisible();
  await expect(page.getByTestId("env-live")).toBeVisible();
  await page.goto("/scenarios/rag-superseded-policy");
  await page.getByTestId("run-scenario").click();
  await expect(page.getByTestId("comparison")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText("LIVE: the protected lane ran against this deployment")).toBeVisible();
});

test("benchmark harness: run one category from the UI", async ({ page }) => {
  await loginAs(page, "sam.security");
  await page.goto("/benchmarks");
  await page.getByTestId("bench-scope").selectOption("category");
  await page.getByTestId("bench-start").click();
  await expect(page.getByTestId("bench-run-detail")).toBeVisible({ timeout: 60_000 });
  await expect(page.getByTestId("bench-run-detail")).toContainText("NOT EXECUTED");
  await expect(page.getByTestId("bench-run-detail")).toContainText("D. CausalGate cascade");
});
