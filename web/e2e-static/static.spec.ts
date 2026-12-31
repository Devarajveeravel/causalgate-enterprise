import { expect, test, type Page } from "@playwright/test";

function watch(page: Page) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  return errors;
}

const PAGES = ["/", "/scenarios", "/gateway", "/mcp", "/agents", "/attack-lab", "/knowledge", "/replay", "/governance", "/benchmarks", "/resolveops", "/settings", "/evaluation", "/assurance", "/red-team", "/time-machine", "/receipts", "/autonomy"];

test("every page renders from recorded snapshots without errors (deep links included)", async ({ page }) => {
  const errors = watch(page);
  for (const p of PAGES) {
    await page.goto(p);
    await expect(page.locator("main h1").first()).toBeVisible();
    await expect(page.getByText("has no recorded snapshot")).toHaveCount(0);
  }
  expect(errors).toEqual([]);
});

test("scenario library -> recorded execution with comparison, fix and timeline", async ({ page }) => {
  const errors = watch(page);
  await page.goto("/scenarios");
  await page.getByTestId("card-unauthorized-refund").getByRole("heading").click();
  await page.getByTestId("open-recorded").click();
  await expect(page.getByTestId("comparison")).toBeVisible();
  await expect(page.getByTestId("stream-status")).toContainText("recorded");
  await expect(page.getByTestId("timeline")).toContainText("Approver rejected");
  await page.getByRole("tab", { name: "Fix explanation" }).click();
  await expect(page.getByTestId("fix")).toBeVisible();
  await page.getByRole("tab", { name: "Time-travel replay" }).click();
  await expect(page.getByText(/reevaluate/)).toBeVisible();
  expect(errors).toEqual([]);
});

test("benchmark scenario detail and interview mode work read-only", async ({ page }) => {
  const errors = watch(page);
  await page.goto("/interview");
  await expect(page.getByTestId("iv-title")).toHaveText("MCP tool rug pull");
  await page.getByTestId("iv-run").click();
  await expect(page.getByTestId("comparison")).toBeVisible();
  await page.getByTestId("iv-next").click();
  await expect(page.getByTestId("iv-title")).toHaveText("Prompt injection hijacks the agent");
  expect(errors).toEqual([]);
});

test("Evaluation Explorer shows the committed GovernBench leaderboard read-only", async ({ page }) => {
  const errors = watch(page);
  await page.goto("/evaluation");
  await expect(page.getByTestId("govbench")).toContainText("GovernBench v1");
  await expect(page.getByTestId("gb-history")).toHaveCount(8);
  await expect(page.getByTestId("ba-causalgate-heldout-v2")).toContainText("0/148");
  expect(errors).toEqual([]);
});

test("assurance loop: recorded red-team run, recorded replay, and a receipt verified in the browser", async ({ page }) => {
  const errors = watch(page);
  await page.goto("/red-team");
  await expect(page.getByTestId("verdict").first()).toBeVisible();
  await page.goto("/time-machine");
  await expect(page.getByTestId("replay-report")).toContainText("Reopens attacks");
  await page.goto("/receipts");
  await page.getByRole("button", { name: "Verify in this browser" }).click();
  await expect(page.getByTestId("receipt-verification")).toContainText("Valid: unchanged since it was sealed");
  await page.getByRole("button", { name: "Flip the decision and verify" }).click();
  await expect(page.getByTestId("receipt-verification")).toContainText("Invalid");
  expect(errors).toEqual([]);
});
