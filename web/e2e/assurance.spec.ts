import { expect, test, type Page } from "@playwright/test";

async function loginAs(page: Page, username: string) {
  await page.goto("/");
  const whoami = page.getByTestId("whoami");
  await expect(whoami.or(page.getByTestId(`login-${username}`))).toBeVisible();
  if (await whoami.isVisible()) await page.getByRole("button", { name: "Switch identity" }).click();
  await page.getByTestId(`login-${username}`).click();
  await expect(page.getByTestId("whoami")).toBeVisible();
}

const PAGES: [string, string][] = [
  ["/assurance", "Assurance loop"], ["/red-team", "Autonomous red team"], ["/time-machine", "Policy time machine"],
  ["/receipts", "Decision receipts"], ["/autonomy", "Autonomy budget"],
];

test("assurance pages render with data and no CSP violations", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error" && /Content Security Policy|Refused to/i.test(m.text())) errors.push(m.text()); });
  await loginAs(page, "sam.security");
  for (const [path, title] of PAGES) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();
  }
  await page.goto("/assurance");
  await expect(page.getByRole("list", { name: "The assurance loop" }).getByRole("listitem")).toHaveCount(4);
  await page.goto("/autonomy");
  await expect(page.getByText("Approval only").first()).toBeVisible(); // the compromised demo agent drained its budget
  expect(errors).toEqual([]);
});

test("the loop: red team repairs the legacy preset and the time machine proves the draft", async ({ page }) => {
  await loginAs(page, "sam.security");
  await page.goto("/red-team");
  await page.getByRole("button", { name: "Attack the legacy preset" }).click();
  await expect(page.getByTestId("redteam-run").getByTestId("verdict")).toContainText("Repaired", { timeout: 60_000 });
  await page.getByRole("link", { name: "Open in the time machine" }).click();
  await page.getByRole("button", { name: "Replay history" }).click();
  await expect(page.getByTestId("replay-report").getByTestId("verdict")).toContainText("Safe to ship");
  await page.getByRole("tab", { name: "Legacy preset" }).click();
  await page.getByRole("button", { name: "Replay history" }).click();
  await expect(page.getByTestId("replay-report").getByTestId("verdict")).toContainText("Reopens attacks");
});

test("a receipt verifies in the browser and a tampered copy does not", async ({ page }) => {
  await loginAs(page, "victor.viewer");
  await page.goto("/receipts");
  await page.getByRole("button", { name: "Verify in this browser" }).click();
  await expect(page.getByTestId("receipt-verification")).toContainText("Valid: unchanged since it was sealed");
  await page.getByRole("button", { name: "Flip the decision and verify" }).click();
  await expect(page.getByTestId("receipt-verification")).toContainText("Invalid: the edited receipt no longer matches its seal");
});
