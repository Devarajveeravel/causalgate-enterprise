import { expect, test, type Page } from "@playwright/test";
import { BASE } from "../playwright.pages.config";

function watch(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error" && !/status of 404/.test(m.text())) errors.push(m.text()); });
  return errors;
}

test("GitHub Pages: the showcase works under a sub-path, deep links included", async ({ page }) => {
  const errors = watch(page);
  await page.goto(BASE);
  await expect(page.getByText("static snapshot")).toBeVisible();
  for (const path of ["scenarios", "gateway", "benchmarks", "governance"]) {
    const r = await page.goto(BASE + path);  // deep link: Pages answers 404.html, the SPA renders the route
    expect([200, 404]).toContain(r?.status());
    await expect(page.locator("main")).toBeVisible();
  }
  expect(errors).toEqual([]);
});

test("GitHub Pages: Evaluation Explorer and GovernBench load from recorded snapshots under the sub-path", async ({ page }) => {
  const errors = watch(page);
  await page.goto(BASE + "evaluation");
  await expect(page.getByTestId("govbench")).toContainText("GovernBench v1");
  await expect(page.getByTestId("ba-causalgate-heldout-v2")).toContainText("0/148");
  await page.getByRole("link", { name: "Scenario library", exact: true }).click();  // client-side route under the base
  await expect(page).toHaveURL(new RegExp(`${BASE}scenarios$`));
  expect(errors).toEqual([]);
});

test("GitHub Pages: the standalone GovernBench leaderboard is published next to the showcase", async ({ page }) => {
  const errors = watch(page);
  await page.goto(BASE + "governbench/");
  await expect(page.locator("h1")).toContainText("GovernBench");
  await expect(page.locator("#tbl tbody tr")).toHaveCount(15);
  expect(errors).toEqual([]);
});
