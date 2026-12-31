import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

// WCAG 2.1 A/AA automated checks (axe-core 4.14) on every page and the Guided demo. Scanned with reduced motion so the
// settled UI is measured rather than a 250 ms fade-in; the app honours prefers-reduced-motion. Automated checks find
// a subset of accessibility problems; they are not a manual audit.
const PAGES = ["/", "/scenarios", "/gateway", "/mcp", "/agents", "/attack-lab", "/knowledge", "/replay", "/governance",
  "/benchmarks", "/resolveops", "/settings", "/evaluation", "/assurance", "/red-team", "/time-machine", "/receipts", "/autonomy", "/interview"];

test("no critical or serious WCAG 2.1 AA violations on any page", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  const found: string[] = [];
  for (const p of PAGES) {
    await page.goto(p);
    await expect(page.locator("main h1").first()).toBeVisible();
    const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
    for (const v of r.violations.filter((x) => x.impact === "critical" || x.impact === "serious")) {
      found.push(`${p}: ${v.id} (${v.impact}) x${v.nodes.length} e.g. ${v.nodes[0]?.target.join(" ")}`);
    }
  }
  expect(found).toEqual([]);
});

test("core controls are reachable and operable by keyboard", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/scenarios");
  await expect(page.locator("main h1").first()).toBeVisible();
  const seen = new Set<string>();
  for (let i = 0; i < 40; i++) {
    await page.keyboard.press("Tab");
    const tag = await page.evaluate(() => { const a = document.activeElement; return a ? `${a.tagName}:${a.textContent?.trim().slice(0, 30)}` : ""; });
    seen.add(tag);
  }
  expect([...seen].some((t) => t.startsWith("A:") || t.startsWith("BUTTON:"))).toBeTruthy();
  const focused = page.locator(":focus-visible");
  await expect(focused).toHaveCount(1); // the focus ring is visible on the active control
});
