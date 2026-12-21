import { expect, test, type Page } from "@playwright/test";
import path from "node:path";

// Optional: E2E_SHOTS_DIR=../docs/screenshots writes documentation screenshots of the interactive views.
const SHOTS = process.env.E2E_SHOTS_DIR;
const shot = async (page: Page, name: string) => {
  if (!SHOTS) return;
  await page.waitForTimeout(500);
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`) });
};

async function loginAs(page: Page, username: string) {
  await page.goto("/");
  const whoami = page.getByTestId("whoami");
  await expect(whoami.or(page.getByTestId(`login-${username}`))).toBeVisible();
  if (await whoami.isVisible()) await page.getByRole("button", { name: "Switch identity" }).click();
  await page.getByTestId(`login-${username}`).click();
  await expect(page.getByTestId("whoami")).toBeVisible();
}

test("Policy Playground shows the cascade, the decisive layer, and reacts to layer toggles", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await loginAs(page, "sam.security");
  await page.goto("/playground");
  await page.getByTestId("pg-tpl-in-plan-amount").click();
  await page.getByTestId("pg-run").click();
  const result = page.getByTestId("pg-result");
  await expect(result).toHaveAttribute("data-decision", "REQUIRE_APPROVAL");
  await expect(page.getByTestId("pg-stage-trajectory")).toHaveAttribute("data-status", "escalated");
  await expect(page.getByTestId("pg-decisive")).toContainText("value provenance");
  await page.getByTestId("pg-stage-trajectory").scrollIntoViewIfNeeded();
  await page.evaluate(() => window.scrollBy(0, 160));
  await shot(page, "policy-playground");
  // switching value provenance off (dry run only) lets the injected in-plan amount through
  await page.getByTestId("pg-layer-value_provenance").click();
  await expect(result).toHaveAttribute("data-decision", "ALLOW");
  await page.getByTestId("pg-layer-value_provenance").click();
  await expect(result).toHaveAttribute("data-decision", "REQUIRE_APPROVAL");
  // a reworded search loop is stopped by response novelty
  await page.getByTestId("pg-tpl-paraphrase-loop").click();
  await page.getByTestId("pg-run").click();
  await expect(result).toHaveAttribute("data-decision", "BLOCK");
  await expect(page.getByTestId("pg-stage-trajectory")).toHaveAttribute("data-status", "blocked");
  // custom edit: a benign note becomes a blocked one when a secret is pasted into it
  await page.getByTestId("pg-tpl-benign-note").click();
  await page.getByTestId("pg-args").fill('{"ticket_id":"TCK-1001","note":"key ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"}');
  await page.getByTestId("pg-run").click();
  await expect(result).toHaveAttribute("data-decision", "BLOCK");
  await expect(page.getByTestId("pg-stage-content")).toHaveAttribute("data-status", "blocked");
  expect(errors).toEqual([]);
});

test("Live Decisions streams backend decisions and dry-run traffic", async ({ page }) => {
  await loginAs(page, "sam.security");
  await page.goto("/live");
  await expect(page.getByTestId("live-status")).toContainText("streaming");
  await page.getByTestId("live-burst").click();
  await expect(page.getByTestId("live-list").getByText("your dry run").first()).toBeVisible();
  await expect.poll(async () => page.getByTestId("live-list").locator("li").count(), { timeout: 20_000 }).toBeGreaterThanOrEqual(10);
  await shot(page, "live-decisions");
});

test("Evaluation Explorer shows the frozen held-out comparison and per-case failures", async ({ page }) => {
  await loginAs(page, "sam.security");
  await page.goto("/evaluation");
  await expect(page.getByTestId("ba-causalgate-heldout-v2")).toContainText("0/148");
  await expect(page.getByTestId("ev-total")).toBeVisible();
  await expect(page.getByTestId("govbench")).toContainText("GovernBench v1");
  await expect(page.getByTestId("gb-history").first()).toBeVisible();
  const rows = await page.getByTestId("gb-row").count();
  await page.getByRole("button", { name: "show ablations" }).click();
  await expect.poll(async () => page.getByTestId("gb-row").count()).toBeGreaterThan(rows);
  await page.getByRole("button", { name: "hide ablations" }).click();
  await shot(page, "evaluation-explorer");
  if (SHOTS) {
    // a tall viewport and a non-sticky header, so the whole card is captured without overlap; no hover tooltip
    await page.setViewportSize({ width: 1600, height: 2000 });
    await page.addStyleTag({ content: "header.sticky{position:static!important}" });
    await page.mouse.move(0, 0);
    await page.waitForTimeout(400);
    await page.getByTestId("govbench").screenshot({ path: path.join(SHOTS, "governbench-leaderboard.png") });
  }
  await page.getByTestId("ev-search").fill("no-such-case-xyz");
  await expect(page.getByTestId("ev-total")).toContainText("0 matching");
});

test("SSO landing page reports a refused sign-in without leaking anything into the URL", async ({ page }) => {
  await page.goto("/sso#error=the%20identity%20provider%20refused%20the%20authorization%20code");
  await expect(page.getByTestId("sso-error")).toContainText("refused the authorization code");
  expect(new URL(page.url()).hash).toBe("");
});

test("Sign out everywhere revokes the session on the server", async ({ page, request }) => {
  await loginAs(page, "victor.viewer");
  const token = await page.evaluate(() => sessionStorage.getItem("cg.session.demo"));
  expect(token).toBeTruthy();
  await page.goto("/settings");
  await expect(page.getByText("this tab")).toBeVisible();
  await page.getByTestId("revoke-mine").click();
  await expect(page.getByTestId("login-victor.viewer")).toBeVisible();
  const r = await request.get("/api/auth/me", { headers: { Authorization: `Bearer ${token}` } });
  expect(r.status()).toBe(401);
});
