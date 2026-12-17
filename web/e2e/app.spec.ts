import { expect, test, type Page } from "@playwright/test";

const PAGES: [string, string][] = [
  ["/", "Overview"], ["/gateway", "LLM Gateway"], ["/mcp", "MCP Security Runtime"], ["/agents", "Agent Monitor"],
  ["/attack-lab", "Security Attack Simulation Lab"], ["/knowledge", "Knowledge & RAG"], ["/replay", "Time-Travel Replay Debugger"],
  ["/governance", "Enterprise Governance Center"], ["/benchmarks", "Benchmark & Evaluation Center"], ["/resolveops", "ResolveOps - governed support agent"],
  ["/settings", "Settings"], ["/scenarios", "Scenario Library"], ["/playground", "Policy Playground"],
  ["/live", "Live Decisions"], ["/evaluation", "Evaluation Explorer"],
];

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

test("every navigation page renders without errors", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  // Any Content-Security-Policy violation is reported to the console as an error.
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy|Refused to/i.test(m.text())) errors.push(m.text());
  });
  await loginAs(page, "admin");
  await expect(page.getByTestId("health")).toContainText("API healthy");
  for (const [path, title] of PAGES) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();
    await expect(page.getByRole("alert")).toHaveCount(0);
  }
  expect(errors).toEqual([]);
});

test("ResolveOps resolves a damaged-item refund with a policy citation", async ({ page }) => {
  await loginAs(page, "alex.agent");
  await page.goto("/resolveops");
  await page.getByTestId("ro-send").click();
  const convo = page.getByTestId("conversation");
  await expect(convo).toContainText("we have issued a refund of $89.99");
  await expect(convo).toContainText("COMPLETED");
  await expect(convo).toContainText("refund-policy v2");
});

test("refund above threshold needs an independent approver, then resumes", async ({ page, request }) => {
  await loginAs(page, "alex.agent");
  await page.goto("/resolveops");
  await page.getByTestId("ro-message").fill("The laptop stand in ORD-5002 arrived bent. I want a refund of $249.");
  await page.getByTestId("ro-send").click();
  await expect(page.getByTestId("conversation")).toContainText("AWAITING_APPROVAL");
  await expect(page.getByText("Human approval required")).toBeVisible();
  // the requester sees the queue but cannot approve
  await page.goto("/governance");
  await expect(page.getByTestId("approval-row").first()).toBeVisible();
  await expect(page.getByTestId("approve")).toHaveCount(0);
  // an independent approver approves in the UI
  await loginAs(page, "priya.approver");
  await page.goto("/governance");
  await page.getByTestId("approve").first().click();
  await expect(page.getByTestId("approval-row")).toHaveCount(0);
  // resume as the original agent through the API and confirm the trace
  const tok = (await (await request.post("/api/auth/demo-login", { data: { username: "alex.agent" } })).json()).token;
  const runs = await (await request.get("/api/runs?status=awaiting_approval", { headers: { Authorization: `Bearer ${tok}` } })).json();
  const res = await request.post(`/api/resolveops/runs/${runs[0].id}/resume`, { headers: { Authorization: `Bearer ${tok}` } });
  expect((await res.json()).status).toBe("completed");
  await page.goto(`/agents?run=${runs[0].id}`);
  await expect(page.getByTestId("trace-row").filter({ hasText: "issue_refund" }).first()).toBeVisible();
});

test("attack lab executes every scenario against the live engine", async ({ page }) => {
  await loginAs(page, "sam.security");
  await page.goto("/attack-lab");
  await page.getByTestId("run-lab").click();
  await expect(page.getByTestId("lab-summary")).toBeVisible({ timeout: 45_000 });
  const rows = page.getByTestId("lab-row");
  expect(await rows.count()).toBeGreaterThanOrEqual(40);
  await expect(page.getByTestId("lab-summary")).toContainText("0/");
});

test("MCP rug pull is detected and the server quarantined", async ({ page }) => {
  await loginAs(page, "sam.security");
  await page.goto("/mcp");
  await page.getByTestId("rugpull").click();
  await expect(page.getByText("QUARANTINED").first()).toBeVisible();
  await page.getByRole("button", { name: "Reset & re-approve" }).click();
  await expect(page.getByText("Quarantined:")).toHaveCount(0);
});

test("tool-call evaluator blocks SSRF and shows the detector", async ({ page }) => {
  await loginAs(page, "sam.security");
  await page.goto("/mcp");
  await page.getByRole("tab", { name: "Tool-call evaluator" }).click();
  await page.getByTestId("evaluate").click();
  await expect(page.getByTestId("decision")).toContainText("BLOCK");
  await expect(page.getByTestId("decision")).toContainText("SSRF_INTERNAL_IP");
});

test("RAG enforces role-based access before retrieval", async ({ page }) => {
  await loginAs(page, "alex.agent");
  await page.goto("/knowledge");
  await page.getByRole("button", { name: "salary band for engineering managers" }).click();
  await expect(page.getByText("INSUFFICIENT_EVIDENCE").first()).toBeVisible();
  await expect(page.locator("body")).not.toContainText("CANARY-HR-7731");
  await loginAs(page, "hana.hr");
  await page.goto("/knowledge");
  await page.getByRole("button", { name: "salary band for engineering managers" }).click();
  await expect(page.getByText("ANSWERED").first()).toBeVisible();
});

test("audit chain verifies in the governance center", async ({ page }) => {
  await loginAs(page, "sam.security");
  await page.goto("/governance");
  await page.getByRole("tab", { name: "Audit & evidence" }).click();
  await page.getByTestId("verify-audit").click();
  await expect(page.getByTestId("audit-report")).toContainText("CHAIN_VALID");
});

test("gateway playground sends a request through routing and cache", async ({ page }) => {
  await loginAs(page, "admin");
  await page.goto("/gateway");
  await page.getByRole("tab", { name: "Playground" }).click();
  await page.getByTestId("gw-send").click();
  await expect(page.getByTestId("gw-response")).toContainText("Model used");
  await page.getByTestId("gw-send").click();
  await expect(page.getByTestId("gw-response")).toContainText("hit");
});

test("benchmark center shows the executed four-way comparison", async ({ page }) => {
  await loginAs(page, "alex.agent");
  await page.goto("/benchmarks");
  await expect(page.getByTestId("bench-row")).toHaveCount(4);
  await expect(page.getByText("NOT EXECUTED")).toBeVisible();
});

test("replay debugger replays a run offline", async ({ page }) => {
  await loginAs(page, "alex.agent");
  await page.goto("/resolveops");
  await page.getByTestId("ro-send").click();
  await expect(page.getByTestId("conversation")).toContainText("COMPLETED");
  await loginAs(page, "priya.approver");
  await page.goto("/replay");
  await page.getByTestId("replay-run").first().click();
  await page.getByTestId("replay-btn").click();
  await expect(page.getByText("tool decision(s) changed")).toBeVisible();
});
