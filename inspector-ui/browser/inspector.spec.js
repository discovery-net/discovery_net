import { expect, test } from "@playwright/test";
const verify = process.env.INSPECTOR_TEST_LEAN === "1";
test.beforeEach(async ({ page, baseURL }) => {
  const faults = [];
  page.on("pageerror", (e) => faults.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error") faults.push(m.text());
  });
  page.on("request", (r) => {
    if (!r.url().startsWith(baseURL + "/")) faults.push(r.url());
  });
  page.on("response", (r) => {
    if (r.status() >= 400) faults.push(r.url());
  });
  page.faults = faults;
});
test.afterEach(async ({ page }) => expect(page.faults).toEqual([]));
test("Inspect a signed proof, trace an assumption and return to the graph", async ({ page }) => {
  test.setTimeout(150_000);
  await page.goto("/#lean");
  const rows = page.locator(".ln-row");
  await expect(rows).toHaveCount(9);
  if (verify) {
    await expect(rows.first()).toContainText("Conditional", { timeout: 120_000 });
    await expect(page.locator(".ln-details")).toContainText("1 of 2 proved");
    await expect(rows.filter({ hasText: "onePair" })).toContainText("Check failed");
    await expect(rows.filter({ hasText: "oddSquare" })).toContainText("Refutation verified");
    await expect(rows.filter({ hasText: "fiveSquared" })).toContainText("Assumption refuted");
  } else {
    await expect(page.locator(".ln-list .ln-unchecked")).toHaveCount(9);
    await expect(page.locator(".ln-details")).toContainText("2 declared");
  }
  await page.getByRole("button", { name: "Inspect source" }).click();
  const reader = page.getByRole("dialog");
  await expect(reader.locator(".rd-files")).toContainText("theorem evenSum");
  await expect(reader.locator(".katex").first()).toBeVisible();
  await reader.getByRole("button", { name: /Every double is even/ }).click();
  await expect(reader.locator(".rd-heading h2")).toHaveText("Every double is even");
  await reader.getByRole("button", { name: "Back", exact: true }).click();
  await reader.getByRole("button", { name: "Save contribution" }).click();
  await reader.getByRole("button", { name: "Show in graph" }).click();
  await expect(page.locator("canvas")).toBeVisible();
  await page.getByLabel("Highlight a contribution type").selectOption("lean:all");
  await expect(page.locator(".graph-count")).toContainText("9 highlighted");
  await page.getByRole("link", { name: "Saved contributions" }).click();
  await page.reload();
  await expect(page.locator(".br-row")).toHaveCount(1);
});
test("Replay labels later evidence and never displays an old check as a historical verdict", async ({
  page,
}) => {
  await page.goto("/");
  await page.getByLabel("View graph at block").fill("15");
  await expect(page.locator(".latest .ln-badge")).toHaveCount(0);
  await page.locator(".contribution").first().click();
  await expect(page.locator(".ln-asof")).toContainText("through block 17");
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Jump to latest block" }).click();
  await expect(page.locator(".latest .ln-badge")).toHaveCount(5);
});
test("A different ledger height cannot supply a check for current records", async ({ page }) => {
  await page.route("**/api/lean", async (route) => {
    const response = await route.fetch();
    const json = await response.json();
    json.indexed_height--;
    await route.fulfill({ response, json });
  });
  await page.goto("/#lean");
  await expect(page.getByText(/results are unavailable/i)).toBeVisible();
  await expect(page.locator(".ln-badge")).toHaveCount(0);
});
test("Search and signed source fit a narrow screen in dark mode", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 780 });
  await page.goto("/#lean");
  await page.getByRole("button", { name: "Switch to dark mode" }).click();
  await page.getByLabel("Search Lean artifacts").fill("evenSum");
  await page.locator(".ln-row").click();
  await expect(page.locator(".rd-files")).toContainText("evenSum.lean");
  await page.keyboard.press("Escape");
  for (const view of ["Overview", "Feed", "Explore", "Graph", "Lean", "Network"]) {
    await page.locator("header nav").getByText(view, { exact: true }).click();
    await expect(page.locator("header nav [aria-current=page]")).toHaveText(view);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
  }
});
