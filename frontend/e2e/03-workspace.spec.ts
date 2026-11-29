import { expect, settled, signIn, test } from "./support/fixtures";

// INC-20260430-0410 is the seeded demo incident at New York, Singapore and Bengaluru with no supported cause.
const MULTI_SITE = "/diagnose/INC-20260430-0410";

test.beforeEach(async ({ page }) => {
  await signIn(page, "e2e.manager");
});

test("a multi-site incident is never labelled as a single site", async ({ page, problems }) => {
  await page.goto(MULTI_SITE);
  await settled(page);
  await expect(page.getByText("New York Branch and 2 more sites")).toBeVisible();
  await expect(page.locator("aside").first()).toContainText("New York +2");
  expect(problems.take()).toEqual([]);
});

test("an incident with no fault domain isn't called 'an unknown domain'", async ({ page }) => {
  await page.goto(MULTI_SITE);
  await settled(page);
  await expect(page.getByText("The diagnosis didn't identify a fault domain.")).toBeVisible();
  await expect(page.getByText("an unknown domain")).toHaveCount(0);
});

for (const width of [1024, 1280, 1440]) {
  test(`the confidence level stays inside the root-cause card at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto(MULTI_SITE);
    await settled(page);
    const card = page.locator('section[aria-label="Likely root cause"]');
    await expect(card).toContainText("Insufficient");
    const spills = await card.evaluate((section) => {
      const edge = section.getBoundingClientRect().right;
      return [...section.querySelectorAll("span")].filter((span) => span.getBoundingClientRect().right > edge + 0.5).length;
    });
    expect(spills).toBe(0);
  });
}

test("pages have a main landmark", async ({ page }) => {
  await page.goto("/incidents");
  await expect(page.getByRole("main")).toHaveCount(1);
});

test("report bars are proportional to their counts", async ({ page }) => {
  await page.goto("/reports");
  await settled(page);
  const bars = await page.locator('section[aria-label="Status"] li').evaluateAll((items) =>
    items.map((item) => ({ value: Number(item.querySelector(".font-mono")!.textContent), width: item.querySelector(".bg-chart")!.getBoundingClientRect().width })));
  expect(bars.length).toBeGreaterThanOrEqual(2);
  const [largest, other] = bars;
  expect(Math.abs(other.width / largest.width - other.value / largest.value)).toBeLessThan(0.03);
});

test("a packet trace without a port says the policy depends on the port", async ({ page, problems }) => {
  await page.goto("/observability");
  await settled(page);
  await page.getByLabel("Telemetry dataset").click();
  await page.getByRole("option", { name: "Healthy baseline" }).click();
  await page.getByRole("tab", { name: "Packet journey" }).click();
  await page.getByLabel("Source").fill("SIN-SW-01");
  await page.getByLabel("Destination").fill("DC1-SRV-APP-01");
  await page.getByLabel("Port").fill("");
  await page.getByRole("button", { name: "Trace", exact: true }).click();
  await expect(page.getByText("The firewall decision depends on the destination port; give a port to evaluate it")).toBeVisible();
  const policy = page.getByText("undetermined · depends on the destination port");
  await expect(policy).toBeVisible();
  await expect(policy).toHaveClass(/text-amber/);
  await page.getByLabel("Port").fill("443");
  await page.getByRole("button", { name: "Trace", exact: true }).click();
  await expect(page.getByText("The packet reaches its destination")).toBeVisible();
  expect(problems.take()).toEqual([]);
});
