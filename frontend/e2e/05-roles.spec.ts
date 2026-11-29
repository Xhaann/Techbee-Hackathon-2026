import { ask, expect, newConversation, settled, signIn, test } from "./support/fixtures";

test("an operator sees only their own incidents", async ({ page, problems }) => {
  await signIn(page, "e2e.operator");
  await page.goto("/incidents");
  await settled(page);
  await expect(page.getByText("0 incidents on record")).toBeVisible();
  await expect(page.getByText("No incidents you can see yet.")).toBeVisible();
  await page.goto("/reports");
  await settled(page);
  await expect(page.locator("main")).toContainText(/Incidents\s*0/);
  expect(problems.take()).toEqual([]);
});

test("an incident outside an operator's scope looks like a missing one", async ({ page }) => {
  await signIn(page, "e2e.operator");
  await page.goto("/diagnose/INC-20260424-0404");
  await expect(page.locator("main")).toContainText(/not found|doesn't exist|couldn't find|no incident/i);
});

test("a viewer reads everything and changes nothing", async ({ page, problems }) => {
  await signIn(page, "e2e.viewer");
  await page.goto("/incidents");
  await settled(page);
  await expect(page.getByText(/incidents on record, 10 of them demo/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Open incident" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open incident" })).toHaveCount(0);
  await page.goto("/diagnose/INC-20260424-0404");
  await settled(page);
  await expect(page.getByRole("button", { name: "Actions" })).toHaveCount(0);
  await newConversation(page);
  expect(await ask(page, "check NYC-SW-01 logs")).toMatch(/run_diagnostics|can read the conversation/);
  expect(problems.take()).toEqual([]);
});
