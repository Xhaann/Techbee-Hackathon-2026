import { API, expect, signIn, test } from "./support/fixtures";

test("a signed-out visit asks to sign in", async ({ page }) => {
  await page.goto("/diagnose");
  await expect(page.locator("button[type=submit]")).toBeVisible();
  await expect(page.getByLabel("Password")).toBeVisible();
});

test("a wrong password is refused with a message", async ({ page }) => {
  await page.goto("/signin");
  await page.getByLabel("ID").fill("e2e.manager");
  await page.getByLabel("Password").fill("wrong-password-000");
  await page.locator("button[type=submit]").click();
  await expect(page.getByText("That ID or password is incorrect.")).toBeVisible();
  await expect(page).toHaveURL(/\/signin/);
});

test("signing in opens the workspace without errors", async ({ page, problems }) => {
  await signIn(page, "e2e.manager");
  await expect(page).toHaveURL(/\/diagnose/);
  expect(problems.take()).toEqual([]);
});

test("a session revoked elsewhere returns to sign-in", async ({ page }) => {
  await signIn(page, "e2e.viewer");
  const token = await page.evaluate(() => window.sessionStorage.getItem("noc.token"));
  expect(token).toBeTruthy();
  const logout = await fetch(`${API}/auth/logout`, { method: "POST", headers: { authorization: `Bearer ${token}` } });
  expect(logout.status).toBe(204);
  const verify = await fetch(`${API}/auth/verify`, { method: "POST", headers: { authorization: `Bearer ${token}` } });
  expect(verify.status).toBe(401);
  await page.goto("/incidents");
  await expect(page.getByLabel("Password")).toBeVisible();
});
