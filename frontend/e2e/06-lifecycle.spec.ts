import type { Page } from "@playwright/test";
import { apiGet, expect, settled, signIn, test } from "./support/fixtures";

// The whole incident lifecycle through the workspace dialogs, with a credential typed into every free-text field: none of it
// may be stored on the incident or shown on the page.
const SECRET = "password=Hunter2Hunter2xyz";
const LEAK = "Hunter2Hunter2xyz";
type Incident = { status: string; classification: { confirmed_fault_domain: string | null }; escalations: { status: string }[];
  resolutions: unknown[]; active_diagnosis_id: string | null };

async function action(page: Page, item: string, fill: [string, string][], submit: string | RegExp, choose: string[] = []): Promise<void> {
  await page.getByRole("button", { name: "Actions" }).click();
  await page.getByRole("menuitem", { name: item, exact: true }).click();
  const dialog = page.getByRole("dialog");
  if (!(await dialog.isVisible({ timeout: 3_000 }).catch(() => false))) return;  // some actions (start monitoring) apply directly
  for (const option of choose) await dialog.getByRole("radio", { name: option }).or(dialog.getByRole("button", { name: option })).first().click();
  for (const [label, value] of fill) await dialog.getByLabel(label).fill(value);
  await dialog.getByRole("button", { name: submit }).click();
  await expect(dialog).toHaveCount(0);
}

test("an incident goes from report to closure and back through the dialogs", async ({ page, problems }) => {
  test.setTimeout(180_000);
  await signIn(page, "e2e.operator2");
  await page.goto("/diagnose");
  await settled(page);
  await page.getByRole("button", { name: /WAN connectivity failure/ }).click();
  await expect(page.getByLabel("Title")).toHaveValue("Singapore office cannot reach any corporate service");
  await page.getByRole("button", { name: /Open and diagnose/ }).click();
  await page.waitForURL(/\/diagnose\/INC-/, { timeout: 60_000 });
  await expect(page.getByText("Likely root cause")).toBeVisible();
  const id = page.url().split("/").pop()!;
  let incident = await apiGet<Incident>(`/incidents/${id}`);
  expect(incident.status).toBe("diagnosed");
  expect(incident.active_diagnosis_id).toBeTruthy();

  // an operator can't record the classification: the menu leaves the action out (or disables it)
  await page.getByRole("button", { name: "Actions" }).click();
  await expect(page.getByRole("menuitem", { name: "Run diagnosis again", exact: true })).toBeVisible();
  const confirm = page.getByRole("menuitem", { name: "Confirm fault domain", exact: true });
  if (await confirm.count()) await expect(confirm).toBeDisabled();
  await page.keyboard.press("Escape");
  expect(problems.take()).toEqual([]);

  await signIn(page, "e2e.manager");
  await page.goto(`/diagnose/${id}`);
  await settled(page);
  await action(page, "Confirm fault domain", [["What you checked", `Carrier confirmed the circuit is down ${SECRET}`]], /^Confirm/);
  incident = await apiGet<Incident>(`/incidents/${id}`);
  expect(incident.classification.confirmed_fault_domain).toBe("wan_isp");
  await action(page, "Recommend escalation", [["Team", "WAN Operations"], ["Reason", `Carrier ticket needed ${SECRET}`]], "Record escalation");
  await action(page, "Update escalation", [["Note", `Carrier accepted ${SECRET}`]], /^Mark/, ["Assigned"]);
  await action(page, "Update escalation", [["Note", "Carrier fixed the circuit"]], /^Mark/, ["Closed"]);
  incident = await apiGet<Incident>(`/incidents/${id}`);
  expect(incident.escalations.map((e) => e.status)).toEqual(["closed"]);
  await action(page, "Propose resolution", [["What fixed it", `Carrier replaced the optic ${SECRET}`]], "Propose resolution");
  await action(page, "Start monitoring", [], /^Move to/);
  incident = await apiGet<Incident>(`/incidents/${id}`);
  expect(incident.status).toBe("monitoring");
  await action(page, "Verify resolution", [["Verification note", `Loss at 0% ${SECRET}`]], "Approve and resolve");
  await action(page, "Close incident", [["Closure note", `Done ${SECRET}`]], "Close incident");
  expect((await apiGet<Incident>(`/incidents/${id}`)).status).toBe("closed");
  await action(page, "Reopen incident", [["Why it's back", `Users report loss again ${SECRET}`]], "Reopen");
  incident = await apiGet<Incident>(`/incidents/${id}`);
  expect(incident.status).toBe("investigating");
  expect(JSON.stringify(incident)).not.toContain(LEAK);
  await expect(page.locator("body")).not.toContainText(LEAK);
  expect(problems.take()).toEqual([]);

  // the same report again is recognised as a duplicate of the reopened incident, without a contradictory strength
  await signIn(page, "e2e.operator2");
  await page.goto("/diagnose");
  await settled(page);
  await page.getByRole("button", { name: /WAN connectivity failure/ }).click();
  await page.getByRole("button", { name: /Open and diagnose/ }).click();
  await expect(page.getByText(`This looks like ${id}, which is already open`)).toBeVisible();
  await expect(page.getByText("Match strength")).toHaveCount(0);
  await page.getByRole("button", { name: `Open ${id}` }).click();
  await page.waitForURL(new RegExp(`/diagnose/${id}$`));
});
