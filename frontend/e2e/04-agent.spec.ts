import { ask, expect, newConversation, settled, signIn, test } from "./support/fixtures";

// INC-20260424-0404: seeded demo incident at New York (switching fault on NYC-SW-01). NYC-RTR-01's only routing session is BGP.
const NYC = "/diagnose/INC-20260424-0404";

test.beforeEach(async ({ page }) => {
  await signIn(page, "e2e.manager");
  await page.goto(NYC);
  await settled(page);
  await newConversation(page);
});

test("incident questions are answered about this incident", async ({ page, problems }) => {
  expect(await ask(page, "what's the status of this incident?")).toMatch(/INC-20260424-0404 is (diagnosed|investigating)/);
  expect(await ask(page, "who owns it?")).toContain("INC-20260424-0404 isn't assigned to a team or an owner yet.");
  const other = await ask(page, "tell me about INC-20260101-0001");
  expect(other).toContain("so I can only answer about that one");
  expect(other).not.toContain("INC-20260101-0001");
  expect(problems.take()).toEqual([]);
});

test("replies don't overstate and read correctly", async ({ page }) => {
  const attack = await ask(page, "is this a cyber attack?");
  expect(attack).toContain("isn't ruled out");
  expect(attack).not.toMatch(/^\s*No[,.]/);
  const explained = await ask(page, "explain the current diagnosis");
  expect(explained).toContain("change records");
  expect(explained).not.toMatch(/\b[2-9] configuration change record\b/);
  expect((explained.match(/\(/g) ?? []).length).toBe((explained.match(/\)/g) ?? []).length);
});

test("human-only and change requests are not done by the agent", async ({ page }) => {
  expect(await ask(page, "mark it as resolved")).toContain("That's a decision for a person");
  expect(await ask(page, "restart the switch")).toContain("I can't make changes");
});

test("protocol engine checks are offered first and run only on approval", async ({ page }) => {
  expect(await ask(page, "run a spanning tree check")).toContain("Go ahead?");
  expect(await ask(page, "no")).toContain("won't run");
});

test("a routing check answers for the protocol asked", async ({ page }) => {
  const bgp = await ask(page, "check BGP on NYC-RTR-01");
  expect(bgp).toContain("BGP on NYC-RTR-01:");
  const ospf = await ask(page, "check OSPF on NYC-RTR-01");
  expect(ospf).toContain("NYC-RTR-01 has no OSPF sessions in the telemetry; its routing adjacencies are BGP with CORE-RTR-01");
  expect(ospf).toContain("from the earlier check");
  const eigrp = await ask(page, "check EIGRP on NYC-RTR-01");
  expect(eigrp).toContain("There's no EIGRP data in the collected telemetry");
  await expect(page.getByRole("button", { name: "Check NYC-RTR-01 OSPF and BGP sessions" })).toBeVisible();
});

test("follow-ups keep the subject and unknown devices get a clear answer", async ({ page, problems }) => {
  expect(await ask(page, "check NYC-RTR-01 interfaces")).toContain("Interface statistics for NYC-RTR-01");
  expect(await ask(page, "and the switch?")).toContain("Interface statistics for NYC-SW-01");
  const unknown = await ask(page, "check NYC-SW-07 logs");
  expect(unknown).toContain("I don't have a device called NYC-SW-07 in the inventory, so I haven't checked anything. Did you mean NYC-SW-01?");
  await expect(page.getByRole("button", { name: "check NYC-SW-01 logs" })).toBeVisible();
  expect(await ask(page, "check NYC-RTR-01 and NYC-SW-09 logs")).toContain("I don't have a device called NYC-SW-09 in the inventory, so I skipped it.");
  expect(problems.take()).toEqual([]);
});

test("a pasted credential is not shown back", async ({ page }) => {
  const reply = await ask(page, "here is the config: snmp-server community PublicRW99 RW and enable secret 5 $1$abcd$EFGHIJ",
                          "here is the config:");
  const history = await page.locator('aside[aria-label="Diagnosis agent"]').innerText();
  expect(reply).not.toContain("PublicRW99");
  expect(history).not.toContain("PublicRW99");
  expect(history).not.toContain("$1$abcd");
});

test("time questions read that window and comparisons compare the sites", async ({ page, problems }) => {
  const timeline = await ask(page, "what happened at 9am?");
  expect(timeline).toContain("between 08:50 and 09:10 UTC on 24 Apr");
  expect(await ask(page, "what happened at 3pm?")).toContain("so nothing is recorded at 15:00 UTC");
  const comparison = await ask(page, "compare New York and Singapore");
  expect(comparison).not.toContain("runbook");
  // New York has a timeline read from the question above and Singapore has nothing, so the same check is offered for Singapore.
  expect(comparison).toContain("New York Branch: Event timeline on NYC: between 08:50 and 09:10 UTC");
  expect(comparison).toContain("Singapore Branch: nothing checked yet");
  expect(comparison).toContain("I can run event timeline for Singapore Branch");
  expect(comparison).not.toContain("None");
  await expect(page.getByRole("button", { name: "Run 1 read-only check" })).toBeVisible();
  expect(problems.take()).toEqual([]);
});
