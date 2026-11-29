import { test as base, expect, type Page } from "@playwright/test";
import { ACCOUNTS } from "./accounts.mjs";

export const API = `http://127.0.0.1:${process.env.E2E_API_PORT ?? "8100"}/api/v1`;
export type User = "e2e.manager" | "e2e.operator" | "e2e.operator2" | "e2e.viewer";
export const PAGES = ["/diagnose", "/incidents", "/insights", "/observability", "/protocols", "/knowledge", "/reports", "/cli", "/help",
  "/settings"];

function password(user: User): string {
  return ACCOUNTS.find((account) => account.username === user)!.password;
}

/** Console errors, uncaught exceptions and failed requests seen by the page, so a test can assert there were none. */
export class Problems {
  readonly items: string[] = [];
  constructor(page: Page) {
    page.on("console", (message) => {
      if (message.type() === "error") this.items.push(`console: ${message.text()}`);
    });
    page.on("pageerror", (error) => this.items.push(`exception: ${error.message}`));
    page.on("requestfailed", (request) => {
      const reason = request.failure()?.errorText ?? "";
      if (!/ERR_ABORTED|cancel/i.test(reason)) this.items.push(`failed: ${request.method()} ${request.url()} ${reason}`);
    });
    page.on("response", (response) => {
      if (response.status() >= 400) this.items.push(`${response.status()} ${response.request().method()} ${response.url()}`);
    });
  }
  take(): string[] {
    return this.items.splice(0);
  }
}

export const test = base.extend<{ problems: Problems }>({
  // The callback is Playwright's fixture hand-off, named so the React hooks lint rule doesn't mistake it for React's use().
  problems: async ({ page }, provide) => {
    await provide(new Problems(page));
  },
});
export { expect };

export async function signIn(page: Page, user: User): Promise<void> {
  await page.goto("/signin");
  await page.evaluate(() => window.sessionStorage.clear());
  await page.goto("/signin");
  await page.getByLabel("ID").fill(user);
  await page.getByLabel("Password").fill(password(user));
  await page.locator("button[type=submit]").click();
  await page.waitForURL((url) => !url.pathname.startsWith("/signin"));
}

/** Waits until the page has rendered its content: no loading skeletons left. Live pages keep a stream open, so network idle
 * is never reached and is not used. */
export async function settled(page: Page): Promise<void> {
  await expect(page.locator("main")).toBeVisible();
  await expect(page.locator("main .animate-pulse")).toHaveCount(0);
}

export async function apiToken(user: User): Promise<string> {
  const response = await fetch(`${API}/auth/login`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: user, password: password(user) }),
  });
  return (await response.json()).token;
}

export async function apiGet<T = Record<string, unknown>>(path: string, user: User = "e2e.manager"): Promise<T> {
  const response = await fetch(`${API}${path}`, { headers: { authorization: `Bearer ${await apiToken(user)}` } });
  return response.json() as Promise<T>;
}

const AGENT = 'aside[aria-label="Diagnosis agent"]';

export async function newConversation(page: Page): Promise<void> {
  await page.locator(AGENT).getByRole("button", { name: "New conversation" }).click();
  await expect(page.locator(`${AGENT} [aria-live="polite"]`)).toBeVisible();
}

/** Sends a message to the agent and returns the reply that follows it. `shown` is how the message appears in the list when it
 * differs from what was typed (a credential in it is shown redacted): its leading text is enough. */
export async function ask(page: Page, message: string, shown: string = message): Promise<string> {
  const list = page.locator(`${AGENT} [aria-live="polite"]`);
  await page.getByLabel("Message the diagnosis agent").fill(message);
  await page.getByLabel("Message the diagnosis agent").press("Enter");
  await page.waitForFunction(({ selector, text }) => {
    const element = document.querySelector(selector);
    if (!element || element.getAttribute("aria-busy") === "true") return false;
    const items = [...element.children] as HTMLElement[];
    const at = items.findLastIndex((item) => item.innerText.trim().startsWith(text));
    return at >= 0 && at < items.length - 1 && items[items.length - 1].innerText.trim().length > 10;
  }, { selector: `${AGENT} [aria-live="polite"]`, text: shown }, { timeout: 30_000 });
  await expect(list).toHaveAttribute("aria-busy", "false");
  return list.evaluate((element, text) => {
    const items = [...element.children] as HTMLElement[];
    const at = items.findLastIndex((item) => item.innerText.trim().startsWith(text));
    return items.slice(at + 1).map((item) => item.innerText).join("\n");
  }, shown);
}
