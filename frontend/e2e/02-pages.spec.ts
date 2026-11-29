import { expect, PAGES, settled, signIn, test, type User } from "./support/fixtures";

// Every page renders for every role at desktop, tablet and phone widths: no console errors, failed requests or sideways scroll.
const ROLES: User[] = ["e2e.manager", "e2e.operator", "e2e.viewer"];
const WIDTHS = [1440, 768, 390];

for (const user of ROLES) {
  test(`every page renders for ${user}`, async ({ page, problems }) => {
    test.setTimeout(180_000);
    await signIn(page, user);
    problems.take();
    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 });
      for (const path of PAGES) {
        await page.goto(path);
        await settled(page);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        expect.soft(overflow, `${path} at ${width}px scrolls sideways`).toBeLessThanOrEqual(0);
        expect.soft(problems.take(), `${path} at ${width}px`).toEqual([]);
      }
    }
  });
}
