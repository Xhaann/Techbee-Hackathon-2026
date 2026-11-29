import { defineConfig, devices } from "@playwright/test";

// Browser regression tests. `npm run test:e2e` starts an isolated API server (temporary stores and accounts, AI disabled) and
// a production build of this app in its own directory (.next-e2e), then drives Chromium against them.
const API_PORT = process.env.E2E_API_PORT ?? "8100";
const WEB_PORT = process.env.E2E_WEB_PORT ?? "3100";
const API = `http://127.0.0.1:${API_PORT}`;
const WEB = `http://127.0.0.1:${WEB_PORT}`;

export default defineConfig({
  testDir: "./e2e",
  // One worker and a fixed order: the tests share one server and its seeded demo incidents.
  workers: 1,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  timeout: 60_000,
  expect: { timeout: 15_000 },
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: WEB,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } } }],
  webServer: [
    {
      command: "node e2e/support/backend.mjs",
      url: `${API}/health`,
      env: { E2E_API_PORT: API_PORT, E2E_WEB_ORIGIN: WEB },
      reuseExistingServer: false,
      timeout: 60_000,
      // A graceful stop lets the launcher remove its temporary stores.
      gracefulShutdown: { signal: "SIGTERM", timeout: 15_000 },
    },
    {
      command: `npx next build && npx next start -H 127.0.0.1 -p ${WEB_PORT}`,
      url: `${WEB}/signin`,
      env: {
        NEXT_DIST_DIR: ".next-e2e",
        NEXT_PUBLIC_API_BASE_URL: API,
        NEXT_PUBLIC_WORKSPACE_NAME: "HCL Tech",
        NEXT_PUBLIC_WORKSPACE_SCOPE: "NOC · Production",
        NEXT_TELEMETRY_DISABLED: "1",
      },
      reuseExistingServer: false,
      timeout: 300_000,
    },
  ],
});
