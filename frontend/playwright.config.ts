import { defineConfig } from "@playwright/test";

// Manual pre-demo smoke test (DEMO_TASKLIST.md P2 item 8), not a CI gate:
// it exercises the real seeded stack from `scripts/run_demo_stack.sh`, which
// this project's CI constraint (no ANTHROPIC_API_KEY) can't provide end to
// end. Uses the system-installed Chrome via `channel: "chrome"` so no
// Playwright browser download is required.
export default defineConfig({
  testDir: "./tests/e2e",
  timeout: 30_000,
  retries: 0,
  reporter: "list",
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "http://localhost:5173",
    channel: "chrome",
    screenshot: "only-on-failure",
  },
});
