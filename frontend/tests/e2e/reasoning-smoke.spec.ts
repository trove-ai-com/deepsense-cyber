import { expect, test } from "@playwright/test";

/**
 * Manual pre-demo smoke test (DEMO_TASKLIST.md P2 item 8 / DEMO_REASONING.md
 * runbook). Requires the real seeded stack:
 *
 *   scripts/run_demo_stack.sh --llm off      # deterministic, no API key needed
 *   cd frontend && npm run dev               # :5173
 *   cd frontend && npm run test:e2e
 *
 * Walks the chips/lanes/button the demo narration points at, so a regression
 * in the wiring between the deterministic harness and the UI is caught
 * before a rehearsal, not during one. Runs against `--llm off` deliberately:
 * that mode is deterministic and keyless, so this test is stable in CI-like
 * environments too (no OAuth session or ANTHROPIC_API_KEY needed) — it
 * verifies UI wiring, not LLM answer quality (the golden evals own that).
 */

test.describe("Reasoning demo — deterministic smoke", () => {
  test("loads, shows the four tagged examples, and reports ready", async ({ page }) => {
    await page.goto("/reasoning");
    // The console band's live readout reports the agent state (restyled UI —
    // replaced the old .reasoning-status badge). Ready resolves to "Agent ready".
    await expect(page.locator(".band-readout-conclusion")).toContainText("Agent ready");

    const examples = page.locator(".reasoning-example");
    await expect(examples).toHaveCount(4);
    await expect(examples.nth(0)).toContainText("Single-pass");
    await expect(examples.nth(1)).toContainText("Fan-out");
    await expect(examples.nth(2)).toContainText("Fan-out");
    await expect(examples.nth(3)).toContainText("Memory");
  });

  test("asking the exposure question surfaces the timeline, attack-surface score, CVEs, and degraded state", async ({
    page,
  }) => {
    await page.goto("/reasoning");
    await page.locator(".reasoning-example").nth(0).click();
    await page.getByRole("button", { name: "Ask" }).click();

    const answer = page.locator(".reasoning-answer");
    await expect(answer).toBeVisible({ timeout: 15_000 });

    // Cross-stream timeline is defaultOpen and, for this seeded scenario, should
    // have detected the deterministic exposed-db-chain motif.
    const timeline = page.locator(".reasoning-collapsible", { hasText: "Cross-stream timeline" });
    await expect(timeline).toBeVisible();
    await expect(timeline).toHaveAttribute("open", "");
    await expect(timeline.locator(".reasoning-timeline-motifs")).toContainText("Motif:");

    // The cyber analyzers (exposure.py / cve.py) render their own accordion
    // sections — the whole point of the domain.
    await expect(page.locator(".reasoning-collapsible", { hasText: "Attack-surface score" })).toBeVisible();
    await expect(page.locator(".reasoning-collapsible", { hasText: "Matched CVEs" })).toBeVisible();

    // --llm off means every question hits the deterministic fallback.
    await expect(answer.getByText("Degraded", { exact: true })).toBeVisible();
  });

  test("a correction re-runs the job as a round-2 refine with a revised answer", async ({
    page,
  }) => {
    await page.goto("/reasoning");
    await page.locator(".reasoning-example").nth(0).click();

    const textarea = page.getByLabel("Reasoning question");
    await page.getByRole("button", { name: "Ask" }).click();
    // spec011: the input is never locked while a run streams — corrections
    // can be typed mid-run.
    await expect(textarea).toBeEnabled();

    await expect(page.locator(".reasoning-answer").first()).toBeVisible({ timeout: 15_000 });

    // Post-hoc refine: pick the synthesize-targeted chip and send a note.
    await expect(page.locator(".reasoning-correction-bar")).toBeVisible();
    await page.getByRole("radio", { name: "Reconsider the answer" }).click();
    await textarea.fill("Reconsider the severity — the exposed service may be a sanctioned staging endpoint.");
    await page.getByRole("button", { name: /Send correction/ }).click();

    // The refine streams as its own turn: round banner + a second answer.
    const banner = page.locator(".reasoning-round-banner");
    await expect(banner).toBeVisible({ timeout: 15_000 });
    await expect(banner).toContainText("Round 2");
    await expect(banner).toContainText("Operator correction");
    await expect(page.locator(".reasoning-answer")).toHaveCount(2, { timeout: 15_000 });
  });

  test("the interim-finding checkpoint holds for review and approve continues the run", async ({
    page,
  }) => {
    await page.goto("/reasoning");
    await page.getByText("Pause for review after evidence gathering").click();
    await page.locator(".reasoning-example").nth(0).click();
    await page.getByRole("button", { name: "Ask" }).click();

    // The run holds at gather→synthesize: a highlighted interim-finding card
    // with the review actions, and the composer signals the checkpoint.
    const checkpoint = page.locator(".reasoning-checkpoint");
    await expect(checkpoint).toBeVisible({ timeout: 15_000 });
    await expect(checkpoint).toContainText("Interim finding");
    await expect(checkpoint).toContainText("Awaiting your review");
    await expect(page.locator(".reasoning-composer.is-checkpoint")).toBeVisible();

    await checkpoint.getByRole("button", { name: /continue/ }).click();

    // Approval releases the hold: the answer arrives and the card keeps the
    // outcome so the trace shows the review happened.
    await expect(page.locator(".reasoning-answer")).toBeVisible({ timeout: 15_000 });
    await expect(checkpoint).toContainText("Approved by the operator");
  });

  test("Simulate live activity button is present and clickable", async ({ page }) => {
    await page.goto("/reasoning");
    const simulateBtn = page.getByRole("button", { name: /Simulate live activity/ });
    await expect(simulateBtn).toBeVisible();
    await simulateBtn.click();
    // Fires a real POST /_sim/tick — just assert it doesn't crash the page.
    await expect(page.locator("body")).not.toContainText("Uncaught");
  });

  test("theme toggle flips the document's data-theme attribute", async ({ page }) => {
    await page.goto("/reasoning");
    const toggle = page.locator(".theme-toggle");
    await expect(toggle).toBeVisible();
    const before = await page.evaluate(() => document.documentElement.dataset.theme);
    await toggle.click();
    await expect
      .poll(() => page.evaluate(() => document.documentElement.dataset.theme))
      .not.toBe(before);
  });
});

test.describe("Reasoning demo — routing", () => {
  test("root redirects to /reasoning and deep links render", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveURL(/\/reasoning$/);
    await expect(page.getByRole("link", { name: "Reasoning" })).toHaveClass(/active/);
    await expect(
      page.getByRole("heading", { name: "Ask once. See every exposure.", exact: true })
    ).toBeVisible();

    // Deep link straight to /reasoning (no client-side nav) must render the
    // same page, not a blank shell or a 404.
    await page.goto("/reasoning");
    await expect(
      page.getByRole("heading", { name: "Ask once. See every exposure.", exact: true })
    ).toBeVisible();

    // Unknown routes fall back to the reasoning workspace.
    await page.goto("/does-not-exist");
    await expect(page).toHaveURL(/\/reasoning$/);
  });
});
