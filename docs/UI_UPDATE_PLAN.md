# Plan: port the new Trove brand-system UI into deepsense-cyber

**Status:** ✅ implemented 2026-08-01 · **Owner:** next frontend agent · **Written:** 2026-08-01

> **Implementation notes (2026-08-01).** Done via the recommended strategy:
> adopted the `reasoning_agent/` layout, took the new video design layer + baseline
> components verbatim, and re-applied the cyber diff on top. Decisions taken: (1)
> **adopt `reasoning_agent/` layout** — yes; (2) `tokens.css` + `check-contrast.mjs`
> are the spec (no `DESIGN_SYSTEM.md` in the video tree); (3) **`check:contrast`
> wired into CI** as a new `frontend` job (typecheck + build + contrast).
> Verified: `npm run typecheck`, `npm run build`, `npm run check:contrast`
> (**60/60 gated checks pass**, incl. cyber grade/severity chips + meter).
>
> Re-tokening detail: the cyber grade meter/chips no longer hardcode
> `var(--success|warning|high|error)`. A shared `gradeStyle()` in
> `reasoningStyles.ts` maps A–F onto the WCAG-audited severity/accent tokens and
> resolves to real hex through the theme-aware palette, so `chipStyle()` renders
> the same audited chip the gate already checks. The exposure-meter track uses the
> sanctioned neutral `--wash-a3` fill (the old `background: var(--surface-3)` would
> have failed the source-hygiene gate) and the fleet filter focus uses
> `--ds-focus-ring` (dropping the old lime `rgba(141,198,63,…)` glow).
> `check-contrast.mjs` audits token *values*, not element class names, so no
> enumeration extension was needed — the cyber badges pass by reusing audited
> tokens. The cyber e2e spec was already the correct target (new-UI selectors +
> cyber assertions) and was kept as-is.
>
> **Two inherited issues also fixed in this pass** (both predated the port; they
> came verbatim from the video baseline): (1) `AskConsole.extractEntityIds`'s
> regex stopped at dots, so a dotted-IP host id like `HOST-198.51.100.23` was
> truncated to `HOST-198` in a "wrong entity" correction note — the tail now
> allows dots (`(?:-[A-Z0-9.]+)+`), captures the id whole, still rejects bare
> `U.S.` (no hyphen) and drops trailing sentence punctuation; (2) the e2e's
> `.reasoning-status .badge` "Ready" assertion targeted a selector the restyled
> UI no longer renders — it now asserts the console band's live readout
> (`.band-readout-conclusion` → "Agent ready").

## Context — why this exists

`deepsense-cyber` was built by mirroring `deepsense-video` and retargeting it to
the internet host-scanning / attack-surface domain. At mirror time the video repo
was at commit `8ba95cc` (2026-07-27). **Its frontend then used the *old* visual
system** — a navy/lime Trove theme (`--trove-navy #2d2e7b` / `--trove-green
#8dc63f`, `Inter` type) — so that's what the cyber frontend currently ships.

Since then `deepsense-video` `main` advanced to `3d9db2c` (2026-08-01) and landed
a full **Trove design-system restyle** the cyber mirror never received:

> commit `1461b23cf3` — *"Restyle reasoning-agent frontend with Trove brand system"*
> (`styles.css` +1265/−462, new `styles/tokens.css` +294, `HeroMark.tsx`, brand
> marks, WCAG contrast gate, self-hosted variable fonts, `reasoning_agent/` reorg)

**Goal:** bring the cyber frontend onto the new brand system **without losing the
cyber-specific features** (Fleet view, Exposure/CVE answer sections, cyber
domain constants, per-stream lanes). The backend is unaffected — this is
frontend-only.

## Source of truth (study these first)

- `deepsense-video` `main` — currently `3d9db2c4d9`; use latest `main`.
- **Restyle commit `1461b23cf3`** — the exact diff to replicate. Read it first.
- Layout-refactor commits that preceded it (the UI moved directories):
  `babc4e96` (group UI under `reasoning-agent/`), `eeee0a12`/`7524e63` (rename to
  `reasoning-agent`, flatten to root), `66ef38d` (backend move).
- **Clone fresh with `gh`** (the scratchpad clone can't `git fetch` over HTTPS —
  auth fails headless): `gh repo clone trove-ai-com/deepsense-video /tmp/dsv-new`
  then work from `/tmp/dsv-new` at `origin/main`.
- `tokens.css`'s header names `DESIGN_SYSTEM.md` as the source of truth, **but that
  file is not committed to the video tree** — treat `styles/tokens.css` +
  `check-contrast.mjs` as the authoritative spec; ask the human if a
  `DESIGN_SYSTEM.md` exists elsewhere.

## What the new UI introduces (bring these over)

| New/changed | What it is |
|---|---|
| `frontend/src/styles/tokens.css` (NEW) | The `--ds-*` token layer: brand `--ds-ink #0E2A24` / `--ds-teal #0F6E56` / `--ds-mint #7FC3AC` / `--ds-guide`, a neutral ramp, and **WCAG-audited** severity + status colors with matching `--ds-wash-*` tints. Components must reference these — no hardcoded hex. |
| `frontend/src/styles.css` (rewritten) | Fully reworked to consume the tokens (+1265/−462). |
| Typography (package.json) | Self-hosted variable fonts: `@fontsource-variable/archivo`, `@fontsource-variable/instrument-sans`, `@fontsource-variable/spline-sans-mono` (imported in `main.tsx`). |
| `frontend/src/components/HeroMark.tsx` (NEW) + `src/assets/brand/*.svg` + `public/favicon.svg` | Brand mark / hero lockup. |
| `frontend/scripts/check-contrast.mjs` (NEW) + `npm run check:contrast` | Accessibility gate (WCAG contrast ratios). New CI-worthy check. |
| `reasoning_agent/` reorg | UI moved: `src/pages/Reasoning.tsx` → `src/reasoning_agent/Reasoning.tsx`; `src/components/reasoning/*` → `src/reasoning_agent/components/*`; `src/reasoning*.ts` → `src/reasoning_agent/*`. |
| `ReasoningJobHistory.tsx` (NEW) | Job-history ledger **extracted out of `AskConsole.tsx`** (AskConsole −177). |
| `App.tsx` / `Reasoning.tsx` | Restructured hero band + layout (+93/−36, +105/−29). |

## Cyber features that MUST be preserved (re-apply onto the new UI)

These are the deepsense-cyber additions the mirror made on top of the old UI.
The repo has **no baseline commit** (all files are untracked), so there is no
clean `git diff` — this list is the authoritative record. Every item must land
again after the restyle.

1. **Fleet module**
   - `src/pages/Fleet.tsx` (page: polls `getFleet`, `?host=` row→console nav).
   - `src/components/reasoning/FleetInventory.tsx` (filterable host table + grade badges).
   - `App.tsx`: `Fleet` import, `/fleet` nav `<Link>`, `/fleet` `<Route>`.
   - `Reasoning.tsx`: `useSearchParams` → seed `entityId` from `?host=`.
   - `reasoningApi.ts`: `FleetHost`, `FleetResponse`, `getFleet()`.
   - CSS: `.reasoning-fleet-*` block in `styles.css`.
2. **Exposure + CVE answer sections** (the domain novelty in the answer card)
   - `AnswerCard.tsx`: `ExposureBreakdown` + `CveList` components, `gradeColor()`,
     and the two `<Collapsible>` sections ("Attack-surface score", "Matched CVEs")
     inserted after the timeline section; imports `ExposureScore`/`CveMatch`.
   - `reasoningApi.ts`: `ExposureFactor` / `ExposureScore` / `CveMatch` interfaces;
     `exposure?` + `cves?` on `ExecutionTrace`.
   - CSS: `.reasoning-exposure-*`, `.reasoning-cve-table`, `.reasoning-evidence-link`.
3. **Cyber domain constants**
   - `reasoningApi.ts`: `ReasoningProfile = "cyber"`, `PROFILE_BASES.cyber`, proxy
     name `reasoning-api-fleet`.
   - `reasoningIdentities.ts`: `HOST-<ip>` hosts with a `tag` (service-class) field
     (replaced the old `PERSON-REID`/`HOST-SRV` `side` pair).
   - `AskConsole.tsx`: cyber `EXAMPLES` (exposure / fan-out-by-stream / memory).
   - `Reasoning.tsx`: `PROFILE = "cyber"`, hero copy *"Ask once. See every exposure."*
4. **EntityContextCard** — cyber context fields `latest_banner`/`latest_tls`/
   `latest_db_probe`/`latest_http`/`latest_cve`/`latest_geo` (replaced
   `latest_narration`/`latest_reid`/`latest_track`); identity chip colored by
   `tag` via `streamColor()` (no more `reasoning-identity-physical/cyber` classes).
5. **ReasoningProgress** — generalized `scopedIdentity()` (lanes colored by scan
   *stream* via `streamColor`, not a physical/cyber binary); `humanizeAgent`
   prefix strip is `/^(cyber|fleet)-/`.
6. **Branding / ops** — title "DeepSense Cyber" (`App.tsx`, `index.html`),
   `package.json` name `deepsense-cyber-frontend`, `vite.config.ts` +
   `nginx/default.conf.template` proxy `reasoning-api-fleet` → `REASONING_FLEET_URL`.
7. **e2e** — `tests/e2e/reasoning-smoke.spec.ts` asserts the "Attack-surface
   score" + "Matched CVEs" sections and the cyber hero heading.

## Recommended strategy

**Rebase the cyber UI onto the new video UI as the new baseline, then re-apply the
cyber diff.** Concretely:

1. **Adopt the new layout.** Move the cyber UI to match the new video structure
   (`src/reasoning_agent/…`). This keeps future video→cyber design pulls a clean
   diff instead of a divergent tree. (If the team prefers minimal churn, the
   alternative is to keep the current `pages/` + `components/reasoning/` layout and
   only port the *visual* layer — but expect harder future merges. Decide with the human.)
2. **Bring in the design layer verbatim** from the new video repo: `styles/tokens.css`,
   the rewritten `styles.css`, `HeroMark.tsx`, `assets/brand/*`, `public/favicon.svg`,
   the three font deps + their `main.tsx` imports, `scripts/check-contrast.mjs`, and
   the `check:contrast` script. Take `App.tsx`/`Reasoning.tsx`/`AskConsole.tsx`(+`ReasoningJobHistory.tsx`)
   from the new repo as the new baseline.
3. **Re-apply the cyber diff** (the numbered list above) on top. Most of it is
   additive (Fleet page, Exposure/CVE sections, new types, cyber constants).
4. **Re-token the cyber CSS.** The cyber additions currently use OLD tokens
   (`--accent`, `--error`, `--success`, `--high`, `--warning`, `--surface-*`,
   `--radius`, `--font-mono`). Map each to the new `--ds-*` equivalents
   (severity → `--ds-severity-*`, meters/grades → derive from those, mono →
   the new spline-sans-mono var). **Do not hardcode hex.**
5. **Pass the contrast gate.** The cyber-specific badges/meters (exposure grade
   A–F chips, fleet grade cells, CVE severity badges) must clear
   `npm run check:contrast`. Extend `check-contrast.mjs`'s checked set if it
   enumerates elements explicitly.

## Verification

```bash
cd frontend
npm install                 # pulls the new font deps
npm run typecheck
npm run build
npm run check:contrast      # WCAG gate — must pass incl. cyber badges/meters
# with a seeded stack (scripts/run_demo_stack.sh --llm off):
npm run dev                 # visually verify Reasoning + Fleet + Exposure/CVE
npm run test:e2e            # cyber smoke assertions
```
Check both light and dark themes, the Reasoning hero, the Fleet table grades, the
Attack-surface + Matched-CVEs answer sections, and the per-stream analyst lanes.

## Open decisions for the human
- **Adopt the `reasoning_agent/` layout** (recommended, eases future design pulls)
  vs. keep the current layout and port only the visual layer?
- Is there a canonical **`DESIGN_SYSTEM.md`** to follow, or is `tokens.css` the spec?
- Should `check:contrast` be added to CI (`.github/workflows/ci.yml`) for cyber too?
