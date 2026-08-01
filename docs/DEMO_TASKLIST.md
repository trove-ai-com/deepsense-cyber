# Reasoning Agent Demo — MUST-HAVE Build List

Derived from the robustness/novelty/efficacy plan, cut to the demo-critical set and
freeze-gated. Ordered by dependency. Each task names the verified code anchor, the change,
and the **closing test assertion**. Companion to `DEMO_REASONING.md`.

**Decisions baked in:** C3 is **report-only** (no confidence clamp). Deferred items
(C5 live penalty, B3, B4, B5, D2 UI button, A1, A4) are out of this list — post-demo.

**CI constraint:** CI runs with **no** `ANTHROPIC_API_KEY`. The golden CI tier stays
scripted/keyless — never add a global dummy key.

---

## Phase 0 — Baseline

- [ ] **T0. Tag known-good + capture baseline.** `git tag demo-baseline` on HEAD. Run the
  full green suite. Record `prompt_chars` from `llm_stats` for a SIMPLE Beat-2 run (baseline
  for T11's ">50% reduction"). This tag is the rollback target.

## Phase 1 — Beat-fixers (strictly ordered)

- [ ] **T1. B1 — deterministic entity-link following** *(fixes Beat 2; gates T2)*
  - After `gather()`, before the timeline filter at `harness.py:536-540`: build
    `event_id → entity_identifier` from the unfiltered window (`harness.py:533`). For each
    finding whose `source_event_ids` span **>1 distinct entity** (data-structural predicate —
    NOT `finding_type == "correlation"`; the fixture uses that string but structural is
    robust), union those entities into the timeline filter set.
  - Record `linked_entities` in `execution_trace`; emit a gather progress event naming the link.
  - **Test A (positive):** Beat-2 person-only question detects `physical-entry-to-cyber-exfil`
    with `timeline_streams ⊇ {video, badge, log, network}`.
  - **Test B (negative — required):** a SIMPLE single-entity question with no multi-entity
    `source_event_ids` yields `linked_entities == []` and an unchanged stream set. Over-expansion guard.

- [ ] **T2. C1 — converged golden eval** *(depends on T1)*
  - Add `tests/eval/golden/converged_intrusion_v1.json`, `profile: "converged"`, pointing at
    the existing scenario fixture (auto-picked up by `GOLDEN_DIR.glob("*.json")`,
    `test_golden_qa.py:38`). Cases: Beat-2 (SIMPLE, motif, 4 streams); Beat-3 (`plan:"FANOUT"`,
    both scopes, `required_evidence_refs` incl. CF2); Beat-5b (with `prior_conclusions`);
    an `llm_disabled` floor case.
  - **Test:** `uv run pytest tests/eval -q` (keyless) passes with the converged suite present.

- [ ] **T3. D1 — Beat-5c fixture + seeder refs**
  - Add benign counter-evidence event `B7` (`change_ticket_created` on `HOST-SRV-0042`,
    "approved maintenance window CHG-4412") to the converged scenario fixture.
  - Add `revision_tick_event_refs: list[str]` to the `Scenario` model (`scenario.py:102-116`,
    absent today). `seeder.tick(build, refs=None)` — `refs` overrides
    `build.scenario.tick_event_refs` (`seeder.py:143`). Thread `--tick-refs` through
    `scripts/seed_scenario.py`.
  - **Test:** `tick(build, refs=["B7"])` emits exactly B7; smoke that a re-ask returns
    `revises_conclusion_ids`; pin the re-ask question into the runbook.

- [ ] **T4. D3 — answer-below-trace + answer history** *(FE-only)*
  - `AskConsole.tsx`: (1) collapse `<ReasoningProgress>` to one line when `busy=false && answer`
    (reuse `Collapsible`); (2) `scrollIntoView` on an answer ref; (3) stop wiping the prior
    answer on `submit()` (`:97` `setAnswer(null)`) — push `{question, answer}` into a collapsed
    "Previous answers" list.
  - **Test:** `npm run build`; manual — answer #2 "builds on" chip + answer #1 visible together.

## Phase 2 — Live-path insurance (independent)

- [ ] **T5. A2 — Valkey timeout guard (reads + writes)**
  - Reasoning-lane helper `store_call(coro, on_timeout)` wrapping `asyncio.wait_for(coro, ~2.0)`
    (mirror `llm.py:325`). **Do not touch `src/storage/valkey/client.py`.**
  - Write path first — **`api.py:256 _persist_interactive` is critical** (awaited before enqueue
    at 258-264; a hang stalls the answer). Then reads (`gather.py:105/145/163`), watch watermark.
  - **Test:** hanging write → `TimeoutError` maps to degraded path, answer still streams;
    **assert the failure surfaces (degraded marker), not silent data loss.**

- [ ] **T6. A3 — empty-registry short-circuit**
  - In `_reason_impl` before analyze: `if len(registry) == 0` → emit `skipped — no citable
    evidence`, return `compose_fallback(...)` (`synthesize.py:419`). None exists today.
  - **Test:** typo'd-entity (`PERSON-REID-9999`) returns degraded fallback with **zero LLM calls.**

- [ ] **T7. A6 — fallback null-narrative + endpoint guard**
  - `synthesize.py:439` → `(top.get('reasoning_narrative') or '').strip()` (explicit `None`
    value still crashes today). Wrap `/reason` `engine.reason` in try/except → minimal degraded
    response, not 500.
  - **Test:** `reasoning_narrative: null` doesn't raise; forced engine exception → degraded JSON.

## Phase 3 — Beat-protecting robustness

- [ ] **T8. C6 — digest stratification** *(protects Beat 5b under rehearsal)*
  - `digest()` type-stratified: always include every `conclusion` + `finding` id, then fill
    with newest events/pod_results up to ~60.
  - **Test:** 12+ ticks then a prior conclusion → conclusion id in digest and survives the cap.

- [ ] **T9. B2 — deterministic contradiction (5c backstop)**
  - After `verify()`, compare new conclusion vs `bundles.prior_conclusions` (already loaded):
    overlapping entities + `severity_label` divergence ≥2 ranks (`SEVERITY_ORDER`, models.py) →
    stamp `tension_with`. **Skip priors already `revised_by`.**
  - **Test:** two conclusions, same entity, divergence ≥2 → `tension_with` stamped. Makes 5c
    fire even if the model doesn't volunteer `revises_conclusion_ids`.

- [ ] **T10. D4 — fan-out lane labels + memory chip** *(FE-only)*
  - Map scoped-analyst labels to physical/cyber in `ReasoningProgress.tsx` `humanizeAgent`
    (~35-43), reusing `LINKED_IDENTITIES` (`Reasoning.tsx:14`) + existing
    `.reasoning-identity-physical/-cyber` styles; fallback to scope key. Add 4th
    `EXAMPLES.converged` "Memory" entry (`AskConsole.tsx`, `mode` union at `:15`) with the exact
    Beat-5b question.
  - **Test:** `npm run build`; manual — Beat 3 shows labelled physical/cyber lanes.

## Phase 4 — Safe quality wins

- [ ] **T11. C4 — prompt diet** *(latency + quality; gate on must_mention)*
  - `_render_bundle` (`synthesize.py:194-217`): render window events one compact line each;
    **skip the raw-event listing when `timeline_text` is present** (ids stay citable via
    digest/registry). Today it dumps up to 50 raw dicts incl. `source_payload` (`:211-212`).
  - **Test:** synthesis `prompt_chars` drops >50% vs T0 baseline; **golden `must_mention`
    unchanged** (the gate).

- [ ] **T12. C7 — FANOUT field preservation (one-line)**
  - Add to `analyst_system_prompt` (`synthesize.py:183-191`): require analysts to quote exact
    timestamps/magnitudes. Append only `bundle.baseline` + `domain_context.latest_narration` as
    a compact per-scope block in the FANOUT branch. **Do not re-send findings.**
  - **Test:** golden Beat-3 answer contains the 4.2 GB / timestamp figures.

- [ ] **T13. C3 — claims audit (REPORT-ONLY)**
  - Run `profile.entity_patterns` over `draft.answer`; any matched id absent from
    `frame.entities` + registry descriptions + timeline text → record in
    `trace['unsupported_claims']`. **NO confidence clamp** — keeps Beat 5's "clamp math
    untouched" narrative and avoids live band re-tuning. Surface as an auditability chip.
  - **Test:** a foreign entity id in the answer produces the flag; **assert confidence is
    unchanged** (no clamp).

- [ ] **T14. C2 — live_expect (eval-only)**
  - Opt-in `live_expect` per golden case: `resolve_refs(required_evidence_refs) ⊆ cited`,
    `must_mention` present. Beat-5b case seeds priors in the live tier or omits the conclusion ref.
  - **Test:** `DEEPSENSE_EVAL_LIVE=1 uv run pytest tests/eval -q` exercises recall.

- [ ] **T15. A5 — degraded_scopes chip (near-free)**
  - Add `"degraded_scopes": sum(r.status != "ok" for r in reports)` to `_trace`
    (`harness.py:842`). Surface via existing `badge-paused` in `AnswerCard.tsx:179` (Degraded
    badge + class already present). **Do not** rename plan / add a Conclusion field.
  - **Test:** degraded run → `trace.degraded_scopes > 0` → chip renders.

## Phase 5 — Freeze + rehearse

- [ ] **T16. Code freeze.** Phase 4 green → `git tag demo-freeze`. Bugfix-only after this.
- [ ] **T17. Full e2e rehearsal (×3, reset between).** `scripts/run_demo_stack.sh --with-network`.
  Walk Beats 2→3→4→5b→5c. **Verify `--reset` fully restores flagship state between runs**
  (interactive conclusions dedup by normalized question and can accumulate). Confirm per-beat
  wall-clock on the OAuth path (240s timeout ceiling).

---

## Verification commands

- Unit/harness: `make test-unit`; `uv run pytest tests/unit/test_reasoning_*.py -q`
- Golden (keyless): `uv run pytest tests/eval -q`
- Golden (live): `DEEPSENSE_EVAL_LIVE=1 uv run pytest tests/eval -q`
- Contract: `uv run pytest tests/contract/test_reasoning_api.py tests/contract/test_core_sim_api.py -q`
- Frontend: `cd frontend && npm run build`
- `codegraph sync` after each batch of source edits.
