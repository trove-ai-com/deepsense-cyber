# Quickstart / Validation Guide: APK Source Decompilation & Reasoning Integration

Runnable scenarios that prove the feature end-to-end. Implementation detail lives in `tasks.md`; this
is a validation guide. Commands assume the cyber repo root and the existing `make` targets.

## Prerequisites

- Core pin includes `package_ref` + the domain-owned APK copy (spec 021 merged; pin bumped — see
  research R7). For local parallel dev: `make core-dev` (editable sibling checkout).
- Worker image provisioned with JADX + pyghidra/Ghidra (pinned) and `binary-analysis` (pinned by
  commit).
- A sample APK: one pure-DEX, one with a bundled native `lib/*/*.so`.

## Scenario 1 — Decompile a handed-off APK (US1 / SC-001, SC-005)

1. Seed an APK handoff (normalized event + domain-owned APK copy) for a known pure-DEX package.
2. Bring the entity into reasoning scope so the decompile worker is enqueued.
3. Expect: a `SourceArtifact` in domain blob storage, a `SourceIndex` in domain Valkey
   (`domain:{name}:apk:index:{identity}`, `status=done`), zero writes to core storage, and the JADX
   tier used (no Ghidra).
4. Re-deliver the same APK → the existing artifact is reused (idempotent; no second artifact).

Validate: `make test-integration` (package_ref → worker → artifact + index).

## Scenario 2 — Reason with source-grounded evidence (US2 / SC-002, SC-003)

1. With a `done` artifact present, run a reasoning pass over the APK entity that has a core finding.
2. Expect: at least one decompiled-source span cited; **every** source citation resolves to a
   registered `EvidenceRegistry` id after `verify()` (no dangling citations reach the analyst).
3. Expect: the pass completes within the normal bounded envelope; retrieval read the pre-built
   artifact and never triggered decompilation inline.

Validate: `make test-eval` (reasoning run cites source evidence surviving verify) + a scripted-graph
test pinning the added Gather `fetch_source_evidence` call (`tests/reasoning_helpers.py`).

## Scenario 3 — Native-library escalation (US3 / SC-004)

1. Seed a handoff for the APK containing a native `.so`, entity in active analysis scope.
2. Expect: Ghidra tier runs on the `.so`; native-derived functions appear in the same normalized
   artifact alongside DEX functions (`tiers_run` includes both).
3. Seed the pure-DEX APK → Ghidra tier never runs.

Validate: `make test-integration` (native fixture) + `make test-unit` (tier-selection heuristic).

## Scenario 4 — Graceful degradation (FR-009 / SC-006)

1. Reason over an APK entity whose artifact does not exist yet → run degrades to metadata-only, records
   source-evidence-unavailable, no crash.
2. Force a worker failure (unreachable `package_ref`, subprocess crash) → `status=failed` + recorded
   `reason`, no partial artifact, reasoning service stays available.

Validate: `make test-unit` (failure paths) + `make test-integration` (missing-artifact reasoning).

## De-risk gate (research R2 — do this first in Phase 1)

Run `binary-analysis` on a real target APK: JADX tier, then Ghidra tier on its native libs. Record peak
memory + wall-time; confirm the worker/Job runtime envelope fits before wiring the worker.

## Full suite

`make test` (unit + contract + integration + eval). Lint mirrors core: `make lint`.
