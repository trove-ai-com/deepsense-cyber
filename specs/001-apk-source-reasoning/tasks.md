---
description: "Task list for APK Source Decompilation & Reasoning Integration"
---

# Tasks: APK Source Decompilation & Reasoning Integration

**Input**: Design documents from `specs/001-apk-source-reasoning/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md

**Tests**: INCLUDED — the spec's Success Criteria and quickstart scenarios explicitly require them
(citations surviving `verify()`, idempotency, graceful degradation, tier selection).

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: US1 / US2 / US3 (from spec.md); Setup/Foundational/Polish carry no story label

## Path Conventions

Repo root = `deepsense-cyber/`. Reasoning code in `cyber_exposure/reasoning/`; new worker in
`cyber_exposure/decompile/`; tests in `tests/{unit,contract,integration,eval}/`.

---

## Phase 1: Setup (Shared Infrastructure)

- [ ] T001 Create the `cyber_exposure/decompile/` package skeleton (`__init__.py`, `engine.py`, `worker.py`, `store.py`, `models.py`) per plan.md Project Structure.
- [ ] T002 Add `binary-analysis` as a commit-pinned dependency and record the pin in `pyproject.toml` (no upstream manifest exists — pin the exact commit); note JADX + pyghidra/Ghidra as worker-image toolchain.
- [ ] T003 [P] Add a decompile-worker image/Dockerfile under `deploy/` provisioning JADX (`java -Xmx8g`) and pyghidra/Ghidra-headless; keep the reasoning-service image unchanged.
- [ ] T004 [P] Confirm lint parity: `make lint` passes on the new package (mirrors core ruff config).

---

## Phase 2: Foundational (Blocking Prerequisites)

**⚠️ CRITICAL**: Complete before any user story.

- [ ] T005 [P] Define `SourceArtifact`, `FunctionRecord`, `SourceIndex`, `DecompileJob` dataclasses/models in `cyber_exposure/decompile/models.py` per data-model.md + contracts/source-artifact-schema.md (include `schema_version="1.0"`, `identity`).
- [ ] T006 [P] Add the identity digest helper (`(package, version_code, signer)` → stable digest) and domain key helpers (`apk_job_key`, `apk_index_key`, `apk_artifact_ref`) in `cyber_exposure/reasoning/models.py` beside the existing `DomainProfile.*_key` helpers.
- [ ] T007 Implement domain-owned storage I/O in `cyber_exposure/decompile/store.py`: artifact blob put/get against domain-owned SeaweedFS (reuse core `SeaweedFSClient` with the domain bucket), and index read/write in domain Valkey; index reads guarded by `store_call()`. MUST NOT reference core's `deepsense-raw` bucket.
- [ ] T008 [P] Implement the `binary-analysis` adapter surface in `cyber_exposure/decompile/engine.py`: wrap `collect_targets`, `run_jadx`, `convert` (JADX tier) and `run_ghidra_headless` (native tier) behind a tier-selecting `decompile(apk_path, *, allow_native) -> SourceArtifact` function.
- [ ] T009 **De-risk gate (research R2)**: run `binary-analysis` on a real target APK — JADX tier, then Ghidra tier on its native libs — record peak memory + wall-time in research.md; confirm the worker runtime envelope fits before wiring the worker. Blocks T012.

**Checkpoint**: models, storage, engine adapter, and validated runtime envelope ready.

---

## Phase 3: User Story 1 — Decompile a handed-off APK into an analyzable source artifact (Priority: P1) 🎯 MVP

**Goal**: Given a `package_ref`, produce and store a normalized function-granular artifact + index in domain storage, idempotently, with zero core-storage writes.

**Independent Test**: Hand a `package_ref` for a known pure-DEX APK; confirm artifact + index exist, JADX tier used, no core-storage write; redelivery reuses the artifact.

### Tests for User Story 1

- [ ] T010 [P] [US1] Contract test for the artifact/index schema in `tests/contract/test_source_artifact_schema.py` (fields, nullability, `schema_version`, index carries no code spans) per contracts/source-artifact-schema.md.
- [ ] T011 [P] [US1] Contract test for the worker job lifecycle in `tests/contract/test_decompile_worker.py` (queued→running→done; failure → `status=failed` + `reason`, no partial artifact) per contracts/decompile-worker.md.
- [ ] T012 [P] [US1] Integration test in `tests/integration/test_decompile_from_handoff.py`: `package_ref` (domain-owned APK copy fixture) → worker → artifact in domain blob + index in domain Valkey; assert no write touches core storage.
- [ ] T013 [P] [US1] Unit test in `tests/unit/test_decompile_idempotency.py`: same `(package, version_code, signer)` reuses the existing artifact; re-signed/re-versioned APK produces a distinct one.

### Implementation for User Story 1

- [ ] T014 [US1] Implement the domain-owned APK fetch in `cyber_exposure/decompile/worker.py`: dereference `package_ref` against the **domain-owned copy** only (contracts/apk-handoff.md); clear recorded failure if unreachable.
- [ ] T015 [US1] Implement the demand-driven job runner in `cyber_exposure/decompile/worker.py`: idempotency check (reuse `done`), JADX-tier decompile via `engine.decompile(..., allow_native=False)`, write artifact then flip index to `done` (atomic ordering), set `artifact_ref`.
- [ ] T016 [US1] Implement bounded failure handling in `worker.py`: subprocess crash / OOM / timeout / unreachable ref → `status=failed` + recorded `reason`, never a partial artifact, never raises into callers (FR-010).
- [ ] T017 [US1] Add structured logging + job-state transitions (queued/running/done/failed) mirroring the domain's fail-soft logging idiom.

**Checkpoint**: US1 fully functional — a handoff yields a stored, idempotent artifact + index.

---

## Phase 4: User Story 2 — Reason over an APK with source-grounded, verifiable evidence (Priority: P2)

**Goal**: Reasoning selects the most relevant source functions (bounded top-K), registers them as evidence, and their citations survive `verify()`; absent artifact degrades to metadata-only.

**Independent Test**: Run a reasoning pass over an APK entity with an existing artifact; ≥1 source citation, 100% of source citations resolve to registered evidence after verify.

### Tests for User Story 2

- [ ] T018 [P] [US2] Eval test in `tests/eval/test_apk_source_evidence.py`: reasoning run over an APK entity cites decompiled-source evidence that survives `verify()` (citation resolves to a registered id).
- [ ] T019 [P] [US2] Scripted-graph test pinning the added Gather fetch in `tests/integration/test_gather_source_fetch.py` (using `tests/reasoning_helpers.py` / `tests/_fakes.py`): `fetch_source_evidence` is invoked and registers spans.
- [ ] T020 [P] [US2] Unit test in `tests/unit/test_source_selection.py`: heuristic selection ranks by permission/API/entry-point match; top-K (default 20) cap enforced; dropped matches recorded (no silent truncation).
- [ ] T021 [P] [US2] Unit test in `tests/unit/test_source_degradation.py`: absent/failed artifact → reasoning proceeds metadata-only, records source-evidence-unavailable, no crash (FR-009).

### Implementation for User Story 2

- [ ] T022 [US2] Implement deterministic selection + `render_source()` in new `cyber_exposure/reasoning/source.py`: from finding + permissions, derive queries (strings/calls/imports touching permissions, network/crypto/reflection APIs, entry-point components), rank, bound to top-K under a fixed token budget, render pre-cited spans.
- [ ] T023 [US2] Add `fetch_source_evidence()` to `cyber_exposure/reasoning/gather.py` beside `fetch_findings`/`fetch_domain_context`: read the SourceIndex (via `store_call`), load the artifact from domain blob, call selection; fail-soft (empty on miss).
- [ ] T024 [US2] Add `register_source_spans()` to `gather.py` (mirroring `register_findings`/`register_domain_context`) so each selected span becomes an `EvidenceRegistry` entry with a citable id.
- [ ] T025 [US2] Wire the source bundle into `harness.py` `RunState` and `_analysis_text()` — additive only; enqueue the demand-driven decompile job when an APK entity first enters reasoning scope and no `done` artifact exists.
- [ ] T026 [US2] Verify no edits to the shared `llm.py` LLM choke point; keep all changes additive to gather/harness/source so the lane stays byte-identical to deepsense-video (FR-011).

**Checkpoint**: US2 functional — findings grounded in source evidence that survives verification.

---

## Phase 5: User Story 3 — Escalate to native-library analysis when warranted (Priority: P3)

**Goal**: Bundled native `lib/*/*.so` in scope → Ghidra tier runs and its functions join the same normalized artifact; pure-DEX never runs the heavy tier.

**Independent Test**: APK with a native `.so` → Ghidra-derived functions appear alongside DEX functions; pure-DEX APK → Ghidra never runs.

### Tests for User Story 3

- [ ] T027 [P] [US3] Integration test in `tests/integration/test_native_escalation.py` with a native-lib APK fixture: Ghidra tier runs, native functions present, `tiers_run` includes both.
- [ ] T028 [P] [US3] Unit test in `tests/unit/test_tier_selection.py`: native libs present + entity in scope → `allow_native=True`; absent → heavy tier skipped.

### Implementation for User Story 3

- [ ] T029 [US3] Implement native-lib detection + scope check in `worker.py`/`engine.py`: escalate to `run_ghidra_headless` only when `lib/*/*.so` present AND entity in active analysis scope; merge native functions into the artifact and stamp `tiers_run`.
- [ ] T030 [US3] Enforce the native-tier resource/time budget in `engine.py`: bound and terminate; partial result recorded, never unbounded (contracts/decompile-worker.md).

**Checkpoint**: US3 functional — native behavior captured on-demand without taxing the common case.

---

## Phase 6: Polish & Cross-Cutting Concerns

- [ ] T031 [P] Update `README.md`/`docs/` with the decompile worker + source-reasoning flow and the `package_ref` handoff dependency.
- [ ] T032 Cross-repo pin gate (research R7): after the spec-021 core change merges, bump `deepsense-core-engine` `rev` in `pyproject.toml`; do NOT merge this feature on a pin predating `package_ref`.
- [ ] T033 [P] Mirror check: confirm the shared reasoning LLM/harness layer diff is empty vs deepsense-video (or lift any shared change into core) (FR-011).
- [ ] T034 [P] Add metrics/observability for decompile job outcomes (done/failed/reused) and source-evidence selection counts (selected/dropped).
- [ ] T035 Run full suite: `make test` (unit + contract + integration + eval) and `make lint`; walk quickstart.md Scenarios 1–4.

---

## Phase 7: Deployment (from deployment-spec.md)

- [ ] T036 [P] Author `deploy/Dockerfile.decompile` (JADX + pyghidra/Ghidra + commit-pinned `binary-analysis`) per deployment-spec §Directory Layout; keep `Dockerfile.reasoning` unchanged except image rebuild.
- [ ] T037 Author the **decompile-worker** Deployment + ConfigMap + scratch `emptyDir` manifest (`deploy/helm/.../decompile-worker.yaml`) per deployment-spec §Workload Catalog and contracts/k8s-resources.md (8Gi/12Gi mem, CPU 2–4, 8Gi scratch — PROVISIONAL, pending T009).
- [ ] T038 Wire config/env from deployment-spec §Config & Secrets Inventory (`DOMAIN_SEAWEED_BUCKET`, `DOMAIN_VALKEY_URL`, `DECOMPILE_*`, `APK_SOURCE_TOPK`/budget); reuse existing domain storage creds — no new Secret.
- [ ] T039 Enforce the credential boundary (deployment-spec §Namespaces & RBAC / k8s-resources §Namespace & identity): worker SA gets domain SeaweedFS + Valkey only, **no** core `deepsense-raw` access; add the deploy/render assertion.
- [ ] T040 After T009's real-APK measurement, finalize the resource profile + `DECOMPILE_MAX_WALL_SECONDS`/scratch `sizeLimit` in contracts/k8s-resources.md and the manifest, then arm the CI resource gate.

---

## Dependencies & Execution Order

- **Setup (T001–T004)** → **Foundational (T005–T009)** block everything. T009 (de-risk gate) blocks T015.
- **US1 (P1, T010–T017)** is the MVP and depends only on Foundational.
- **US2 (P2, T018–T026)** depends on US1 (needs a stored artifact) — but its reasoning-degradation path (T021) is testable without one.
- **US3 (P3, T027–T030)** depends on US1's worker; independent of US2.
- **Polish (T031–T035)** last; T032 gated on the external spec-021 merge.

## Parallel Opportunities

- Setup: T003, T004 in parallel.
- Foundational: T005, T006, T008 in parallel; T007 after T005/T006; T009 after T008.
- Each story's test tasks ([P]) run in parallel before its implementation tasks.
- Across stories: once US1 lands, US2 and US3 implementation can proceed in parallel (different files).

## MVP Scope

**User Story 1 alone** (T001–T017) is a shippable increment: ingested APKs get decompiled into stored,
idempotent, function-granular artifacts in domain storage — inspectable and ready for reasoning to
consume in the next increment.
