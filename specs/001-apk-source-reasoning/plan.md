# Implementation Plan: APK Source Decompilation & Reasoning Integration

**Branch**: `feat/001-apk-source-reasoning` | **Date**: 2026-08-18 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `specs/001-apk-source-reasoning/spec.md`

## Summary

Given an ingested APK handed off from core with a `package_ref` (spec 021), the cyber plane
decompiles the package into a normalized, function-granular source artifact and lets the reasoning
pipeline ground its findings in that source. Decompilation runs on a **separate, bounded worker**
(never inline in a reasoning substep), is **demand-driven** (enqueued when an APK entity first enters
reasoning scope), writes its artifact to **domain-owned** blob storage with a small index in domain
Valkey, and is consumed read-only by a new deterministic **source-retrieval fetcher** in the Gather
stage that registers selected function spans in the existing `EvidenceRegistry` so their citations
survive `verify()`. The decompile engine is `trove-ai-com/binary-analysis` (JADX for Java/DEX; Ghidra
via pyghidra for native libs), pinned by commit and reused as a library/subprocess.

The whole feature is additive to the reasoning lane: it adds one fetcher + one renderer to Gather and
one out-of-band worker; it does **not** touch the shared `llm.py`/harness LLM choke point (which stays
byte-identical to deepsense-video), and it introduces no tools into the deterministic pipeline.

## Technical Context

**Language/Version**: Python ≥3.11 (repo venv is 3.12)

**Primary Dependencies**: existing reasoning stack (FastAPI reasoning service; deepagents/LangGraph
lane through `cyber_exposure/reasoning/llm.py`; httpx; Valkey client); core via the pinned
`deepsense-core-engine` git dependency (reuses `SeaweedFSClient`); **new**: `binary-analysis` (pinned
by commit) + JADX + pyghidra/Ghidra-headless in the decompile worker image.

**Storage**:
- Domain-owned **blob** (SeaweedFS, domain bucket/namespace) for the multi-MB source artifact.
- Domain **Valkey** (`domain:{profile.name}:...`) for the small source index and job state.
- Reads the domain-owned APK copy that core writes at handoff (clarification (a)); never reads core's
  `deepsense-raw` bucket directly.

**Testing**: pytest — `tests/unit`, `tests/contract`, `tests/integration`, `tests/eval` (per Makefile
targets), plus the scripted-graph reasoning helpers in `tests/reasoning_helpers.py` / `tests/_fakes.py`.

**Target Platform**: Linux service + a Linux batch worker/Job (JVM-heavy) in the same cluster.

**Project Type**: Domain extension service (reasoning) + a new decompile worker.

**Performance Goals**: reasoning pass stays within its existing bounded envelope regardless of artifact
presence; source retrieval reads a pre-built artifact only. Decompilation is minutes-scale and
explicitly out-of-band.

**Constraints**: JADX tier ~`java -Xmx8g`; Ghidra tier ~8 GB JVM via pyghidra — must not run in the
reasoning process. Source evidence bounded to ranked top-K (default 20) under a fixed token budget.
Never write core storage. Shared LLM/harness layer must stay mirrored with deepsense-video.

**Scale/Scope**: a real APK decompiles to 10^4–10^5 functions / multi-MB–tens-of-MB JSON — the reason
retrieval, not render-everything, is the design center.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

The project constitution (`.specify/memory/constitution.md`) is an unfilled template — no ratified
principles to gate against. The de-facto architectural invariants this plan honors, drawn from the
reasoning codebase and the domain-extension-interface contract, are treated as gates:

| Invariant | Status | How honored |
|-----------|--------|-------------|
| Deterministic, tool-free reasoning pipeline | PASS | Adds a deterministic Gather fetcher + renderer; no tools, no agentic loop. |
| Shared `llm.py`/harness stays byte-identical to video | PASS | No edits to the LLM choke point; all new code is in gather/new modules. |
| Only sanctioned core→domain reads | PASS | Reads domain-owned APK copy + domain Valkey; core findings/Valkey unchanged. Never reads core raw bucket. |
| Never write core storage | PASS | Artifact + index live in domain-owned storage only. |
| Bounded reasoning envelope | PASS | Decompile is out-of-band; retrieval reads pre-built artifact; evidence top-K capped. |
| Evidence-registry citations survive Verify | PASS | Every surfaced source span is registered in `EvidenceRegistry`. |

No violations; no Complexity-Tracking entries required.

## Project Structure

### Documentation (this feature)

```text
specs/001-apk-source-reasoning/
├── plan.md              # This file
├── research.md          # Phase 0 output
├── data-model.md        # Phase 1 output
├── quickstart.md        # Phase 1 output
├── contracts/           # Phase 1 output
│   ├── apk-handoff.md            # what core delivers + the domain-owned APK copy
│   ├── source-artifact-schema.md # normalized decompilation artifact + index
│   └── decompile-worker.md       # worker trigger, job state, tiers, bounds
└── tasks.md             # Phase 2 output (/speckit-tasks — NOT created here)
```

### Source Code (repository root)

```text
cyber_exposure/
├── reasoning/
│   ├── gather.py        # + fetch_source_evidence() beside fetch_findings/fetch_domain_context;
│   │                    #   + register_source_spans() into EvidenceRegistry
│   ├── source.py        # NEW: retrieval/selection + render_source() (heuristic, top-K, budgeted)
│   ├── harness.py       # wire source bundle into RunState/_analysis_text (additive only)
│   ├── models.py        # + domain key helpers: apk_index_key/apk_artifact_ref helpers
│   └── store_guard.py   # reused for hang-guarded index reads
└── decompile/           # NEW package — the out-of-band worker
    ├── engine.py        # binary-analysis adapter: collect_targets/run_jadx/convert (+ run_ghidra_headless)
    ├── worker.py        # demand-driven job: obtain APK → decompile → store artifact + index
    ├── store.py         # domain-owned SeaweedFS artifact I/O + Valkey index
    └── models.py        # SourceArtifact / FunctionRecord / SourceIndex / DecompileJob

tests/
├── unit/                # engine adapter, selection heuristic, index/artifact I/O, key helpers
├── contract/            # artifact schema, worker job-state, handoff contract
├── integration/         # package_ref → worker → artifact; scripted-graph Gather fetch pins
└── eval/                # reasoning run cites source evidence surviving verify()
```

**Structure decision**: keep reasoning changes strictly additive inside `cyber_exposure/reasoning`
(one new fetcher + one new `source.py`), and isolate all JVM-heavy decompilation in a brand-new
`cyber_exposure/decompile/` package that runs as its own worker/Job — the two never share a process.

## Complexity Tracking

No constitution violations; table intentionally empty.
