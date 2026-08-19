# Phase 0 Research: APK Source Decompilation & Reasoning Integration

The real unknown is **operational weight and integration fit**, not feasibility. Each decision below
resolves a Technical-Context question or a dependency/integration choice.

## R1 — Decompile engine: adopt `binary-analysis`

- **Decision**: Reuse `trove-ai-com/binary-analysis` as a library + subprocess. Invoke
  `collect_targets` + `run_jadx` + `convert` for Java/DEX, and `run_ghidra_headless` for native libs.
  Consume its single normalized JSON schema (`file, architecture, imports, exports, strings,
  functions[]`, each function carrying `decompiled_code`) as the artifact shape.
- **Rationale**: The functions are cleanly factored for library reuse; the normalized JSON is already
  function-granular, which is exactly what per-function retrieval needs. Rebuilding a decompiler is
  out of the question.
- **Constraints**: The repo has no dependency manifest and is day-old (2 commits) — so **pin by
  commit** and vendor/lock the toolchain (JADX, pyghidra/Ghidra) in the worker image ourselves.
- **Alternatives considered**: androguard/apktool directly (more integration glue, no native tier);
  writing our own (rejected — cost).

## R2 — Two decompile tiers, different weights

- **Decision**: Default to the **JADX tier** (`--jadx-only`, a `java -Xmx8g` subprocess, no Ghidra)
  for pure-DEX APKs. Escalate to the **Ghidra-headless tier** (~8 GB JVM via pyghidra) only when the
  APK bundles native `lib/*/*.so` **and** the entity is in active analysis scope.
- **Rationale**: For a cyber-exposure domain the interesting behavior (packers, crypto, C2) often hides
  in native libraries, so the heavy tier must exist — but paying ~8 GB JVM on every pure-DEX app is
  waste. Opt-in per package keeps the common case cheap.
- **Exit criterion (folded into Phase 1)**: run `binary-analysis` on a real target APK — JADX tier,
  then Ghidra tier on its native libs — record peak memory + wall-time, confirm the chosen runtime
  fits. This de-risk is a Phase-1 task, not a throwaway spike.

## R3 — Where decompilation runs: a separate, demand-driven worker

- **Decision**: A dedicated `cyber_exposure/decompile/` worker/Job, out of the reasoning process.
  **Demand-driven**: enqueued when an APK entity first enters reasoning scope (not on every ingested
  APK). Writes artifact + index to domain storage; consumed read-only by Gather.
- **Rationale**: The cyber reasoning pipeline is a lightweight async service with **no** Job/worker
  pattern today (only the reasoning service + simulation harness). Decompilation is minutes-long and
  JVM-heavy; running it inline in a Gather substep would blow the bounded-reasoning envelope. Eager
  decompilation of every ingested APK wastes heavy compute on packages never reasoned about — hence
  demand-driven.
- **First-pass behavior**: a reasoning pass that finds no ready artifact degrades to metadata-only
  (spec FR-009) and the artifact builds asynchronously for later passes.
- **Alternatives considered**: eager-on-handoff (simpler readiness, wasteful compute — rejected);
  inline in Gather (violates the envelope — rejected).

## R4 — Cross-plane handoff: domain-owned APK copy (clarification (a))

- **Decision**: Core copies the raw APK into a **domain-owned** storage location at handoff; cyber
  reads only its own storage to obtain the bytes. `package_ref` on the normalized event names the copy;
  cyber never reads core's `deepsense-raw` bucket and never recomputes core's `{source_id}/{event_id}`
  key scheme.
- **Rationale**: The domain-extension-interface contract sanctions only three domain→core read paths
  (Kafka normalized events, findings REST, read-only Valkey). A direct read of core raw storage is out
  of contract. Option (a) keeps the contract intact with no new endpoint (option b) and no interface
  amendment (option c).
- **Producer dependency (core, spec 021)**: the offload machinery already stores the raw APK in core
  SeaweedFS and stamps `package_ref` on the manifest event; the **domain-owned copy** is the remaining
  producer-side piece. Coordinated via the spec-021 change + pin bump (see R7).
- **Alternatives considered**: (b) core raw-artifact fetch endpoint — extra service surface; (c)
  amend the interface for read-only core-raw-bucket access + NetworkPolicy — a real interface change.
  Both recorded as fallbacks if (a) proves impractical.

## R5 — Feed reasoning: deterministic retrieval + evidence injection

- **Decision**: In Gather, add a deterministic `fetch_source_evidence()` beside `fetch_findings` /
  `fetch_domain_context`. From the core finding + the APK's declared permissions, derive queries
  (functions whose `strings`/`calls`/`imports` touch the permissions in play, network/crypto/reflection
  APIs, or declared entry-point components), rank, select a bounded **top-K (default 20)** function
  records under a fixed token budget, register each as an `EvidenceRegistry` entry, and render the
  spans as pre-cited text via a new `render_source()` — mirroring the existing
  `match_cves`/`score_exposure`/`render_*` idiom.
- **Rationale**: A real APK is 10^4–10^5 functions; you cannot dump it into a prompt and you don't
  know a priori which functions matter. This is a retrieval problem. Deterministic selection keeps the
  pipeline tool-free and keeps citations surviving `verify()`/`audit_claims()`.
- **Risk**: fixed heuristics miss what the analyst didn't think to query — mitigated by recording
  dropped matches (no silent truncation) and leaving the agentic path (R6) as a graduated fallback.
- **Alternatives considered**: agentic tool-driven search (R6) — deferred.

## R6 — Agentic / MCP source search: deferred

- **Decision**: **Out of scope for v1.** An MCP server (or in-pipeline search/read tool) over the
  stored JSON is the concrete form of agentic navigation, worth building only if deterministic
  retrieval (R5) proves too blunt.
- **Rationale / cost to be honest about**: the reasoning side has **no external-MCP mount path** today
  — the inbound bridge is hard-keyed and built only from the agent's own tools; the reasoning lane
  passes no `tools`; the API-key backend has no MCP concept. Enabling it is net-new core plumbing
  (mirrored across cyber + video or lifted into core), usable only on the CLI-OAuth backend unless an
  MCP→LangChain adapter is also built. If ever built, any tool-fetched span still must be written into
  the evidence registry to survive Verify.

## R7 — Cross-repo pin dependency

- **Decision**: Cyber pins core by commit (`pyproject.toml` `rev = 38f33da…`). The cyber feature
  cannot consume `package_ref` (and the domain-owned APK copy) until the spec-021 core change is merged
  to core `main` and the pin is bumped. Order: land 021 core change → merge → bump pin → cyber
  integrates for real. Parallel dev via `make core-dev` (editable sibling checkout) is fine, but the
  **cyber PR must not merge on a pin predating `package_ref`**.
- **Rationale**: integration tests must build against a core that actually supplies the ref.

## R8 — Storage sizing: artifact in blob, index in KV

- **Decision**: Store the multi-MB–tens-of-MB artifact in **domain-owned SeaweedFS**; keep only a small
  index (artifact ref, function count, entry-point list, decompile status) in **domain Valkey**.
- **Rationale**: A KV cache must not hold a real APK's decompiled JSON. The index gives fast existence
  checks and retrieval routing without loading the blob.

## Open items carried into design

- Exact domain bucket/namespace name for the artifact and the domain-owned APK copy (data-model /
  contracts).
- Concrete top-K default and token budget tuning (start K=20; adjust after eval).
- Native-tier scope policy wiring (which entities/ABIs escalate) — default: native libs present AND
  entity in active analysis.
