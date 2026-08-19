# Feature Specification: APK Source Decompilation & Reasoning Integration

**Feature Branch**: `feat/001-apk-source-reasoning`

**Created**: 2026-08-18

**Status**: Draft

**Input**: User description: "APK source decompilation and reasoning integration for deepsense-cyber"

## Context & Boundary

The core ingestion plane (deepsense-core-engine, spec 021) ingests an Android package (`.apk`),
stores its raw bytes, and emits a normalized manifest event carrying package/permissions/SDK/signer
metadata **plus a `package_ref`** — an opaque pointer to the stored raw APK bytes. Core deliberately
does **not** decompile, execute, or parse package code (spec 021 FR-010).

This feature owns the other half: given the handoff (`package_ref` on a normalized APK event), the
cyber plane decompiles the package into analyzable source, and lets the reasoning pipeline ground its
findings in that source — so an analyst reviewing an APK-derived exposure sees conclusions cited
against the app's actual code, not just its declared metadata.

The two planes meet at exactly one contract: the `package_ref`. How the cyber plane is *permitted*
to dereference that pointer is a sanctioned-integration decision (see Dependencies and the
clarification markers), because the domain-extension interface does not sanction a direct read of
core's raw storage.

## Clarifications

### Session 2026-08-18

- Q: Which sanctioned channel dereferences `package_ref` — (a) core copies the APK into a
  domain-owned bucket at handoff, (b) core exposes a raw-artifact fetch endpoint, or (c) amend the
  interface for read-only core-raw-bucket access? → A: **(a)** core copies the APK into a domain-owned
  bucket at handoff; cyber reads only its own storage. Keeps the domain-extension contract intact
  without a new endpoint or amendment.
- Q: Is decompilation triggered eagerly on APK handoff, or lazily on first reasoning demand? → A:
  **Lazy / demand-driven** — enqueued on a separate decompile worker when an APK entity first enters
  reasoning scope, never on every ingested APK and never inline in a reasoning substep. Avoids
  decompiling packages that are never reasoned about.
- Q: How is the source-evidence volume bounded so it fits the reasoning envelope? → A: retrieval
  selects a **ranked top-K (default K = 20) function spans** under a fixed source-evidence token
  budget; lower-ranked matches are dropped, and the drop is recorded, never silently truncated.
- Q: What is the idempotency/identity key for a decompiled artifact? → A: **(package id,
  version_code, signer)** — an identical re-ingested/re-delivered APK reuses the existing artifact;
  a new version or re-signed package produces a distinct artifact.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Decompile a handed-off APK into an analyzable source artifact (Priority: P1)

When an APK is ingested upstream and handed off with a `package_ref`, the cyber plane obtains the raw
package (through a sanctioned channel), decompiles it, and produces a normalized, **function-granular**
source artifact — each function carrying its decompiled code, the calls it makes, the strings and
imports it references, and reflection sites — stored in domain-owned storage. A compact index
(artifact pointer, function count, entry-point list) is retained for fast lookup.

**Why this priority**: Nothing downstream is possible without the source artifact existing. It is the
foundation and is independently valuable: once produced, the decompiled source of an ingested app is
available for inspection and later retrieval even before reasoning consumes it.

**Independent Test**: Hand the pipeline a `package_ref` for a known small APK; confirm a normalized
source artifact is produced and stored in domain-owned storage, an index entry exists, and no write
touches core storage.

**Acceptance Scenarios**:

1. **Given** a normalized APK event carrying a valid `package_ref`, **When** the decompile step runs,
   **Then** a function-granular source artifact is stored under a domain-owned key and a small index
   entry (artifact ref, function count, entry points) is recorded.
2. **Given** a pure-DEX APK (no native libraries), **When** decompilation runs, **Then** the light
   (Java/DEX) decompile tier completes within the runtime envelope and the heavy native-analysis tier
   is not invoked.
3. **Given** the same `package_ref` is handed off twice, **When** the decompile step runs again,
   **Then** it is idempotent — the existing artifact is reused rather than duplicated.
4. **Given** a `package_ref` that cannot be dereferenced (missing/expired/unauthorized), **When** the
   decompile step runs, **Then** it fails with a clear, recorded reason and does not partially write a
   corrupt artifact.

---

### User Story 2 - Reason over an APK with source-grounded, verifiable evidence (Priority: P2)

When the reasoning pipeline analyzes an APK-derived entity, it selects the source functions most
relevant to the exposure in question (driven by the finding and the app's declared permissions),
injects those spans as pre-cited evidence, and produces analysis whose source citations survive the
pipeline's verification/audit stage. A citation that does not resolve to a registered piece of
evidence is stripped, exactly as for every other evidence type in the pipeline.

**Why this priority**: This is the analyst-facing payoff — the reason the source is decompiled at
all. It depends on US1's artifact but delivers the visible value: findings grounded in real code.

**Independent Test**: Run a reasoning pass over an APK entity whose artifact exists; confirm the
output cites at least one decompiled-source span and that every source citation resolves to a
registered evidence id after verification.

**Acceptance Scenarios**:

1. **Given** a stored source artifact and a core finding about an APK entity, **When** reasoning runs,
   **Then** source functions relevant to the finding and the app's permissions are selected and
   rendered as pre-cited evidence.
2. **Given** rendered source evidence, **When** the verification/audit stage runs, **Then** every
   source citation resolves to a registered evidence entry and unregistered citations are removed.
3. **Given** an APK entity whose artifact does not exist yet, **When** reasoning runs, **Then** the
   run degrades gracefully to metadata-only reasoning (no crash) and records that source evidence was
   unavailable.
4. **Given** the reasoning envelope is bounded, **When** source retrieval runs, **Then** it does not
   trigger decompilation inline (retrieval reads the pre-built artifact only).

---

### User Story 3 - Escalate to native-library analysis when warranted (Priority: P3)

When a package bundles native libraries (`lib/*/*.so`) and they are in analysis scope, the decompile
step escalates those binaries to the heavyweight native-analysis tier so behavior that hides in
native code (packers, crypto, C2) is captured in the same normalized artifact shape.

**Why this priority**: Native code is often exactly where cyber-relevant behavior hides, but the
heavy tier is resource-intensive and only sometimes needed. Making it opt-in per package keeps the
common (pure-DEX) case cheap while still reaching the hard cases.

**Independent Test**: Hand the pipeline an APK containing a native library; confirm the native tier
runs on the `.so` files and its functions appear in the same normalized artifact alongside the
DEX-derived functions.

**Acceptance Scenarios**:

1. **Given** an APK with bundled native libraries in scope, **When** decompilation runs, **Then** the
   native-analysis tier processes the `.so` files and emits function records in the same normalized
   schema.
2. **Given** an APK with no native libraries, **When** decompilation runs, **Then** the native tier is
   skipped entirely.
3. **Given** native analysis exceeds its resource/time budget, **When** it is running, **Then** it is
   bounded and terminated with a recorded partial result, never left to run unbounded.

---

### Edge Cases

- **Oversized decompilation output**: a real app can decompile to tens of thousands of functions and
  many megabytes of JSON. The artifact is stored in blob-scale domain storage, never in the KV cache;
  only a small index/pointer lives in the cache.
- **`package_ref` present but bytes are not offload-eligible upstream**: if core did not offload the
  APK (too small, offload disabled, or delivered as raw bytes), `package_ref` is null; the handoff is
  treated as "no package available" and the entity reasons on metadata only.
- **Decompiler subprocess crash / OOM / timeout**: the step is bounded and fails cleanly with a
  recorded reason; it never blocks the reasoning service or leaves a half-written artifact.
- **Retrieval finds no relevant functions**: reasoning proceeds with whatever other evidence exists;
  absence of a source hit is recorded, not treated as an error.
- **Multiple APKs / re-ingested APK**: decompilation and retrieval key off a stable identity so
  re-delivery reuses the existing artifact rather than reprocessing.
- **Shared reasoning lane**: the reasoning LLM/harness layer is byte-identical between deepsense-cyber
  and deepsense-video; any change to that shared layer must be mirrored or lifted into core.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The system MUST obtain the raw APK bytes for an ingested package by reading them from a
  **domain-owned** storage location that core populates by copying the APK at handoff (sanctioned
  channel (a)). The system MUST NOT read core's raw storage directly and MUST NOT recompute core's
  storage key scheme; it dereferences only the domain-owned copy addressed via the handoff.
- **FR-002**: The system MUST decompile an obtained APK into a **normalized, function-granular**
  artifact where each function record carries its decompiled code, outbound calls, referenced strings,
  imports, and reflection sites.
- **FR-003**: The system MUST support two decompilation tiers — a light tier for Java/DEX (the default
  for pure-DEX packages) and a heavy tier for native libraries — and MUST invoke the heavy tier only
  when native libraries are present and in scope.
- **FR-004**: The system MUST run decompilation as a **bounded step separate from the reasoning
  request path** (its own worker/job), so a minutes-long, memory-heavy decompile never runs inline in
  a reasoning substep or blows the bounded-reasoning envelope. Decompilation MUST be **demand-driven**:
  enqueued when an APK entity first enters reasoning scope (not on every ingested APK), and a reasoning
  pass that finds no ready artifact proceeds metadata-only (FR-009) rather than waiting on the build.
- **FR-005**: The system MUST store the source artifact in **domain-owned** blob-scale storage and
  MUST NOT write to core storage. Only a compact index (artifact ref, function count, entry-point
  list) MAY be kept in the domain KV cache.
- **FR-006**: Decompilation MUST be idempotent per package identity, defined as the tuple
  **(package id, version_code, signer)**: a re-delivered or re-requested APK with the same identity
  reuses the existing artifact instead of reprocessing or duplicating it; a new version or re-signed
  package produces a distinct artifact.
- **FR-007**: The reasoning pipeline MUST, when analyzing an APK entity, retrieve the source functions
  most relevant to the current finding and the package's declared permissions, rank them, and inject a
  **bounded top-K set (default K = 20) under a fixed source-evidence budget** as evidence. Matches
  beyond the cap MUST be dropped with the drop recorded, never silently truncated.
- **FR-008**: Every source span surfaced into reasoning MUST be registered as evidence such that its
  citations survive the pipeline's verification/audit stage; unregistered citations MUST be stripped.
- **FR-009**: Reasoning over an APK entity whose source artifact is absent or failed MUST degrade
  gracefully to metadata-only analysis, recording that source evidence was unavailable, never
  crashing.
- **FR-010**: All decompilation failures (unreachable bytes, subprocess crash, OOM, timeout, native
  budget exceeded) MUST be bounded and recorded with a clear reason, and MUST NOT leave a partial or
  corrupt artifact or block the reasoning service.
- **FR-011**: The feature MUST NOT modify the shared reasoning LLM/harness layer in a way that
  diverges deepsense-cyber from deepsense-video; shared-layer changes are mirrored across both repos
  or lifted into core.
- **FR-012**: The feature MUST consume `package_ref` only from the sanctioned normalized-event
  handoff and MUST NOT recompute the upstream storage key scheme; the pointer is carried verbatim.

### Key Entities *(include if feature involves data)*

- **APK Handoff**: the normalized APK event from core carrying package metadata + `package_ref`
  (pointer to raw APK bytes). The sole cross-plane input.
- **Source Artifact**: the normalized, function-granular decompilation output for one package. Stored
  in domain-owned blob storage. Multi-MB to tens of MB; keyed by package identity.
- **Function Record**: one entry in the Source Artifact — decompiled code, calls, strings, imports,
  reflection sites, and the declaring component/entry-point where known.
- **Source Index**: a small per-package pointer (artifact ref, function count, entry-point list) kept
  in the domain KV cache for fast existence checks and retrieval routing.
- **Source Evidence**: a selected function span registered in the reasoning pipeline's evidence
  registry so its citations survive verification.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Given a valid handoff, a pure-DEX APK is decompiled into a stored, normalized source
  artifact with a queryable index, with zero writes to core storage.
- **SC-002**: A reasoning run over an APK entity with an existing artifact produces at least one
  source-grounded citation, and 100% of surfaced source citations resolve to registered evidence
  after verification (no dangling citations reach the analyst).
- **SC-003**: Decompilation never runs inline in a reasoning request; a reasoning pass over an APK
  entity completes within the same bounded envelope whether or not an artifact exists.
- **SC-004**: For an APK with native libraries in scope, native-derived functions appear in the same
  normalized artifact as the DEX-derived functions; for an APK without them, the heavy tier never runs.
- **SC-005**: Re-delivering the same APK does not produce a second artifact (idempotent reuse observed).
- **SC-006**: Every decompilation failure mode surfaces a recorded reason and leaves no partial
  artifact; the reasoning service stays available throughout.

## Assumptions

- **Decompile engine**: the `trove-ai-com/binary-analysis` scripts (Java/DEX via JADX, native via
  Ghidra-headless) are adopted as the decompilation engine — vendored or pinned by commit, since the
  repo has no dependency manifest — and reused as a library/subprocess. Its existing normalized JSON
  schema (`file, architecture, imports, exports, strings, functions[]`, each function carrying
  `decompiled_code`) is the artifact shape.
- **Retrieval strategy (v1)**: source selection for reasoning is **deterministic and heuristic**
  (functions whose strings/calls/imports touch the permissions in play, network/crypto/reflection
  APIs, or declared entry-point components), rendered as pre-cited evidence in the existing house
  idiom. Agentic/tool-driven ad-hoc source search is **out of scope for v1** and considered only if
  deterministic retrieval proves too blunt.
- **MCP source-search server is out of scope for v1.** The reasoning side has no external-MCP mount
  path today, the reasoning lane passes no tools, and the API-key backend has no MCP concept. An MCP
  server over the artifact is a possible future increment, not part of this feature.
- The upstream `package_ref` contract (spec 021) is available and stable before this feature
  integrates for real; parallel development may proceed against an editable core checkout, but the
  cyber change does not merge on a core pin predating `package_ref`.
- Native-library analysis scope (which packages/ABIs escalate to the heavy tier) follows the domain's
  analysis policy; a reasonable default is "escalate when native libs are present and the entity is in
  active analysis."
- Storage tiers already available to the domain (blob-scale object storage for artifacts, KV cache for
  the index) are reused rather than introduced.

## Dependencies

- **Upstream (deepsense-core-engine, spec 021)**: normalized APK events carry `package_ref`; core
  stores the raw APK bytes. Cross-repo pin: cyber pins core by commit and cannot consume `package_ref`
  until the 021 change is merged to core `main` and the pin is bumped.
- **Domain-extension interface (`specs/001` in core)**: sanctions only Kafka normalized events,
  findings REST, and read-only Valkey as domain→core read paths. The `package_ref` dereference path
  (FR-001) must resolve to one of these sanctioned mechanisms or an explicit, agreed amendment.
- **Shared reasoning layer**: deepsense-cyber and deepsense-video share a byte-identical reasoning
  LLM/harness lane; changes must stay mirrored (FR-011).
- **Decompile toolchain**: JADX (Java/DEX) and Ghidra-headless/pyghidra (native), provisioned in the
  decompile worker/job image.

## Out of Scope

- Any decompilation, execution, or code parsing on the core ingestion plane (owned by spec 021 as
  explicitly forbidden there — FR-010 core).
- An MCP server / agentic tool-driven source search (possible future increment; see Assumptions).
- Changes to the shared reasoning LLM/harness layer beyond additive, mirrored evidence plumbing.
