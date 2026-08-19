# Phase 1 Data Model: APK Source Decompilation & Reasoning Integration

Entities introduced by this feature. Types are conceptual; concrete classes live under
`cyber_exposure/decompile/models.py` and additive helpers in `cyber_exposure/reasoning/models.py`.
Storage keys follow the existing `DomainProfile` `domain:{name}:...` convention.

## APK Handoff (input, from core — not owned here)

The normalized APK event core emits (spec 021). This feature consumes it read-only.

| Field | Type | Notes |
|-------|------|-------|
| `entity_identifier` | str | The APK entity the reasoning pipeline keys on |
| `package` | str | Application package id (e.g. `com.example.app`) |
| `version_code` | int \| null | Integer version code |
| `permissions` | list[str] | Declared permissions — drives source retrieval queries |
| `signer` | str \| null | Signing cert identity |
| `package_ref` | str \| null | Pointer to the raw APK bytes; null ⇒ no package available |

`package_ref` is carried verbatim. Per clarification (a), core also writes a **domain-owned copy** of
the APK that cyber reads; cyber never dereferences `package_ref` against core's raw bucket.

## DecompileJob (domain Valkey; one per package identity)

Tracks a demand-driven decompilation. Enqueued when an APK entity first enters reasoning scope.

| Field | Type | Notes |
|-------|------|-------|
| `identity` | str | `(package, version_code, signer)` digest — the idempotency key |
| `entity_identifier` | str | Originating APK entity |
| `package_ref` | str | The handed-off pointer that seeded the job |
| `tier` | enum | `jadx` \| `jadx+ghidra` (native escalation) |
| `status` | enum | `queued` \| `running` \| `done` \| `failed` |
| `artifact_ref` | str \| null | Domain SeaweedFS ref once `done` |
| `reason` | str \| null | Failure reason when `status=failed` (bounded, recorded) |
| `created_at` / `updated_at` | iso str | Lifecycle timestamps |

Key: `domain:{profile.name}:apk:job:{identity}`. Idempotent: an existing `done` job for the same
`identity` is reused, never reprocessed.

## SourceArtifact (domain-owned blob; one per package identity)

The normalized decompilation output — the `binary-analysis` JSON shape. Multi-MB to tens of MB.

| Field | Type | Notes |
|-------|------|-------|
| `file` | str | Source package name |
| `architecture` | str | e.g. `dalvik`, or native arch for `.so` |
| `imports` | list[str] | Package/library-level imports |
| `exports` | list[str] | Exported symbols (native) |
| `strings` | list[str] | Extracted strings |
| `functions` | list[FunctionRecord] | Function-granular records (below) |
| `identity` | str | `(package, version_code, signer)` digest |
| `tiers_run` | list[str] | Which tiers produced this artifact |

Stored under a domain-owned SeaweedFS key (e.g. `/{domain-bucket}/apk/{identity}.json`). **Never**
written to core storage. Not held in Valkey.

## FunctionRecord (element of SourceArtifact.functions)

The unit of retrieval and the unit of evidence.

| Field | Type | Notes |
|-------|------|-------|
| `name` | str | Function/method identifier |
| `decompiled_code` | str | The decompiled source span (rendered as pre-cited evidence) |
| `calls` | list[str] | Outbound calls |
| `strings` | list[str] | Strings referenced in-body |
| `imports` | list[str] | Imports referenced in-body |
| `reflection` | list[str] | Reflection sites (best-effort) |
| `component` | str \| null | Declaring component / entry-point when known |

## SourceIndex (domain Valkey; one per package identity)

Small pointer for fast existence checks + retrieval routing — never the blob.

| Field | Type | Notes |
|-------|------|-------|
| `identity` | str | `(package, version_code, signer)` digest |
| `artifact_ref` | str | Domain SeaweedFS ref to the SourceArtifact |
| `function_count` | int | Total functions in the artifact |
| `entry_points` | list[str] | Declared entry-point components |
| `status` | enum | mirrors DecompileJob.status |

Key: `domain:{profile.name}:apk:index:{identity}`. Read under `store_call()` (hang-guarded).

## SourceEvidence (in-reasoning, registered — not persisted)

A selected `FunctionRecord` span promoted into the reasoning `EvidenceRegistry` so its citation
survives `verify()`. Produced by the new Gather fetcher; rendered by `render_source()`.

| Field | Type | Notes |
|-------|------|-------|
| `evidence_id` | str | Registry id (citable) |
| `function_name` | str | From the FunctionRecord |
| `span` | str | The rendered, pre-cited decompiled code |
| `why_selected` | str | Which query matched (permission/API/entry-point) — for auditability |

Selection is deterministic, ranked, bounded to **top-K (default 20)** under a fixed token budget;
matches beyond the cap are dropped and the drop is recorded (no silent truncation).

## Relationships

```text
APK Handoff (package_ref, permissions)      [from core — sanctioned event]
      │  (entity enters reasoning scope → enqueue)
      ▼
DecompileJob ──runs── decompile worker (JADX; +Ghidra if native libs in scope)
      │                         │ writes
      │                         ▼
      │                 SourceArtifact (domain blob) ──indexed──▶ SourceIndex (domain Valkey)
      ▼                                                                │ read-only
reasoning Gather.fetch_source_evidence() ◀──────────────────────────────┘
      │  select top-K by permission/API/entry-point → register in EvidenceRegistry
      ▼
render_source() → pre-cited spans → Analyze/Synthesize → Verify (citations resolve or are stripped)
```

## Validation / lifecycle notes

- `package_ref` null (upstream did not offload) ⇒ no DecompileJob; reasoning is metadata-only.
- DecompileJob failure leaves `status=failed` + `reason`, no partial artifact; reasoning degrades.
- Idempotency keys on `(package, version_code, signer)`: a re-signed or re-versioned APK is a new
  artifact; an identical redelivery reuses the existing one.
- Ghidra tier runs only when native libs are present and the entity is in active analysis scope.
