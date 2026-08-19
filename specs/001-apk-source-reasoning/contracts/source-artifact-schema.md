# Contract: Source Artifact Schema

The normalized decompilation output for one package. Function-granular by design so retrieval and
evidence selection operate per function. Matches the `binary-analysis` JSON shape.

**schema_version**: `1.0`

## Artifact (stored in domain-owned blob storage)

| Field | Type | Nullable | Description |
|-------|------|----------|-------------|
| `schema_version` | str | no | `"1.0"` |
| `identity` | str | no | digest of `(package, version_code, signer)` — idempotency + storage key |
| `file` | str | no | source package name |
| `architecture` | str | no | `dalvik` for DEX; native arch per `.so` |
| `imports` | list[str] | no | package/library-level imports (`[]` if none) |
| `exports` | list[str] | no | exported symbols; `[]` for pure-DEX |
| `strings` | list[str] | no | extracted strings (`[]` if none) |
| `functions` | list[Function] | no | function-granular records (below); `[]` only on a fully opaque package |
| `tiers_run` | list[str] | no | subset of `["jadx","ghidra"]` |

### Function

| Field | Type | Nullable | Description |
|-------|------|----------|-------------|
| `name` | str | no | function/method identifier |
| `decompiled_code` | str | no | decompiled span (the citable evidence text) |
| `calls` | list[str] | no | outbound calls |
| `strings` | list[str] | no | strings referenced in-body |
| `imports` | list[str] | no | imports referenced in-body |
| `reflection` | list[str] | no | reflection sites (best-effort; `[]` if none) |
| `component` | str | yes | declaring component / entry-point when known |

## Index (stored in domain Valkey — NOT the blob)

| Field | Type | Nullable | Description |
|-------|------|----------|-------------|
| `identity` | str | no | same digest |
| `artifact_ref` | str | no | domain SeaweedFS ref to the artifact |
| `function_count` | int | no | `len(functions)` |
| `entry_points` | list[str] | no | declared entry-point components |
| `status` | str | no | `queued`\|`running`\|`done`\|`failed` |

## Guarantees

1. The artifact is written to **domain-owned** storage only; no write ever touches core storage.
2. The artifact is addressed by `identity`; an identical redelivery reuses it (idempotent).
3. The index carries no code spans — only the pointer + counts — so KV never holds the blob.
4. Additive fields keep major version `1`; renames/removals/type changes bump major with migration
   notes.
