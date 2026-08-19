# Contract: Decompile Worker

A brand-new, out-of-band worker (`cyber_exposure/decompile/`) — the first Job/worker in the cyber
domain. It exists so JVM-heavy, minutes-long decompilation never runs in the reasoning process.

## Trigger (demand-driven)

- Enqueued when an APK entity **first enters reasoning scope** and no `done` artifact exists for its
  identity. NOT triggered on every ingested APK. NOT triggered inline in a Gather substep.
- The reasoning pass that triggers enqueue does **not** wait: it proceeds metadata-only (spec FR-009)
  and later passes consume the artifact once `status=done`.

## Steps (once per identity)

1. Resolve identity = digest of `(package, version_code, signer)`. If a `done` job/index exists,
   **reuse** and exit (idempotent).
2. Obtain the APK bytes from the **domain-owned copy** named by `package_ref` (never core raw storage).
3. Tier selection:
   - Always run the **JADX tier** (`collect_targets` + `run_jadx` + `convert`).
   - If native `lib/*/*.so` are present **and** the entity is in active analysis scope, also run the
     **Ghidra tier** (`run_ghidra_headless`) and merge its functions into the same artifact.
4. Write the SourceArtifact to domain-owned blob storage; write/refresh the SourceIndex in domain
   Valkey; set `status=done`, `artifact_ref` set.

## Bounds & failure (all recorded, never fatal to reasoning)

| Condition | Behavior |
|-----------|----------|
| APK bytes unreachable (missing/expired/unauthorized ref) | `status=failed`, `reason` recorded; no artifact |
| JADX/Ghidra subprocess crash or non-zero exit | `status=failed`, `reason` recorded; no partial artifact |
| Memory/time budget exceeded (esp. Ghidra tier) | bounded + terminated; `status=failed` or partial with recorded reason |
| Native tier over budget | bounded; partial result recorded, never unbounded |

The worker never blocks or raises into the reasoning service. A failed job leaves no half-written
artifact (write is atomic: index flips to `done` only after the blob write succeeds).

## Resource envelope (validate in Phase 1 de-risk, R2)

- JADX tier: ~`java -Xmx8g` subprocess.
- Ghidra tier: ~8 GB JVM via pyghidra.
- Both provisioned in the worker image (JADX + pyghidra/Ghidra pinned); the reasoning service image is
  unaffected.

## Non-goals

- No inline decompilation in reasoning. No eager decompilation of un-reasoned APKs. No MCP/agentic
  search surface (deferred, research R6).
