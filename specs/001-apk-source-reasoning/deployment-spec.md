# Deployment Specification: APK Source Decompilation & Reasoning Integration

**Branch**: `feat/001-apk-source-reasoning` | **Date**: 2026-08-18 | **Plan**: [plan.md](plan.md)

**Input artifacts**: [spec.md](spec.md), [plan.md](plan.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/](contracts/)

## Summary

Unlike a pure code extension, this feature **adds one new deployable workload**: a JVM-heavy
**decompile worker** (`cyber_exposure/decompile/`) that the cyber domain does not have today (the
domain runs only the reasoning service + a simulation harness). The worker is the first Job/worker in
the domain. It runs **out of the reasoning process** because JADX (~`java -Xmx8g`) and Ghidra-headless
(~8 GB JVM via pyghidra) cannot share the bounded reasoning envelope. The reasoning-service changes
(a new Gather source-fetcher + `source.py` renderer) are **additive to the existing reasoning image**
and add no workload. New storage usage is **domain-owned** only: a SeaweedFS bucket/namespace for the
multi-MB source artifacts and domain Valkey for the small index — **no core storage is written**. The
worker image is built by the existing in-cluster BuildKit → ArgoCD path.

## Platform & Orchestration

| Property | Value |
|----------|-------|
| Target platform | Linux x86-64, Kubernetes (existing cyber domain namespace) |
| Packaging | New `deploy/Dockerfile.decompile` (JADX + pyghidra/Ghidra + commit-pinned `binary-analysis`); reasoning changes ride the existing `deploy/Dockerfile.reasoning` |
| Orchestration | New **decompile-worker** Deployment (queue consumer); demand-driven jobs enqueued by the reasoning service when an APK entity first enters scope |
| CI/CD | BuildKit in-cluster (shared `buildkitd` Deployment + ephemeral `buildctl` Jobs via ArgoCD PreSync hooks) — same convention as core; no Kaniko |
| Registry | Existing project registry (no new registry, no air-gap change) |

## Directory Layout

```text
deploy/
├── Dockerfile.reasoning         # EXISTING — picks up gather.py/source.py additions on rebuild
├── Dockerfile.decompile         # NEW — JADX + pyghidra/Ghidra + binary-analysis (pinned)
└── helm/                        # NEW (or per-repo convention) — decompile-worker Deployment,
                                 #   ConfigMap, and PVC/emptyDir scratch for the worker
```

**Structure decision**: keep the decompile worker in its **own image** so the JVM/Ghidra toolchain
never bloats the reasoning image or its cold-start. `--scaffold-manifests` not requested; manifests
authored during `/speckit-implement`.

## Namespaces & RBAC

Runs within the **existing cyber domain namespace**. The worker uses the domain service account with
access to domain-owned SeaweedFS + domain Valkey only.

| Namespace | Purpose | Service accounts / roles |
|-----------|---------|--------------------------|
| *(existing cyber domain)* | reasoning service (unchanged) + new decompile worker | domain SA; **no** access to core `deepsense-raw` bucket (contract boundary) |

**Credential boundary**: the worker MUST NOT hold credentials for core's raw storage. It reads the
**domain-owned APK copy** core writes at handoff (clarification (a)) and writes only domain storage.

## Workload Catalog

| Workload | Kind | Manifest path | User story | Replicas (default) | Notes |
|----------|------|---------------|------------|-------------------|-------|
| decompile-worker | Deployment (queue consumer) | `deploy/helm/.../decompile-worker.yaml` | US1, US3 | 1 (scale on queue depth) | JVM-heavy; JADX default, Ghidra tier on native libs in scope |
| reasoning-service | Deployment | *(existing)* | US2 | unchanged | picks up `fetch_source_evidence`/`source.py` on image rebuild; no topology change |

Alternative considered: a **Kubernetes Job per package identity** (clean per-run resource bounds) —
deferred in favor of a single worker Deployment to avoid adding a Job-controller surface now; revisit
if concurrency demands per-APK isolation.

## Resource Profiles

New resource profile for the decompile worker — see [contracts/k8s-resources.md](contracts/k8s-resources.md).
Summary: high memory (JADX + Ghidra JVMs), scratch disk for unpack + Ghidra project, CPU 2–4. The
reasoning service keeps its existing profile (retrieval reads a pre-built artifact; no new load).

## Config & Secrets Inventory

No new Secrets (reuse existing domain SeaweedFS + Valkey credentials). New configuration is
environment variables with bounded defaults, consumed by the decompile worker (and, for the retrieval
bound, the reasoning service):

| Name | Kind | Keys / env vars | Consumed by | Source |
|------|------|-----------------|-------------|--------|
| domain storage | env (existing creds) | `DOMAIN_SEAWEED_BUCKET`, `DOMAIN_VALKEY_URL` | decompile worker | plan.md Technical Context |
| decompile tiers | env (defaults in code) | `DECOMPILE_ALLOW_NATIVE` (default on-when-in-scope), `DECOMPILE_JADX_XMX` (`8g`), `DECOMPILE_GHIDRA_XMX` (`8g`) | decompile worker | research.md R2/R3 |
| decompile bounds | env (defaults in code) | `DECOMPILE_MAX_WALL_SECONDS`, `DECOMPILE_MAX_SCRATCH_BYTES` | decompile worker | contracts/decompile-worker.md |
| source retrieval | env (defaults in code) | `APK_SOURCE_TOPK` (default `20`), `APK_SOURCE_TOKEN_BUDGET` | reasoning service | spec FR-007 / clarification |

## Storage (PVCs)

- **Source artifacts**: domain-owned SeaweedFS (object store) — not a PVC.
- **Index/job state**: domain Valkey — not a PVC.
- **Worker scratch**: a per-pod `emptyDir` (or a small ephemeral PVC) sized for one unpacked APK + one
  Ghidra project (see k8s-resources.md). Deleted with the pod; nothing durable lives here.

## CI/CD Flow

1. Merge to the feature branch → BuildKit builds `Dockerfile.decompile` (and rebuilds
   `Dockerfile.reasoning`) via the shared in-cluster `buildkitd` + ephemeral `buildctl` Jobs.
2. ArgoCD PreSync hooks run the builds; sync rolls out the decompile-worker Deployment and the updated
   reasoning-service.
3. **Cross-repo pin gate (research R7)**: the reasoning-service image cannot integrate `package_ref`
   for real until the `deepsense-core-engine` pin in `pyproject.toml` is bumped to a commit that
   includes the spec-021 `package_ref` + domain-owned-copy change. Do not promote on an older pin.

## Environment Overrides

- Non-prod may set `DECOMPILE_ALLOW_NATIVE=false` to keep every run on the cheap JADX tier.
- `APK_SOURCE_TOPK` / token budget tunable per environment after eval (start K=20).
- Worker replica count scales on Valkey queue depth; single replica is the floor.

## Validation Scenarios

Cross-reference [quickstart.md](quickstart.md):
- Scenario 1 (decompile + store, no core write) → decompile-worker Deployment + domain storage config.
- Scenario 2 (source-grounded reasoning within envelope) → reasoning-service image rebuild, retrieval
  config.
- Scenario 3 (native escalation) → worker Ghidra tier + resource profile headroom.
- Scenario 4 (graceful degradation) → worker failure recorded; reasoning stays available.
- De-risk gate (research R2) → run the real-APK memory/wall-time measurement before arming any CI
  resource gate.

## Open Items

- `NEEDS CLARIFICATION`: exact domain SeaweedFS bucket/namespace name and Valkey key prefix for the
  cyber domain (resolved at first deploy / data-model finalization).
- `NEEDS CLARIFICATION`: worker autoscaling signal — Valkey queue depth vs a fixed small replica count
  (resolve after the R2 de-risk shows real per-APK wall-time).
