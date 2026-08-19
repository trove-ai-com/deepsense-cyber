# Contract: Kubernetes Resource Profiles

Resource, scheduling, and volume defaults for the spec 001 decompile worker. **All numbers are
PROVISIONAL** — finalized by the **de-risk gate (research R2 / task T009)** that measures real peak
memory + wall-time on a target APK (JADX tier, then Ghidra tier) before any CI resource gate is armed.
Values are override-able per environment.

## decompile-worker (CPU, JVM-heavy)

| Resource | Request | Limit |
|---|---|---|
| CPU | 2 | 4 |
| Memory | 8Gi | 12Gi |
| `nvidia.com/gpu` | — | — |

Memory limit covers the JADX JVM (`-Xmx8g`) **or** the Ghidra-headless JVM (~8 GB via pyghidra) plus
process overhead; the two tiers run sequentially per job, not concurrently, so 12Gi is sized for one
JVM at a time with headroom, not both.

**Scheduling**
```yaml
nodeSelector: {}          # any general-purpose node; no GPU
tolerations: []           # none required
```
Prefer a node pool with ≥16Gi allocatable so one worker plus system overhead fits; avoid co-scheduling
two workers on a small node (memory pressure). Set anti-affinity if replicas > 1.

**Volumes**: one ephemeral **scratch** volume for a single unpacked APK + one Ghidra project.
```yaml
volumes:
  - name: decompile-scratch
    emptyDir:
      sizeLimit: 8Gi        # PROVISIONAL — Ghidra projects can be large; confirm at T009
```
No durable PVC: source artifacts go to domain-owned SeaweedFS, index/job-state to domain Valkey.
Scratch is deleted with the pod.

**Probes**: readiness = queue consumer connected to domain Valkey + domain SeaweedFS reachable;
liveness = the drain loop is progressing (heartbeat) — a wedged JVM subprocess must fail liveness so
the pod restarts rather than holding the queue.

**Bounds (application-enforced, not K8s)**: `DECOMPILE_MAX_WALL_SECONDS`,
`DECOMPILE_MAX_SCRATCH_BYTES`, `DECOMPILE_JADX_XMX`, `DECOMPILE_GHIDRA_XMX` — a single decompile that
exceeds its wall/scratch budget is terminated with a recorded reason (contracts/decompile-worker.md),
never left to consume the node.

## reasoning-service (unchanged)

No new resource profile. Source retrieval reads a pre-built artifact from domain storage and adds no
GPU/heavy-CPU load; the existing reasoning-service requests/limits stand.

## Capacity sizing (provisional)

- One worker replica processes jobs serially; scale replicas on Valkey queue depth. Because
  decompilation is minutes-scale and demand-driven (not per ingested APK), a **single replica** is the
  expected floor for normal load.
- The R2 de-risk measurement (T009) sets: real memory ceiling → confirm/adjust the 8Gi/12Gi profile;
  real wall-time → set `DECOMPILE_MAX_WALL_SECONDS` and the autoscaling threshold ~20% above observed.

## Namespace & identity

- Namespace: existing cyber domain namespace. ServiceAccount: existing domain SA.
- **Credential boundary**: the worker SA grants domain SeaweedFS + domain Valkey access only. It MUST
  NOT be granted read access to core's `deepsense-raw` bucket — enforced by the render/deploy assertion
  (deployment-spec §Namespaces & RBAC).

## Open (resolved at T009 / first deploy)

- Real peak memory + wall-time per tier → final memory limit, scratch `sizeLimit`, wall-time bound.
- Autoscaling signal (queue depth vs fixed replica).
- Exact domain bucket/namespace + Valkey key prefix names.
