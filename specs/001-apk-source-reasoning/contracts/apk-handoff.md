# Contract: APK Handoff (core → cyber)

The single cross-plane input. Cyber consumes it read-only through sanctioned channels only.

## Producer

deepsense-core-engine, spec 021. Emits a normalized APK manifest event on
`deepsense.events.normalized` carrying package metadata **plus `package_ref`** (pointer to the raw APK
bytes core already offloads to SeaweedFS). Per clarification (a), core additionally **copies the raw
APK into a domain-owned storage location** at handoff so cyber can obtain the bytes without reading
core raw storage.

## Consumed fields

| Field | Required | Use in cyber |
|-------|----------|--------------|
| `entity_identifier` | yes | the APK entity reasoning keys on |
| `package` | yes | part of the idempotency identity |
| `version_code` | yes* | part of the idempotency identity (null tolerated) |
| `signer` | best-effort | part of the idempotency identity |
| `permissions` | yes (`[]` ok) | seeds deterministic source-retrieval queries |
| `package_ref` | best-effort | names the domain-owned APK copy; null ⇒ no package |

## Guarantees relied upon

1. `package_ref` is carried verbatim; cyber never recomputes core's `{source_id}/{event_id}` key.
2. When `package_ref` is non-null, the domain-owned APK copy is readable by cyber's own storage
   credentials (sanctioned read; no access to core's `deepsense-raw` bucket).
3. `package_ref` null (source too small to offload, offload disabled/failed, or delivered as raw
   bytes upstream) is a valid state meaning "no package available"; cyber reasons metadata-only.

## Sanctioned-channel constraint

Per `deepsense-core-engine` `specs/001/contracts/domain-extension-interface.md`, the only domain→core
read paths are: Kafka normalized events, findings REST (`GET /findings`), read-only core Valkey. The
domain-owned APK copy (clarification (a)) is read from **cyber's own** storage, not core's — keeping
this feature inside the contract. Options (b) core fetch endpoint and (c) interface amendment are
recorded fallbacks only.
