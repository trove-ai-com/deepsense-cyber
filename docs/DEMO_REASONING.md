# Reasoning Agent Demo — Cyber Attack Surface

One agent reasons over a host's internet-scan streams — service banners, TLS
certificates, HTTP responses, and database probes — correlates them against the
host's own prior scan baseline, scores its attack surface, and matches known
CVEs, returning one cited exposure verdict. Same engine as `deepsense-video`;
only the profile and fixtures differ.

Flagship line: *"A port scanner sees an open port. A CVE scanner sees an old
build. One agent sees the whole exposure chain — and tells you it's exfiltration-
ready."*

## 1. What is real vs simulated

| Component | Status |
|---|---|
| `ReasoningEngine` + `cyber`/`fleet` profiles | **REAL** |
| Deterministic analyzers (`exposure.py`, `cve.py`, `timeline.py` motifs) | **REAL** |
| Monitoring API (findings), Valkey stores, scan events, fleet inventory | **SIMULATED** at documented contracts |
| LLM synthesis | REAL when a backend is configured; `--llm off` gives a grounded deterministic answer |

Going live = repoint `MONITORING_AGENT_URL` + `VALKEY_HOST` at the real
processing agent once it ships. Nothing in the engine changes.

### Evidence vocabulary
`event` (a raw scan observation) → `pod_result` (a processed probe summary) →
`finding` (an interpreted, operator-confirmable anomaly/correlation) →
`conclusion` (the agent's own persisted answer). Every citation in an answer
resolves to one of these ids; the verifier drops any id the model invents.

## 2. Quick start

```bash
uv sync --extra dev
scripts/run_demo_stack.sh --llm off      # Valkey + core sim :8081 + cyber agent :8090 (auto-seeds)
cd frontend && npm install && npm run dev # UI on :5173  (Reasoning + Fleet tabs)
```

`--llm off` gives deterministic, grounded answers (degraded=true) with the full
timeline, motifs, exposure score, and CVE matches — ideal for a no-API-key demo.
Use `--llm oauth` (Claude CLI login) or `--llm api` (`ANTHROPIC_API_KEY`) for
model-authored prose. `--reset` stops everything and wipes state.

## 3. Demo script (~8 min)

**Beat 1 — Exposure verdict (SIMPLE).** In the UI (or via curl), ask:

> How critically exposed is HOST-198.51.100.23 right now?

Watch the 6-stage pipeline stream. The answer returns severity **critical**,
cites the seeded findings, and the accordion shows:
- **Cross-stream timeline** — 15 scan events across `service/tls/http/database`,
  with the **exposed-db-chain** motif (`port_opened → service_fingerprinted →
  auth_missing → data_accessible`) detected deterministically.
- **Attack-surface score** — **100/100, grade F**, each factor citing an event id.
- **Matched CVEs** — CVE-2023-38408 (OpenSSH), CVE-2018-15473, CVE-2021-20329
  (MongoDB), derived in code from the banners, never model-invented.

```bash
curl -s -X POST localhost:8090/reason -H 'content-type: application/json' \
  -d '{"question":"How critically exposed is HOST-198.51.100.23 right now?"}' | jq
```

**Beat 2 — Fan-out across scan streams.** Name ≥2 streams to split into parallel
scoped analysts (one per stream), visible as color-coded lanes:

> Correlate HOST-198.51.100.23 across its service, database, and tls scan
> streams — is the newly-exposed MongoDB reachable without authentication?

**Beat 3 — Fleet at scale.** Open the **Fleet** tab: the scanned-host inventory
(the raw scan-data table) with a per-host exposure grade from the *same*
`exposure.py`. It shows the flagship host at F/100 alongside its peers. Click a
row → the host loads into the reasoning console.

**Beat 4 — Watch mode (live activity).** In the sidebar, hit **Simulate live
activity** (or `POST /monitoring-api/_sim/tick`). The default tick re-emits the
DB-exposure events with fresh timestamps; the watch loop reacts unprompted and
posts an autonomous conclusion with a `recommend_only` action.

**Beat 5 — Belief revision.** Fire the remediation tick:

```bash
curl -s -X POST localhost:8081/_sim/tick -H 'content-type: application/json' -d '{"refs":["FIX1"]}'
```

This emits an `auth_enabled` event (MongoDB now requires auth + firewall rule,
change ticket CHG-8842). Re-ask *"has the exposure assessment for
HOST-198.51.100.23 changed?"* — with an LLM the conclusion supersedes the prior
one (`revises_conclusion_ids`, mentions the change ticket); in `--llm off` the
remediation event is visible in the refreshed timeline.

**Beat 6 — Never-fails floor.** Everything above runs under `--llm off`: the
timeline, motifs, exposure score, and CVE matches are all deterministic, so the
answer is grounded and id-citing even with no model, flagged `degraded: true`.

## 4. Env reference

| Var | Purpose |
|---|---|
| `DEEPSENSE_REASONING_PROFILE` | `cyber` (default) or `fleet` |
| `DEMO_OFFSET` | shifts every stack port + the Valkey container by N so this stack can run alongside a sibling (e.g. video). `0` = canonical ports (default); convention is cyber=`0`, video=`100`. Pass the same value to `npm run dev`. |
| `MONITORING_AGENT_URL` | core-sim / real monitoring API (`:8081` at offset 0) |
| `VALKEY_HOST` / `VALKEY_PORT` | shared store (`:6379` at offset 0) |
| `SCENARIO_FIXTURE` | preloads the core-sim so `/_sim/tick` works without a reseed |
| `DEEPSENSE_REASONING_LLM_DISABLED=1` | force the deterministic floor (`--llm off`) |
| `DEEPSENSE_REASONING_WATCH` | watch loop on/off (default on) |
| `DEEPSENSE_REASONING_FANOUT` | force parallel scoped analysts on any backend |

## 5. Swap-to-real checklist (integration day)

1. Point `MONITORING_AGENT_URL` at the real monitoring API and `VALKEY_HOST` at
   the shared store.
2. Confirm real scan events carry `entity_identifier` (`HOST-<ip>`), `event_type`
   (matching the cyber profile's motif vocabulary), and a stream label the
   engine reads as `source_domain` (`service/tls/http/database`).
3. Replace the curated `cve.py` table with a live NVD/feed lookup (same
   interface: `product+version → [{cve_id, severity, summary}]`).
4. Everything else — engine, exposure scoring, timeline, motifs, UI — is unchanged.

## 6. Verification

```bash
uv run pytest tests/unit tests/contract tests/eval -q   # hermetic, no API key
scripts/run_demo_stack.sh --llm off
curl -s localhost:8081/fleet | jq '.hosts[0]'           # worst host F/100
curl -s localhost:8090/reason -X POST -H 'content-type: application/json' \
  -d '{"question":"How exposed is HOST-198.51.100.23?"}' | jq '.execution_trace | {exposure, cves: [.cves[].cve_id], motifs: [.timeline.motifs[].name]}'
```
