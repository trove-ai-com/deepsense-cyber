# deepsense-cyber

Internet host-scanning / **attack-surface** domain solution built on the
[deepsense-core-engine](https://github.com/trove-ai-com/deepsense-core-engine)
platform. Contains the reasoning-agent demo: a domain-agnostic `ReasoningEngine`
with `cyber` / `fleet` profiles, deterministic cyber analyzers (attack-surface
scoring + product→CVE correlation), a simulated upstream (scenario seeder + core
simulator + fleet inventory), and the attack-surface reasoning UI.

The engine reasons over one host's scan **streams** — service banners, TLS
certificates, HTTP responses, and database probes (Shodan/Censys-style) —
against that host's own prior scan baseline, exactly the way the sibling
`deepsense-video` engine reasons over camera/badge streams. Only the profile and
fixtures differ; the engine is identical.

Core stays the shared platform; this repo consumes it as a **uv git dependency**
and connects at runtime over HTTP + Valkey (`MONITORING_AGENT_URL` → :8081,
`VALKEY_HOST` → :6379). The processing/ingestion agent that will produce real
scan data is not ready yet, so the upstream is **simulated** behind the same
contracts — going live is repointing `MONITORING_AGENT_URL` + `VALKEY_HOST`.

## Layout

```
cyber_exposure/
├── reasoning/       ReasoningEngine service (api, harness, gather, synthesize,
│   │                critique, timeline, watch, memory, models, progress, llm)
│   │                + cyber analyzers: exposure.py (attack-surface score),
│   │                  cve.py (banner→CVE correlation)
│   └── profiles/    cyber (host) / fleet (org·ASN) domain profiles
└── simulation/      scenario loader, seeder, core simulator API, fleet inventory
scripts/             run_demo_stack.sh, seed_scenario.py
tests/               unit / contract / integration / eval (+ golden answers)
frontend/            standalone Vite app: reasoning console + fleet view (:5173)
deploy/              Dockerfile.reasoning (ghcr.io/trove-ai-com/deepsense-cyber-reasoning-agent)
docs/                DEMO_REASONING.md runbook, DEMO_TASKLIST.md
```

## The cyber domain in one screen

- **Entity** — an internet-facing host, canonicalized `HOST-<ip>` (raw payload
  IPs stay opaque, keeping the claims audit clean).
- **Streams** (`source_domain`) — `service`, `tls`, `http`, `database`.
- **Exposure motifs** (detected in code, pre-LLM) — `exposed-db-chain`
  (`port_opened → service_fingerprinted → auth_missing → data_accessible`),
  `outdated-service-cve`, `weak-tls`.
- **Deterministic analyzers** — `exposure.py` scores the attack surface (0–100,
  grade A–F) with every factor citing an event id; `cve.py` matches
  product+version banners to a curated CVE table (a stand-in for a live NVD
  feed) and never invents a CVE id. Both are the single source of truth shared
  by `/reason` and the fleet inventory.
- **Flagship scenario** (`cyber_exposure_v1`) — `HOST-198.51.100.23` exposed
  only HTTPS on prior sweeps, then newly opens an **unauthenticated MongoDB**
  whose data is readable, runs an **outdated OpenSSH (CVE)**, and serves an
  **expired TLS cert**. A remediation tick (auth enabled + firewall rule) drives
  the belief-revision beat.

## Quickstart

```bash
uv sync --extra dev
uv run pytest tests/unit tests/contract tests/eval -q   # hermetic — no ANTHROPIC_API_KEY
uv run pytest tests/integration -q --timeout=120        # needs Docker (Valkey testcontainer)

scripts/run_demo_stack.sh            # Valkey + core sim :8081 + reasoning :8090 (auto-seeds)
cd frontend && npm install && npm run dev               # UI on :5173
scripts/run_demo_stack.sh --reset    # stop everything, wipe demo state
```

Ports: reasoning `8090` (cyber), fleet profile `8091` (`--with-fleet`), core
simulator/monitoring `8081`, Valkey `6379`, frontend dev `5173`.

**Running alongside another domain stack** (e.g. `deepsense-video`): every port
and the Valkey container derive from `DEMO_OFFSET` (default `0`). Set a distinct
offset to bring up a second stack without collisions — convention is cyber=`0`,
video=`100`. Pass the same `DEMO_OFFSET` to the frontend so its proxy targets
the matching backend:

```bash
DEMO_OFFSET=100 scripts/run_demo_stack.sh          # sim 8181, reasoning 8190, valkey 6479
cd frontend && DEMO_OFFSET=100 npm run dev         # UI on :5273
```

Try it:

```bash
curl -s localhost:8081/fleet | jq                       # scanned-host inventory + grades
curl -s localhost:8090/entities/HOST-198.51.100.23/context | jq
curl -s -X POST localhost:8090/reason -H 'content-type: application/json' \
  -d '{"question":"How critically exposed is HOST-198.51.100.23 right now?"}' | jq
# → cites the exposed-db-chain motif, an F/100 attack-surface grade, and matched CVEs
```

## Core dependency pin

`[tool.uv.sources]` in `pyproject.toml` pins `deepsense-core-engine` to an exact
commit.

The pin resolves over SSH
(`ssh://git@github.com/trove-ai-com/deepsense-core-engine.git`), so local
`uv sync` needs an SSH key with read access to the core repo. CI authenticates
with a read-only core deploy key stored as the `CORE_REPO_DEPLOY_KEY` Actions
secret in this repo.

**Pin-lifecycle warning:** the pinned SHA lives on an unmerged core branch. If
that branch is squash-merged and deleted, the SHA can eventually become
unfetchable and every `uv sync --frozen` (CI, Docker) breaks. Repoint to core
`main` (or the current sibling-repo pin) if that happens. Treat the branch-SHA
pin as a days-not-months state.

## Local development against core

To develop against uncommitted core changes, override the pin with an editable
install of the sibling checkout:

```bash
make core-dev    # uv pip install -e ../deepsense-core-engine
```

While the override is active, run tools with `uv run --no-sync ...` — a plain
`uv run` auto-syncs and **silently reverts the override**. Restore the pin with
`make core-pin`.

Sanity check after `core-dev`:

```bash
uv run --no-sync python -c "import src; print(src.__file__)"   # → ../deepsense-core-engine/src
```

**Never create a top-level `src/` directory in this repo** — it would silently
shadow the entire installed core package (`src.*`). CI has a guard step for this.

## Docker

```bash
DOCKER_BUILDKIT=1 docker build --ssh default \
  -f deploy/Dockerfile.reasoning \
  -t ghcr.io/trove-ai-com/deepsense-cyber-reasoning-agent:dev .
```

Requires the GitHub form of the core pin (see above) — the build container
cannot see the local `file://` checkout. Always use `--ssh default`; never bake
keys into layers. The frontend image builds from `frontend/Dockerfile`.

## Tests

CI convention inherited from core: **no `ANTHROPIC_API_KEY` anywhere in the
suite** — unit/contract/eval are hermetic (LLM boundary faked via
`tests/fake_claude_sdk.py`, storage via `tests/_fakes.py`). The deterministic
analyzers (`exposure.py`, `cve.py`) have their own hermetic unit tests.
Integration tests use a real Valkey testcontainer. The Playwright smoke
(`frontend/tests/e2e/reasoning-smoke.spec.ts`) is a manual pre-demo step against
a seeded `--llm off` stack:

```bash
scripts/run_demo_stack.sh --llm off
cd frontend && npm run dev &
cd frontend && npm run test:e2e
```

## Relationship to core (accepted debt)

- The domain-agnostic `ReasoningEngine` lives here (copied from the video demo)
  for velocity. When the engine stabilizes across domains, promote it back into
  `deepsense-core-engine` (or a `deepsense-reasoning` lib) so `deepsense-video`
  and `deepsense-cyber` share one copy — do **not** make one domain depend on
  another domain's repo.
- `tests/fake_claude_sdk.py` and `tests/_fakes.py` are copies of core test
  helpers; drift surfaces when the core pin is bumped, which is when it matters.
