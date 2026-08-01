#!/usr/bin/env bash
# Reasoning-agent demo stack: Valkey container + core simulator (8081) +
# reasoning agent (8090, converged physical+cyber profile; optionally 8091, the
# standalone network profile for a data-agnosticism aside).
#
#   scripts/run_demo_stack.sh                 # start (LLM mode auto-detected)
#   scripts/run_demo_stack.sh --llm oauth     # force Claude-CLI OAuth (no API key)
#   scripts/run_demo_stack.sh --llm api       # force Anthropic API key backend
#   scripts/run_demo_stack.sh --llm ollama    # force local ollama backend
#   scripts/run_demo_stack.sh --llm off       # no LLM: deterministic grounded answers
#   scripts/run_demo_stack.sh --with-fleet  # also start the standalone network profile on 8091
#   scripts/run_demo_stack.sh --no-seed       # do not auto-seed the converged scenario
#   scripts/run_demo_stack.sh --reset         # stop everything and wipe demo state
#
#   DEMO_OFFSET=100 scripts/run_demo_stack.sh # run this stack ALONGSIDE another
#                                             # domain stack (e.g. deepsense-video).
#                                             # Every port + the Valkey container
#                                             # shift by the offset, so nothing
#                                             # collides and URLs stay predictable.
#                                             # 0 = canonical ports (default).
#                                             # Convention: cyber=0, video=100.
#                                             # Pass the SAME DEMO_OFFSET to the
#                                             # frontend (npm run dev) so its proxy
#                                             # targets this stack.
#
# By default the flagship converged scenario is auto-seeded once the stack is
# healthy, so a fresh start (or a restart to pick up code changes) is never
# left with empty stores. Use --no-seed to skip; an empty-store warning is
# printed in that case so a grounded "no evidence" answer is not mistaken for
# a bug.
#
# LLM mode auto-detection (default): api if ANTHROPIC_API_KEY is set, else
# oauth if a `claude` CLI is installed, else off.
#   - api:   fastest per question; sub-agent fan-out enabled automatically
#   - oauth: keyless (uses your `claude` login); expect ~10-40s per question;
#            fan-out auto-degrades to single-pass; LLM timeout raised to 240s
#   - off:   answers are template-composed but still grounded (degraded=true)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEMO_DIR="${DEMO_DIR:-$ROOT/.demo}"
# --- Multi-stack port offset -------------------------------------------------
# Every port and the Valkey container derive from DEMO_OFFSET, so several domain
# stacks can run at once without colliding while keeping URLs predictable.
# Offset 0 is the historical default: identical container name and ports to
# before, so a standalone run is byte-for-byte unchanged.
DEMO_OFFSET="${DEMO_OFFSET:-0}"
if [ "$DEMO_OFFSET" = "0" ]; then
  VALKEY_CONTAINER="deepsense-demo-valkey"
else
  VALKEY_CONTAINER="deepsense-demo-valkey-${DEMO_OFFSET}"
fi
VALKEY_PORT_HOST=$((6379 + DEMO_OFFSET))
CORE_SIM_PORT=$((8081 + DEMO_OFFSET))
REASONING_PORT=$((8090 + DEMO_OFFSET))
NETWORK_PORT=$((8091 + DEMO_OFFSET))
FRONTEND_PORT=$((5173 + DEMO_OFFSET))

mkdir -p "$DEMO_DIR"

# Fail fast with a clear message instead of dying raw under `set -e` on the
# first `docker ps`/`docker run` call (finding: no docker preflight guard).
if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker is required (for the Valkey container) but was not found on PATH." >&2
  echo "  Install Docker Desktop (or another docker-compatible engine) and retry." >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "ERROR: docker is installed but its daemon is not running (or not reachable)." >&2
  echo "  Start Docker Desktop (or your docker engine) and retry." >&2
  exit 1
fi

# Portable `timeout <seconds> <cmd...>`: prefers a real timeout(1)/gtimeout(1)
# binary; falls back to a background-process + watcher-kill pattern on stock
# macOS, which ships neither. Used to bound the OAuth login probe below so a
# hung/never-answering `claude` CLI can't hang stack startup indefinitely.
_TIMEOUT_BIN=""
if command -v timeout >/dev/null 2>&1; then
  _TIMEOUT_BIN="timeout"
elif command -v gtimeout >/dev/null 2>&1; then
  _TIMEOUT_BIN="gtimeout"
fi

run_with_timeout() {
  local seconds="$1"
  shift
  if [ -n "$_TIMEOUT_BIN" ]; then
    "$_TIMEOUT_BIN" "$seconds" "$@"
    return $?
  fi
  "$@" &
  local cmd_pid=$!
  ( sleep "$seconds"; kill -0 "$cmd_pid" 2>/dev/null && kill "$cmd_pid" 2>/dev/null ) &
  local watcher_pid=$!
  local status=0
  wait "$cmd_pid" 2>/dev/null || status=$?
  kill "$watcher_pid" 2>/dev/null || true
  wait "$watcher_pid" 2>/dev/null || true
  return "$status"
}

listener_pid() {
  lsof -nP -t -iTCP:"$1" -sTCP:LISTEN 2>/dev/null | head -n 1
}

stop_demo_listener() {
  local port="$1" label="$2" expected_command="$3"
  local pid command
  pid="$(listener_pid "$port" || true)"
  [ -n "$pid" ] || return 0

  command="$(ps -p "$pid" -o command= 2>/dev/null || true)"
  if [[ "$command" != *"$expected_command"* ]]; then
    echo "WARNING: not stopping $label on :$port (pid $pid); command is not a demo service:" >&2
    echo "  $command" >&2
    return 1
  fi

  echo "Stopping stale $label listener on :$port (pid $pid)"
  kill "$pid" 2>/dev/null || true
  for _ in $(seq 1 50); do
    [ -z "$(listener_pid "$port" || true)" ] && return 0
    sleep 0.1
  done
  echo "WARNING: $label listener on :$port did not stop after SIGTERM." >&2
  return 1
}

stop_stack() {
  local stop_failed=0
  for pidfile in "$DEMO_DIR"/*.pid; do
    [ -f "$pidfile" ] || continue
    pid="$(cat "$pidfile")"
    if kill -0 "$pid" 2>/dev/null; then
      echo "Stopping $(basename "$pidfile" .pid) (pid $pid)"
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$pidfile"
  done

  # `uv run` may leave its Uvicorn child alive if an older launcher PID was
  # recorded. Only stop listeners whose command identifies an exact demo app;
  # intentional port-forwards and unrelated services are never killed here.
  stop_demo_listener "$CORE_SIM_PORT" "core simulator" "cyber_exposure.simulation.core_sim_api:app" || stop_failed=1
  stop_demo_listener "$REASONING_PORT" "converged reasoning agent" "cyber_exposure.reasoning.main:app" || stop_failed=1
  stop_demo_listener "$NETWORK_PORT" "network reasoning agent" "cyber_exposure.reasoning.main:app" || stop_failed=1

  if docker ps -a --format '{{.Names}}' | grep -q "^${VALKEY_CONTAINER}$"; then
    echo "Removing $VALKEY_CONTAINER container"
    docker rm -f "$VALKEY_CONTAINER" >/dev/null
  fi
  return "$stop_failed"
}

start_service() {
  local name="$1" log_file="$2" pid_file="$3"
  shift 3
  (
    cd "$ROOT"
    nohup "$@" >"$log_file" 2>&1 &
    echo $! >"$pid_file"
  )
  echo "Started $name launcher (pid $(cat "$pid_file"))"
}

WITH_FLEET=0
LLM_MODE="auto"
SEED=1
SEED_FIXTURE="tests/fixtures/scenarios/cyber_exposure_v1.json"
SEED_ENTITY="HOST-198.51.100.23"
while [ $# -gt 0 ]; do
  case "$1" in
    --reset)
      if ! stop_stack; then
        echo "ERROR: one or more occupied ports were not stopped; preserving $DEMO_DIR for diagnosis." >&2
        exit 1
      fi
      rm -rf "$DEMO_DIR"
      echo "Demo stack reset."
      exit 0
      ;;
    --with-fleet) WITH_FLEET=1 ;;
    --no-seed) SEED=0 ;;
    --llm)
      shift
      LLM_MODE="${1:?--llm needs a value: api|oauth|ollama|off}"
      ;;
    *)
      echo "Unknown argument: $1 (expected --reset | --with-fleet | --no-seed | --llm <mode>)" >&2
      exit 1
      ;;
  esac
  shift
done

if [ "$LLM_MODE" = "auto" ]; then
  if [ "${DEEPSENSE_REASONING_LLM_DISABLED:-0}" = "1" ]; then
    LLM_MODE="off"
  elif [ -n "${ANTHROPIC_API_KEY:-}" ]; then
    LLM_MODE="api"
  elif command -v claude >/dev/null 2>&1; then
    LLM_MODE="oauth"
  else
    LLM_MODE="off"
  fi
fi

case "$LLM_MODE" in
  api)
    if [ -z "${ANTHROPIC_API_KEY:-}" ]; then
      echo "ERROR: --llm api requires ANTHROPIC_API_KEY." >&2
      exit 1
    fi
    export DEEPSENSE_LLM_BACKEND="claude"
    export DEEPSENSE_CLAUDE_OAUTH=0   # never silently fall into the CLI path
    ;;
  oauth)
    if ! command -v claude >/dev/null 2>&1; then
      echo "ERROR: --llm oauth requires the claude CLI (and a logged-in session)." >&2
      exit 1
    fi
    # CLI presence alone doesn't mean a logged-in session (finding: OAuth
    # preflight checked CLI presence, not login state). A real probe call
    # catches "not logged in" / workspace-trust-prompt-pending before the
    # stack is declared healthy, instead of failing 30-90s into the first demo
    # question.
    echo "Verifying Claude CLI login (claude -p \"say ok\")..."
    if ! run_with_timeout 30 claude -p "say ok" >/dev/null 2>&1; then
      echo "ERROR: --llm oauth requires a logged-in \`claude\` CLI session." >&2
      echo "  Run 'claude -p \"say ok\"' manually, complete any login/workspace-trust" >&2
      echo "  prompt, confirm it answers without prompting, then retry." >&2
      exit 1
    fi
    export DEEPSENSE_LLM_BACKEND="claude"
    unset ANTHROPIC_API_KEY DEEPSENSE_CLAUDE_OAUTH   # key absent + switch on = CLI path
    export DEEPSENSE_REASONING_TIMEOUT_SECONDS="${DEEPSENSE_REASONING_TIMEOUT_SECONDS:-240}"
    # Fan-out is auto-off on OAuth (each call is slow to multiply), but the
    # concurrency semaphore still runs scoped analysts in parallel, so the
    # full-stack demo can show the fan-out beat. Force it on unless the caller
    # already set it. Export 0 to keep the single-pass-only demo.
    export DEEPSENSE_REASONING_FANOUT="${DEEPSENSE_REASONING_FANOUT:-1}"
    ;;
  ollama)
    export DEEPSENSE_LLM_BACKEND="ollama"
    ;;
  off)
    export DEEPSENSE_REASONING_LLM_DISABLED=1
    ;;
  *)
    echo "Unknown --llm mode: $LLM_MODE (expected api|oauth|ollama|off)" >&2
    exit 1
    ;;
esac
echo "LLM mode: $LLM_MODE"

# Calibration-only damper (finding 10): only ever tightens confidence when a
# rejected hypothesis outscored the model's own selection — never scripted as
# a live demo beat (rarely fires with a real LLM), just a safety net.
export DEEPSENSE_REASONING_HYPOTHESIS_DAMPER="${DEEPSENSE_REASONING_HYPOTHESIS_DAMPER:-1}"

check_port() {
  if lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "ERROR: port $1 is already in use ($2)." >&2
    echo "Hint: trovecore port-forwards or an old demo stack may hold it;" >&2
    echo "run 'scripts/run_demo_stack.sh --reset' or free the port first." >&2
    exit 1
  fi
}

wait_for_health() {
  local url="$1" name="$2"
  for _ in $(seq 1 60); do
    if curl -sf "$url" >/dev/null 2>&1; then
      echo "$name is healthy ($url)"
      return 0
    fi
    sleep 1
  done
  echo "ERROR: $name did not become healthy at $url" >&2
  echo "See logs under $DEMO_DIR/" >&2
  exit 1
}

# --- Valkey ------------------------------------------------------------------
if ! docker ps --format '{{.Names}}' | grep -q "^${VALKEY_CONTAINER}$"; then
  check_port "$VALKEY_PORT_HOST" "valkey"
  echo "Starting Valkey container ($VALKEY_CONTAINER) on :$VALKEY_PORT_HOST ..."
  docker run -d --name "$VALKEY_CONTAINER" -p "$VALKEY_PORT_HOST":6379 valkey/valkey:7.2 >/dev/null
fi

check_port "$CORE_SIM_PORT" "core simulator"
check_port "$REASONING_PORT" "reasoning agent (converged)"
[ "$WITH_FLEET" = "1" ] && check_port "$NETWORK_PORT" "reasoning agent (network)"

export VALKEY_HOST="${VALKEY_HOST:-localhost}"
export VALKEY_PORT="${VALKEY_PORT:-$VALKEY_PORT_HOST}"
export MONITORING_AGENT_URL="${MONITORING_AGENT_URL:-http://localhost:$CORE_SIM_PORT}"
# The seed script reaches the core simulator via CORE_SIM_URL (not
# MONITORING_AGENT_URL); pin it to this stack's offset port so an offset seed
# can never hit a sibling stack's simulator.
export CORE_SIM_URL="${CORE_SIM_URL:-http://localhost:$CORE_SIM_PORT}"
# Preloads the core simulator's own ScenarioBuild so POST /_sim/tick (the
# "Simulate live activity" button) has something to fire without a reseed.
export SCENARIO_FIXTURE="${SCENARIO_FIXTURE:-$SEED_FIXTURE}"

# --- Core simulator (impersonates the monitoring API on its real port) --------
echo "Starting core simulator on :$CORE_SIM_PORT ..."
start_service "core simulator" "$DEMO_DIR/core-sim.log" "$DEMO_DIR/core-sim.pid" \
  uv run uvicorn cyber_exposure.simulation.core_sim_api:app --port "$CORE_SIM_PORT"

# --- Reasoning agent (converged profile — the REAL component under demo) -------
# One agent reasons over BOTH physical (camera/badge) and cyber
# (auth/host/network) telemetry; the frontend's /reasoning-api routes here.
echo "Starting reasoning agent (converged) on :$REASONING_PORT ..."
start_service "reasoning agent (converged)" \
  "$DEMO_DIR/reasoning-converged.log" "$DEMO_DIR/reasoning-converged.pid" \
  env DEEPSENSE_REASONING_PROFILE=cyber \
  uv run uvicorn cyber_exposure.reasoning.main:app --port "$REASONING_PORT"

if [ "$WITH_FLEET" = "1" ]; then
  echo "Starting reasoning agent (network) on :$NETWORK_PORT ..."
  start_service "reasoning agent (network)" \
    "$DEMO_DIR/reasoning-network.log" "$DEMO_DIR/reasoning-network.pid" \
    env DEEPSENSE_REASONING_PROFILE=fleet \
    uv run uvicorn cyber_exposure.reasoning.main:app --port "$NETWORK_PORT"
fi

wait_for_health "http://localhost:$CORE_SIM_PORT/health" "core simulator"
wait_for_health "http://localhost:$REASONING_PORT/health" "reasoning agent (converged)"
[ "$WITH_FLEET" = "1" ] && wait_for_health "http://localhost:$NETWORK_PORT/health" "reasoning agent (network)"

# --- Seed the flagship scenario (unless suppressed) --------------------------
# A --reset wipes Valkey and the core-sim findings, so a restart to pick up
# code changes would otherwise leave the reasoning agent with no evidence. It
# would then (correctly) return a grounded "no evidence" answer that looks like
# a bug. Auto-seeding closes that footgun; --no-seed opts out with a warning.
scenario_findings() {
  curl -s "http://localhost:$CORE_SIM_PORT/findings?entity_identifier=$SEED_ENTITY" \
    | jq -r '.total // 0' 2>/dev/null || echo 0
}

if [ "$SEED" = "1" ]; then
  echo "Seeding converged scenario ($SEED_FIXTURE) ..."
  if (cd "$ROOT" && uv run python scripts/seed_scenario.py \
        --fixture "$SEED_FIXTURE" --reset) >"$DEMO_DIR/seed.log" 2>&1; then
    echo "Seeded converged scenario: $(scenario_findings) finding(s) for $SEED_ENTITY (details: $DEMO_DIR/seed.log)"
  else
    echo "WARNING: auto-seed failed; see $DEMO_DIR/seed.log." >&2
    echo "         Reasoning answers will be empty until you seed manually." >&2
  fi
else
  if [ "$(scenario_findings)" = "0" ]; then
    echo "" >&2
    echo "⚠️  --no-seed: no scenario is seeded (0 findings for $SEED_ENTITY)." >&2
    echo "    The reasoning agent will correctly return a grounded 'no evidence'" >&2
    echo "    answer — this is NOT a bug. Seed before demoing:" >&2
    echo "      uv run python scripts/seed_scenario.py --fixture $SEED_FIXTURE --reset" >&2
    echo "" >&2
  fi
fi

cat <<EOF

Demo stack is up. Next:

  # Scenario auto-seeded (skip with --no-seed). To re-seed or switch scenarios:
  uv run python scripts/seed_scenario.py \\
    --fixture tests/fixtures/scenarios/cyber_exposure_v1.json --reset

  # Show the board (exposure findings + the scanned-host fleet inventory)
  curl -s 'http://localhost:$CORE_SIM_PORT/findings' | jq
  curl -s 'http://localhost:$CORE_SIM_PORT/fleet' | jq
  curl -s 'http://localhost:$REASONING_PORT/entities/HOST-198.51.100.23/context' | jq

  # Ask the exposure question — the agent correlates the host's scan streams vs baseline
  curl -s -X POST http://localhost:$REASONING_PORT/reason \\
    -H 'Content-Type: application/json' \\
    -d '{"question": "How critically exposed is HOST-198.51.100.23 right now? Correlate its service, database, and tls scan streams against the host baseline."}' | jq

  # Frontend (offset-aware). Same DEMO_OFFSET → UI on :$FRONTEND_PORT, proxying this stack:
  (cd frontend && DEMO_OFFSET=$DEMO_OFFSET npm run dev)

Ports (DEMO_OFFSET=$DEMO_OFFSET): core sim :$CORE_SIM_PORT  reasoning :$REASONING_PORT  fleet :$NETWORK_PORT  valkey :$VALKEY_PORT_HOST  frontend :$FRONTEND_PORT
Logs: $DEMO_DIR/*.log    Stop everything: DEMO_OFFSET=$DEMO_OFFSET scripts/run_demo_stack.sh --reset
EOF
