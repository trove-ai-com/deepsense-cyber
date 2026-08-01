#!/usr/bin/env python3
"""Seed (or tick) a reasoning-demo scenario into Valkey + the core simulator.

Seed the flagship video scenario:
  python3 scripts/seed_scenario.py --fixture tests/fixtures/scenarios/video_intrusion_v1.json --reset

Fire live events so watch mode produces an unprompted conclusion:
  python3 scripts/seed_scenario.py --fixture tests/fixtures/scenarios/video_intrusion_v1.json \
      --tick --tick-interval 5 --tick-count 3

Fire the belief-revision demo's benign counter-evidence (Beat 5c):
  python3 scripts/seed_scenario.py --fixture tests/fixtures/scenarios/converged_intrusion_v1.json \
      --tick --tick-count 1 --tick-refs B7

Env vars:
  VALKEY_HOST / VALKEY_PORT   (default localhost:6379)
  CORE_SIM_URL                (default http://localhost:8081)
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


async def _main() -> None:
    parser = argparse.ArgumentParser(description="Seed a reasoning-demo scenario.")
    parser.add_argument("--fixture", required=True, help="Path to a scenario JSON fixture")
    parser.add_argument("--run-id", default="default", help="Deterministic id namespace")
    parser.add_argument("--entity-id", default=None, help="Override the scenario entity id")
    parser.add_argument("--reset", action="store_true", help="Delete prior scenario keys first")
    parser.add_argument(
        "--watermark",
        choices=["events-max", "none"],
        default="events-max",
        help="events-max: seeded history is 'already processed' (watch reacts to ticks only)",
    )
    parser.add_argument("--tick", action="store_true", help="Emit live tick events (no reseed)")
    parser.add_argument("--tick-interval", type=float, default=5.0)
    parser.add_argument("--tick-count", type=int, default=3)
    parser.add_argument(
        "--tick-refs",
        default=None,
        help=(
            "Comma-separated event refs to tick, overriding the fixture's "
            "default tick_event_refs (e.g. --tick-refs B7 for the belief-"
            "revision demo's benign counter-evidence)"
        ),
    )
    args = parser.parse_args()
    tick_refs = args.tick_refs.split(",") if args.tick_refs else None

    import valkey.asyncio as avalkey
    from src.storage.valkey.client import ValkeyClient

    from cyber_exposure.simulation.scenario import build_scenario, load_scenario
    from cyber_exposure.simulation.seeder import ScenarioSeeder

    host = os.getenv("VALKEY_HOST", "localhost")
    port = int(os.getenv("VALKEY_PORT", "6379"))
    core_sim_url = os.getenv("CORE_SIM_URL", "http://localhost:8081")

    scenario = load_scenario(args.fixture)
    build = build_scenario(scenario, run_id=args.run_id, entity_override=args.entity_id)

    valkey = ValkeyClient(host=host, port=port)
    await valkey.connect()
    raw = avalkey.Valkey(host=host, port=port, decode_responses=True)
    seeder = ScenarioSeeder(valkey, raw_valkey=raw, core_sim_url=core_sim_url)

    try:
        if args.tick:
            for i in range(args.tick_count):
                new_ids = await seeder.tick(build, refs=tick_refs)
                print(f"[tick {i + 1}/{args.tick_count}] emitted: {new_ids}")
                if i < args.tick_count - 1:
                    await asyncio.sleep(args.tick_interval)
        else:
            summary = await seeder.seed(build, reset=args.reset, watermark=args.watermark)
            print(json.dumps(summary, indent=2))
            if not summary["findings_loaded_to_core_sim"]:
                print(
                    f"WARNING: findings were not loaded into the core simulator at "
                    f"{core_sim_url} — start it and re-run, or export SCENARIO_FIXTURE "
                    f"so it preloads them itself.",
                    file=sys.stderr,
                )
    finally:
        await valkey.close()
        await raw.aclose()


if __name__ == "__main__":
    asyncio.run(_main())
