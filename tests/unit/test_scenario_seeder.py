"""Unit tests for the scenario builder + seeder: determinism, time anchors,
store-doc materialization, and tick behaviour."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from cyber_exposure.reasoning.gather import parse_iso
from cyber_exposure.simulation.scenario import (
    ScenarioPhase,
    build_scenario,
    load_scenario,
    resolve_phase_base,
)
from cyber_exposure.simulation.seeder import ScenarioSeeder
from tests._fakes import FakeValkeyClient

FIXTURES = Path(__file__).parent.parent / "fixtures" / "scenarios"
CYBER_FIXTURE = FIXTURES / "cyber_exposure_v1.json"


class TestPhaseResolution:
    def test_yesterday_anchor(self):
        now = datetime(2026, 7, 18, 14, 30, tzinfo=timezone.utc)
        base = resolve_phase_base(ScenarioPhase(anchor="yesterday", hour=10), now)
        assert base == datetime(2026, 7, 17, 10, 0, tzinfo=timezone.utc)

    def test_last_night_after_the_hour_uses_today(self):
        now = datetime(2026, 7, 18, 14, 30, tzinfo=timezone.utc)
        base = resolve_phase_base(ScenarioPhase(anchor="last_night", hour=2), now)
        assert base == datetime(2026, 7, 18, 2, 0, tzinfo=timezone.utc)

    def test_last_night_before_the_hour_uses_previous_day(self):
        now = datetime(2026, 7, 18, 1, 15, tzinfo=timezone.utc)
        base = resolve_phase_base(ScenarioPhase(anchor="last_night", hour=2), now)
        assert base == datetime(2026, 7, 17, 2, 0, tzinfo=timezone.utc)
        assert base < now

    def test_now_anchor_supports_negative_offsets(self):
        scenario = load_scenario(CYBER_FIXTURE)
        now = datetime(2026, 7, 18, 14, 30, tzinfo=timezone.utc)
        build = build_scenario(scenario, run_id="t", now=now)
        recent = build.events_by_ref["R1"]  # recent phase, offset_s -300
        assert parse_iso(recent["timestamp"]) == datetime(
            2026, 7, 18, 14, 25, tzinfo=timezone.utc
        )

    def test_no_event_lands_in_the_future(self):
        now = datetime(2026, 7, 18, 1, 0, tzinfo=timezone.utc)  # before incident hours
        build = build_scenario(load_scenario(CYBER_FIXTURE), run_id="t", now=now)
        for event in build.events:
            assert parse_iso(event["timestamp"]) <= now


class TestBuildDeterminism:
    def test_same_run_id_same_ids(self):
        scenario = load_scenario(CYBER_FIXTURE)
        a = build_scenario(scenario, run_id="r1")
        b = build_scenario(scenario, run_id="r1")
        assert [e["event_id"] for e in a.events] == [e["event_id"] for e in b.events]
        assert [f["finding_id"] for f in a.findings] == [f["finding_id"] for f in b.findings]

    def test_different_run_id_different_ids(self):
        scenario = load_scenario(CYBER_FIXTURE)
        a = build_scenario(scenario, run_id="r1")
        b = build_scenario(scenario, run_id="r2")
        assert a.events[0]["event_id"] != b.events[0]["event_id"]

    def test_entity_override_applies_everywhere(self):
        scenario = load_scenario(CYBER_FIXTURE)
        build = build_scenario(scenario, run_id="t", entity_override="HOST-203.0.113.99")
        assert build.entity_ids == ["HOST-203.0.113.99"]
        assert all(e["entity_identifier"] == "HOST-203.0.113.99" for e in build.events)
        assert all(f["entity_identifier"] == "HOST-203.0.113.99" for f in build.findings)


class TestBuildContent:
    def test_findings_shaped_by_real_monitoring_models(self):
        build = build_scenario(load_scenario(CYBER_FIXTURE), run_id="t")
        critical = build.findings_by_ref["G3"]
        assert critical["severity"] == "critical"
        assert critical["occurrence_count"] == 2
        assert critical["action_status"] == "pending_approval"
        assert critical["proposed_action"]["target_source_id"] == "db-probe-01"
        assert critical["trigger_event_id"] == build.events_by_ref["X4"]["event_id"]

        correlation = build.findings_by_ref["G6"]
        assert len(correlation["source_event_ids"]) == 3
        assert set(correlation["source_ids"]) == {
            "db-probe-01",
            "scan-sweep-02",
        }

    def test_store_docs_materialized(self):
        build = build_scenario(load_scenario(CYBER_FIXTURE), run_id="t")
        entity = build.entity_ids[0]
        baseline = build.baseline_docs[entity]
        assert baseline["active_hours"] == {"start": 9, "end": 9}
        assert baseline["typical_sources"] == ["http-probe-01", "scan-sweep-01", "tls-probe-01"]
        assert baseline["event_type_frequencies"] == {
            "service_fingerprinted": 2,
            "tls_observed": 1,
            "http_observed": 1,
        }

        context = build.domain_context_docs[entity]
        assert context["latest_banner"]
        assert context["latest_db_probe"]
        assert context["pod_result_counts"]["db_probe"] == 2
        assert len(context["recent_detections"]) == 5

        entity_doc = build.entity_docs[entity]
        assert entity_doc["confirmed_findings_count"] == 0
        assert "scan-sweep-01" in entity_doc["seen_in_sources"]


class TestSeeder:
    @pytest.mark.asyncio
    async def test_seed_writes_all_store_keys(self):
        build = build_scenario(load_scenario(CYBER_FIXTURE), run_id="t")
        valkey = FakeValkeyClient()
        summary = await ScenarioSeeder(valkey).seed(build)

        entity = build.entity_ids[0]
        window = await valkey.read("domain:cyber:window")
        assert len(window) == len(build.events)
        assert await valkey.read(f"entity:{entity}")
        assert await valkey.read(f"entity:baseline:{entity}")
        assert await valkey.read(f"domain:cyber:entity:{entity}")
        watermark = await valkey.read("domain:cyber:reasoning:watermark")
        newest = max(parse_iso(e["timestamp"]) for e in build.events)
        assert parse_iso(watermark["timestamp"]) == newest
        assert summary["events"] == len(build.events)
        assert summary["findings_loaded_to_core_sim"] is False  # no core-sim url given

    @pytest.mark.asyncio
    async def test_tick_appends_fresh_events_and_updates_context(self):
        build = build_scenario(load_scenario(CYBER_FIXTURE), run_id="t")
        valkey = FakeValkeyClient()
        seeder = ScenarioSeeder(valkey)
        await seeder.seed(build)

        new_ids = await seeder.tick(build)
        assert len(new_ids) == len(build.scenario.tick_event_refs)

        window = await valkey.read("domain:cyber:window")
        assert len(window) == len(build.events) + len(new_ids)
        for event_id in new_ids:
            assert event_id in window
            # fresh ids, not the seeded deterministic ones
            assert event_id not in {e["event_id"] for e in build.events}

        entity = build.entity_ids[0]
        context = await valkey.read(f"domain:cyber:entity:{entity}")
        assert context["recent_detections"][0]["event_id"] == new_ids[-1]
        assert context["last_seen_at"] == window[new_ids[-1]]["timestamp"]

        # tick events are newer than the seeded watermark -> watch would fire
        watermark = await valkey.read("domain:cyber:reasoning:watermark")
        assert parse_iso(window[new_ids[0]]["timestamp"]) > parse_iso(watermark["timestamp"])

    @pytest.mark.asyncio
    async def test_tick_with_explicit_refs_emits_named_events(self):
        """Belief-revision demo beat: `refs` overrides the fixture's default
        tick_event_refs so the flagship's named `revision_tick_event_refs`
        (here, FIX1 — MongoDB authentication re-enabled, benign remediation
        counter-evidence) can fire on demand without reseeding. Pins the
        explicit-refs override directly (finding: dead machinery risk)."""
        build = build_scenario(load_scenario(CYBER_FIXTURE), run_id="t")
        assert build.scenario.revision_tick_event_refs == ["FIX1"]

        valkey = FakeValkeyClient()
        seeder = ScenarioSeeder(valkey)
        await seeder.seed(build)

        new_ids = await seeder.tick(build, refs=build.scenario.revision_tick_event_refs)
        assert len(new_ids) == 1
        new_id = new_ids[0]

        window = await valkey.read("domain:cyber:window")
        emitted = window[new_id]
        template = build.events_by_ref["FIX1"]
        assert emitted["event_id"] != template["event_id"]  # fresh id, not the seeded one
        assert emitted["event_type"] == template["event_type"] == "auth_enabled"
        assert emitted["entity_identifier"] == template["entity_identifier"] == "HOST-198.51.100.23"
        assert emitted["source_payload"] == template["source_payload"]

        context = await valkey.read("domain:cyber:entity:HOST-198.51.100.23")
        assert context["recent_detections"][0]["event_id"] == new_id
        entity_doc = await valkey.read("entity:HOST-198.51.100.23")
        assert entity_doc["last_seen_at"] == emitted["timestamp"]

        # the default tick_event_refs are untouched by the explicit override
        assert len(window) == len(build.events) + 1
