"""Unit tests for the cross-stream timeline builder and the deterministic
temporal-motif subsequence scan."""
from __future__ import annotations

from cyber_exposure.reasoning.models import ContextBundle, MotifSpec
from cyber_exposure.reasoning.timeline import (
    build_timeline,
    detect_motifs,
    render_timeline,
    timeline_summary,
)


def _event(event_id, ts, stream="service", event_type="service_fingerprinted", entity="HOST-1"):
    return {
        "event_id": event_id,
        "timestamp": ts,
        "source_domain": stream,
        "event_type": event_type,
        "source_id": f"src-{stream}",
        "entity_identifier": entity,
    }


def _bundle(events, scope="entity:HOST-1"):
    return ContextBundle(scope_key=scope, window_events=events)


# The flagship exposed-database chain (a subset used as the test motif): a port
# opens, the service drops authentication, and data becomes readable.
ENTRY_SPEC = MotifSpec(
    name="exposed-db-chain",
    event_types=["port_opened", "auth_missing", "data_accessible"],
    max_span_seconds=3600,
)


class TestBuildTimeline:
    def test_orders_across_mixed_iso_formats(self):
        events = [
            _event("e-2", "2026-07-18T02:01:30Z"),
            _event("e-1", "2026-07-18T02:00:00+00:00"),
            _event("e-3", "2026-07-18T02:03:00+00:00"),
        ]
        entries = build_timeline([_bundle(events)])
        assert [e["event_id"] for e in entries] == ["e-1", "e-2", "e-3"]
        assert entries[0]["gap_seconds"] is None
        assert entries[1]["gap_seconds"] == 90.0
        assert entries[2]["gap_seconds"] == 90.0

    def test_dedupes_by_event_id_across_bundles(self):
        shared = _event("e-1", "2026-07-18T02:00:00+00:00")
        entries = build_timeline([_bundle([shared]), _bundle([shared], scope="entity:HOST-2")])
        assert len(entries) == 1

    def test_stream_change_flag(self):
        events = [
            _event("e-1", "2026-07-18T02:00:00+00:00", stream="service"),
            _event("e-2", "2026-07-18T02:01:30+00:00", stream="database", event_type="auth_missing"),
            _event("e-3", "2026-07-18T02:02:00+00:00", stream="database", event_type="auth_missing"),
        ]
        entries = build_timeline([_bundle(events)])
        assert [e["stream_change"] for e in entries] == [False, True, False]

    def test_unparseable_timestamp_excluded_from_gap_math(self):
        events = [
            _event("e-1", "2026-07-18T02:00:00+00:00"),
            _event("e-bad", "not-a-timestamp"),
            _event("e-2", "2026-07-18T02:05:00+00:00"),
        ]
        entries = build_timeline([_bundle(events)])
        by_id = {e["event_id"]: e for e in entries}
        assert by_id["e-bad"]["gap_seconds"] is None
        # e-2's gap is computed against e-1, skipping the unparseable entry
        assert by_id["e-2"]["gap_seconds"] == 300.0

    def test_stratified_cap_keeps_every_stream(self):
        # 40 noisy service events + 1 database event older than all of them: a
        # naive newest-N cap would drop the database stream entirely.
        service = [
            _event(f"v-{i}", f"2026-07-18T03:{i:02d}:00+00:00") for i in range(40)
        ]
        database = [_event("b-1", "2026-07-18T01:00:00+00:00", stream="database",
                           event_type="auth_missing")]
        entries = build_timeline([_bundle(service + database)], cap=10)
        assert len(entries) <= 10
        assert {e["stream"] for e in entries} == {"service", "database"}
        # still ascending after the cap
        ids = [e["event_id"] for e in entries]
        assert ids[0] == "b-1"

    def test_empty_bundles(self):
        assert build_timeline([_bundle([])]) == []
        assert timeline_summary([]) == "No window events available for a cross-stream timeline."
        assert render_timeline([]) == ""


class TestDetectMotifs:
    def _incident(self):
        return [
            _event("e-1", "2026-07-18T02:00:00+00:00", stream="service",
                   event_type="port_opened"),
            _event("e-x", "2026-07-18T02:00:45+00:00", stream="service",
                   event_type="service_fingerprinted"),
            _event("e-2", "2026-07-18T02:01:30+00:00", stream="database",
                   event_type="auth_missing"),
            _event("e-3", "2026-07-18T02:03:00+00:00", stream="database",
                   event_type="data_accessible"),
        ]

    def test_hit_with_intervening_events(self):
        entries = build_timeline([_bundle(self._incident())])
        matches = detect_motifs(entries, [ENTRY_SPEC])
        assert len(matches) == 1
        match = matches[0]
        assert match["name"] == "exposed-db-chain"
        assert match["event_ids"] == ["e-1", "e-2", "e-3"]
        # streams are the DISTINCT streams the chain spans, in first-seen order
        assert match["streams"] == ["service", "database"]
        assert match["span_seconds"] == 180.0

    def test_miss_when_sequence_incomplete(self):
        events = [e for e in self._incident() if e["event_type"] != "auth_missing"]
        entries = build_timeline([_bundle(events)])
        assert detect_motifs(entries, [ENTRY_SPEC]) == []

    def test_miss_when_span_exceeded(self):
        spec = MotifSpec(
            name="tight",
            event_types=["port_opened", "auth_missing", "data_accessible"],
            max_span_seconds=60,
        )
        entries = build_timeline([_bundle(self._incident())])
        assert detect_motifs(entries, [spec]) == []

    def test_old_first_event_does_not_mask_later_valid_start(self):
        # A baseline port_opened hours earlier must not consume the scan:
        # the incident-phase start still matches within the span.
        baseline = [_event("b-1", "2026-07-17T10:00:00+00:00", event_type="port_opened")]
        entries = build_timeline([_bundle(baseline + self._incident())])
        matches = detect_motifs(entries, [ENTRY_SPEC])
        assert len(matches) == 1
        assert matches[0]["event_ids"][0] == "e-1"

    def test_wrong_order_is_no_match(self):
        events = [
            _event("e-3", "2026-07-18T02:00:00+00:00", stream="database",
                   event_type="data_accessible"),
            _event("e-2", "2026-07-18T02:01:00+00:00", stream="database",
                   event_type="auth_missing"),
            _event("e-1", "2026-07-18T02:02:00+00:00", stream="service",
                   event_type="port_opened"),
        ]
        entries = build_timeline([_bundle(events)])
        assert detect_motifs(entries, [ENTRY_SPEC]) == []


class TestRendering:
    def test_summary_and_render_mention_motifs(self):
        entries = build_timeline([_bundle([
            _event("e-1", "2026-07-18T02:00:00+00:00", stream="service",
                   event_type="port_opened"),
            _event("e-2", "2026-07-18T02:01:30+00:00", stream="database",
                   event_type="auth_missing"),
            _event("e-3", "2026-07-18T02:03:00+00:00", stream="database",
                   event_type="data_accessible"),
        ])])
        motifs = detect_motifs(entries, [ENTRY_SPEC])
        summary = timeline_summary(entries, motifs)
        assert "3 event(s)" in summary and "exposed-db-chain" in summary
        rendered = render_timeline(entries, motifs)
        assert "e-1" in rendered and "[stream change]" in rendered
        assert "exposed-db-chain" in rendered
