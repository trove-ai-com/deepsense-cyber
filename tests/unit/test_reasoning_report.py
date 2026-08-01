"""Unit coverage for the interim-finding report builder (spec011 UI polish).

`ReasoningEngine._interim_report` serialises the operator brief that rides the
checkpoint event's `details.report`. These pin its shape — scannable finding
rows, prioritised timeline highlights, motif chains — plus the caps that keep
the payload bounded and the `*_omitted` counts that keep the modal honest.
"""
from __future__ import annotations

from cyber_exposure.reasoning.harness import ReasoningEngine, RunState
from cyber_exposure.reasoning.models import ContextBundle, ExecutionPlan, QueryFrame


def _state(bundles, timeline, motifs, *, entities, streams, linked=None):
    state = RunState(request_id="rep-1", question="what happened?")
    state.frame = QueryFrame(question="what happened?", entities=entities, streams=streams)
    state.plan = ExecutionPlan(mode="SIMPLE")
    state.bundles = bundles
    state.timeline_entries = timeline
    state.motifs = motifs
    state.linked_entities = linked or []
    return state


def _entry(event_id, ts, stream, event_type, *, gap=None, change=False):
    return {
        "event_id": event_id,
        "timestamp": ts,
        "stream": stream,
        "event_type": event_type,
        "source_id": "",
        "entity_identifier": "",
        "gap_seconds": gap,
        "stream_change": change,
    }


class TestInterimReport:
    def test_finding_rows_carry_scannable_fields(self):
        bundle = ContextBundle(
            scope_key="s",
            findings=[
                {
                    "finding_id": "f-1",
                    "finding_type": "anomaly",
                    "severity": "critical",
                    "confidence_score": 0.91,
                    "entity_identifier": "HOST-198.51.100.23",
                    "reasoning_narrative": "unauthenticated MongoDB readable on 27017",
                    "trigger_event_id": "e-9",
                }
            ],
        )
        report = ReasoningEngine._interim_report(
            _state([bundle], [], [], entities=["HOST-198.51.100.23"], streams=["database"])
        )
        assert report["findings_total"] == 1
        row = report["findings"][0]
        assert row["finding_id"] == "f-1"
        assert row["finding_type"] == "anomaly"
        assert row["severity"] == "critical"
        assert row["confidence"] == 0.91
        assert row["trigger_event_id"] == "e-9"
        assert "unauthenticated MongoDB" in row["narrative"]

    def test_findings_capped_and_omitted_reported(self):
        findings = [
            {"finding_id": f"f-{i}", "finding_type": "anomaly", "severity": "low"}
            for i in range(20)
        ]
        bundle = ContextBundle(scope_key="s", findings=findings)
        report = ReasoningEngine._interim_report(
            _state([bundle], [], [], entities=[], streams=[])
        )
        assert len(report["findings"]) == 12
        assert report["findings_total"] == 20
        assert report["findings_omitted"] == 8

    def test_timeline_highlights_prioritise_handoffs_and_motif_members(self):
        # 20 filler events on one stream, then a handoff + a motif member last.
        timeline = [
            _entry(f"n-{i}", f"2026-07-18T02:00:{i:02d}+00:00", "service", "service_fingerprinted")
            for i in range(20)
        ]
        timeline.append(
            _entry("h-1", "2026-07-18T02:20:00+00:00", "database", "auth_missing", change=True)
        )
        timeline.append(
            _entry("m-1", "2026-07-18T02:21:00+00:00", "database", "data_accessible", gap=60.0)
        )
        motifs = [
            {
                "name": "exposed-db-chain",
                "event_types": ["auth_missing", "data_accessible"],
                "event_ids": ["h-1", "m-1"],
                "streams": ["database", "database"],
                "span_seconds": 60.0,
            }
        ]
        report = ReasoningEngine._interim_report(
            _state([], timeline, motifs, entities=[], streams=["service", "database"])
        )
        assert report["timeline_total"] == 22
        assert len(report["timeline"]) == 16
        assert report["timeline_omitted"] == 6
        kept_ids = {ev["event_id"] for ev in report["timeline"]}
        # The two meaningful events survive the cap despite arriving last.
        assert {"h-1", "m-1"} <= kept_ids
        handoff = next(ev for ev in report["timeline"] if ev["event_id"] == "h-1")
        assert handoff["stream_change"] is True
        motif_ev = next(ev for ev in report["timeline"] if ev["event_id"] == "m-1")
        assert motif_ev["in_motif"] is True
        assert motif_ev["gap"]  # gap formatted, non-empty

    def test_motif_chain_and_linked_identities_surface(self):
        motifs = [
            {
                "name": "outdated-service-cve",
                "event_types": ["service_fingerprinted", "version_outdated", "cve_matched"],
                "event_ids": ["a", "b", "c"],
                "streams": ["service"],
                "span_seconds": 900.0,
            }
        ]
        report = ReasoningEngine._interim_report(
            _state(
                [], [], motifs,
                entities=["HOST-1"], streams=["service"], linked=["HOST-203.0.113.7"],
            )
        )
        assert report["motifs"][0]["chain"] == "service_fingerprinted → version_outdated → cve_matched"
        assert report["motifs"][0]["span"] == "15m"
        assert report["linked_entities"] == ["HOST-203.0.113.7"]
        assert report["plan"] == "SIMPLE"
