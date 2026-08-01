"""Unit tests for the Gather stage: evidence registry population, window
filtering, recent-entity scan, and fail-soft behaviour."""
from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest

from cyber_exposure.reasoning.gather import ContextGatherer, parse_iso
from cyber_exposure.reasoning.models import (
    EvidenceRegistry,
    ExecutionPlan,
    QueryFrame,
    ScopedTask,
)
from cyber_exposure.reasoning.profiles import CYBER_PROFILE
from tests._fakes import FakeValkeyClient


def _gatherer(valkey=None, handler=None) -> ContextGatherer:
    client = None
    if handler is not None:
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return ContextGatherer(CYBER_PROFILE, valkey or FakeValkeyClient(), "http://mon", client)


class TestParseIso:
    def test_handles_offset_and_zulu_equivalently(self):
        assert parse_iso("2026-07-18T02:00:00Z") == parse_iso("2026-07-18T02:00:00+00:00")

    def test_invalid_returns_none(self):
        assert parse_iso("not-a-time") is None
        assert parse_iso(None) is None


class TestRegistry:
    def test_register_findings_adds_finding_and_event_ids(self):
        registry = EvidenceRegistry()
        ContextGatherer.register_findings(
            registry,
            [
                {
                    "finding_id": "f-1",
                    "finding_type": "correlation",
                    "confidence_score": 0.88,
                    "reasoning_narrative": "three sources",
                    "source_event_ids": ["e-1", "e-2"],
                },
                {
                    "finding_id": "f-2",
                    "finding_type": "anomaly",
                    "severity": "critical",
                    "confidence_score": 0.99,
                    "reasoning_narrative": "badge",
                    "trigger_event_id": "e-3",
                },
            ],
        )
        for evidence_id in ("f-1", "f-2", "e-1", "e-2", "e-3"):
            assert evidence_id in registry
        assert registry.max_finding_confidence == pytest.approx(0.99)

    def test_register_domain_context_and_events(self):
        registry = EvidenceRegistry()
        ContextGatherer.register_domain_context(
            registry,
            {"recent_detections": [{"event_id": "p-1", "pod_type": "banner_grab", "summary": "match"}]},
        )
        ContextGatherer.register_events(
            registry, [{"event_id": "e-9", "event_type": "service_fingerprinted", "source_id": "scan-sweep-01"}]
        )
        assert registry.get("p-1")["type"] == "pod_result"
        assert registry.get("e-9")["type"] == "event"

    def test_register_findings_marks_operator_confirmed(self):
        registry = EvidenceRegistry()
        ContextGatherer.register_findings(
            registry,
            [
                {"finding_id": "f-1", "confidence_score": 0.9,
                 "reasoning_narrative": "n", "confirmed": True},
                {"finding_id": "f-2", "confidence_score": 0.5,
                 "reasoning_narrative": "n", "confirmed": False},
                {"finding_id": "f-3", "confidence_score": 0.5,
                 "reasoning_narrative": "n"},
            ],
        )
        assert registry.confirmed_finding_ids == {"f-1"}
        assert registry.get("f-1")["description"].startswith("[OPERATOR-CONFIRMED]")
        assert not registry.get("f-2")["description"].startswith("[OPERATOR-CONFIRMED]")

    def test_register_conclusions_as_reevaluable_working_conclusions(self):
        registry = EvidenceRegistry()
        ContextGatherer.register_conclusions(
            registry,
            [
                {
                    "conclusion_id": "c-1",
                    "answer": "Likely intrusion in progress.",
                    "origin": "interactive",
                    "created_at": "2026-07-19T02:00:00+00:00",
                    "confidence_score": 0.82,
                }
            ],
        )
        description = registry.get("c-1")["description"]
        assert description.startswith("working conclusion (interactive, 2026-07-19T02:00:00+00:00, conf 0.82)")
        assert "re-evaluate against current evidence" in description
        assert "Likely intrusion in progress." in description

    def test_top_prefers_insertion_order_and_filters_types(self):
        registry = EvidenceRegistry()
        registry.add("f-1", "finding", "first")
        registry.add("e-1", "event", "second")
        top_findings = registry.top(5, types=("finding",))
        assert [i["id"] for i in top_findings] == ["f-1"]


class TestFetchers:
    @pytest.mark.asyncio
    async def test_fetch_findings_sorted_newest_first(self):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.params["entity_identifier"] == "HOST-198.51.100.23"
            return httpx.Response(
                200,
                json={
                    "findings": [
                        {"finding_id": "old", "detected_at": "2026-07-17T00:00:00+00:00"},
                        {"finding_id": "new", "detected_at": "2026-07-18T02:00:00+00:00"},
                    ]
                },
            )

        gatherer = _gatherer(handler=handler)
        findings = await gatherer.fetch_findings("HOST-198.51.100.23")
        assert [f["finding_id"] for f in findings] == ["new", "old"]

    @pytest.mark.asyncio
    async def test_fetch_findings_fail_soft_on_http_error(self):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("down")

        gatherer = _gatherer(handler=handler)
        assert await gatherer.fetch_findings("HOST-198.51.100.23") == []

    @pytest.mark.asyncio
    async def test_window_filtering_since_entity_stream_mixed_ts_formats(self):
        valkey = FakeValkeyClient()
        await valkey.write(
            CYBER_PROFILE.window_key(),
            {
                "e-1": {
                    "event_id": "e-1",
                    "timestamp": "2026-07-18T02:00:00Z",
                    "entity_identifier": "A-AA-1",
                    "source_domain": "service",
                },
                "e-2": {
                    "event_id": "e-2",
                    "timestamp": "2026-07-18T03:00:00+00:00",
                    "entity_identifier": "A-AA-1",
                    "source_domain": "database",
                },
                "e-3": {
                    "event_id": "e-3",
                    "timestamp": "2026-07-17T01:00:00+00:00",
                    "entity_identifier": "B-BB-2",
                    "source_domain": "service",
                },
            },
        )
        gatherer = _gatherer(valkey=valkey)
        since = datetime(2026, 7, 18, 0, 0, tzinfo=timezone.utc)

        events = await gatherer.fetch_window_events(since=since)
        assert [e["event_id"] for e in events] == ["e-2", "e-1"]

        events = await gatherer.fetch_window_events(since=since, entity_id="A-AA-1", stream="database")
        assert [e["event_id"] for e in events] == ["e-2"]

    @pytest.mark.asyncio
    async def test_scan_recent_entities_ranked_by_last_seen(self):
        valkey = FakeValkeyClient()
        await valkey.write(
            "domain:cyber:entity:OLD-AA-1",
            {"entity_id": "OLD-AA-1", "last_seen_at": "2026-07-17T00:00:00+00:00"},
        )
        await valkey.write(
            "domain:cyber:entity:NEW-AA-2",
            {"entity_id": "NEW-AA-2", "last_seen_at": "2026-07-18T02:00:00+00:00"},
        )
        gatherer = _gatherer(valkey=valkey)
        assert (await gatherer.scan_recent_entities())[0] == "NEW-AA-2"

    @pytest.mark.asyncio
    async def test_valkey_failure_is_fail_soft(self):
        class BrokenValkey:
            async def read(self, key, key_dict=None):
                raise RuntimeError("no connection")

            async def query(self, pattern, filters, limit=50):
                raise RuntimeError("no connection")

        gatherer = ContextGatherer(CYBER_PROFILE, BrokenValkey(), "http://mon")
        assert await gatherer.fetch_core_entity("X-YY-1") == {}
        assert await gatherer.fetch_window_events() == []
        assert await gatherer.scan_recent_entities() == []

    @pytest.mark.asyncio
    async def test_gather_builds_bundles_and_registry(self):
        valkey = FakeValkeyClient()
        await valkey.write(
            "domain:cyber:entity:HOST-198.51.100.23",
            {
                "entity_id": "HOST-198.51.100.23",
                "recent_detections": [
                    {"event_id": "p-1", "pod_type": "banner_grab", "summary": "match"}
                ],
            },
        )

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "findings": [
                        {
                            "finding_id": "f-1",
                            "confidence_score": 0.9,
                            "reasoning_narrative": "n",
                            "detected_at": "2026-07-18T02:00:00+00:00",
                            "trigger_event_id": "e-1",
                        }
                    ]
                },
            )

        gatherer = _gatherer(valkey=valkey, handler=handler)
        frame = QueryFrame(question="q", entities=["HOST-198.51.100.23"])
        plan = ExecutionPlan(
            mode="SIMPLE",
            scopes=[ScopedTask(scope_key="entity:HOST-198.51.100.23", entity="HOST-198.51.100.23")],
        )
        bundles, registry = await gatherer.gather(frame, plan)

        assert len(bundles) == 1
        assert bundles[0].findings[0]["finding_id"] == "f-1"
        assert bundles[0].domain_context["entity_id"] == "HOST-198.51.100.23"
        for evidence_id in ("f-1", "e-1", "p-1"):
            assert evidence_id in registry
