"""Unit tests for the watch loop: watermark advance, signature dedup,
threshold gating, and quiet-window behaviour."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from cyber_exposure.reasoning.gather import ContextGatherer
from cyber_exposure.reasoning.models import Conclusion, EvidenceRef
from cyber_exposure.reasoning.profiles import CYBER_PROFILE
from cyber_exposure.reasoning.watch import WatchLoop, conclusion_signature
from tests._fakes import FakeValkeyClient


class StubEngine:
    """Exposes exactly what WatchLoop uses: profile, gatherer, reason()."""

    def __init__(self, valkey, conclusion: Conclusion) -> None:
        self.profile = CYBER_PROFILE
        self.gatherer = ContextGatherer(CYBER_PROFILE, valkey, "http://mon")
        self._conclusion = conclusion
        self.calls: list[dict] = []

    async def reason(self, question, entities=None, intent="qa", window_start=None, **kw):
        self.calls.append({"entities": entities, "intent": intent})
        return self._conclusion.model_copy(deep=True)


def _conclusion(confidence: float = 0.9) -> Conclusion:
    return Conclusion(
        answer="Host re-scanned while a critical exposure finding is pending.",
        confidence_score=confidence,
        supporting_evidence=[EvidenceRef(type="finding", id="f-1", description="crit")],
        intent="surveillance",
    )


async def _seed_window(valkey, ts: str, event_id: str = "e-1", entity: str = "HOST-198.51.100.23"):
    await valkey.write(
        CYBER_PROFILE.window_key(),
        {event_id: {"event_id": event_id, "timestamp": ts, "entity_identifier": entity}},
    )


async def _set_watermark(valkey, ts: str):
    await valkey.write(CYBER_PROFILE.watermark_key(), {"timestamp": ts})


class TestWatchTick:
    @pytest.mark.asyncio
    async def test_quiet_window_returns_none(self):
        valkey = FakeValkeyClient()
        await _seed_window(valkey, "2026-07-18T02:00:00+00:00")
        await _set_watermark(valkey, "2026-07-18T03:00:00+00:00")
        engine = StubEngine(valkey, _conclusion())
        assert await WatchLoop(engine, valkey).tick() is None
        assert engine.calls == []

    @pytest.mark.asyncio
    async def test_new_events_produce_and_persist_conclusion(self):
        valkey = FakeValkeyClient()
        await _seed_window(valkey, "2026-07-18T02:10:00+00:00")
        await _set_watermark(valkey, "2026-07-18T02:00:00+00:00")
        engine = StubEngine(valkey, _conclusion())
        result = await WatchLoop(engine, valkey).tick()

        assert result is not None
        assert engine.calls[0]["intent"] == "surveillance"
        assert engine.calls[0]["entities"] == ["HOST-198.51.100.23"]
        # watermark advanced to the newest event
        watermark = await valkey.read(CYBER_PROFILE.watermark_key())
        assert datetime.fromisoformat(watermark["timestamp"]) == datetime(
            2026, 7, 18, 2, 10, tzinfo=timezone.utc
        )
        stored = await valkey.query(CYBER_PROFILE.conclusion_pattern(), {}, limit=10)
        assert len(stored) == 1
        assert stored[0]["signature"] == result.signature
        assert stored[0]["window_end"] == "2026-07-18T02:10:00+00:00"

    @pytest.mark.asyncio
    async def test_duplicate_signature_not_persisted(self):
        valkey = FakeValkeyClient()
        await _seed_window(valkey, "2026-07-18T02:10:00+00:00")
        await _set_watermark(valkey, "2026-07-18T02:00:00+00:00")
        engine = StubEngine(valkey, _conclusion())
        watch = WatchLoop(engine, valkey)
        first = await watch.tick()
        assert first is not None

        # same entities + same evidence => same signature on the next burst
        await _seed_window(valkey, "2026-07-18T02:20:00+00:00", event_id="e-2")
        second = await watch.tick()
        assert second is None
        stored = await valkey.query(CYBER_PROFILE.conclusion_pattern(), {}, limit=10)
        assert len(stored) == 1
        # watermark still advanced past the duplicate burst
        watermark = await valkey.read(CYBER_PROFILE.watermark_key())
        assert watermark["timestamp"] == "2026-07-18T02:20:00+00:00"

    @pytest.mark.asyncio
    async def test_below_threshold_not_persisted_but_watermark_advances(self):
        valkey = FakeValkeyClient()
        await _seed_window(valkey, "2026-07-18T02:10:00+00:00")
        await _set_watermark(valkey, "2026-07-18T02:00:00+00:00")
        low = _conclusion(confidence=0.2)
        engine = StubEngine(valkey, low)
        assert await WatchLoop(engine, valkey).tick() is None
        assert await valkey.query(CYBER_PROFILE.conclusion_pattern(), {}, limit=10) == []
        watermark = await valkey.read(CYBER_PROFILE.watermark_key())
        assert watermark["timestamp"] == "2026-07-18T02:10:00+00:00"


class TestSignature:
    def test_signature_stable_and_order_insensitive(self):
        a = conclusion_signature("cyber", ["B", "A"], ["e-2", "e-1"])
        b = conclusion_signature("cyber", ["A", "B"], ["e-1", "e-2"])
        assert a == b

    def test_signature_differs_on_evidence_change(self):
        a = conclusion_signature("cyber", ["A"], ["e-1"])
        b = conclusion_signature("cyber", ["A"], ["e-1", "e-3"])
        assert a != b
