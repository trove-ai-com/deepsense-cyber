"""Unit tests for the compounding-memory persistence path: gates, both
signature schemes, dedup semantics per origin, revision stamping, and the
fail-soft write guarantee."""
from __future__ import annotations

import pytest

from cyber_exposure.reasoning.memory import (
    conclusion_signature,
    interactive_signature,
    normalize_question,
    persist_conclusion,
)
from cyber_exposure.reasoning.models import Conclusion, EvidenceRef
from cyber_exposure.reasoning.profiles import CYBER_PROFILE
from tests._fakes import FakeValkeyClient


def _conclusion(confidence: float = 0.9, degraded: bool = False, **kwargs) -> Conclusion:
    return Conclusion(
        answer="Host exposure in progress.",
        confidence_score=confidence,
        supporting_evidence=[EvidenceRef(type="finding", id="f-1", description="crit")],
        entity_identifiers=["HOST-198.51.100.23"],
        degraded=degraded,
        **kwargs,
    )


async def _stored(valkey) -> list[dict]:
    return await valkey.query(CYBER_PROFILE.conclusion_pattern(), {}, limit=50)


class TestSignatures:
    def test_watch_signature_stable_and_order_insensitive(self):
        a = conclusion_signature("cyber", ["B", "A"], ["e-2", "e-1"])
        b = conclusion_signature("cyber", ["A", "B"], ["e-1", "e-2"])
        assert a == b

    def test_interactive_signature_varies_with_question(self):
        a = interactive_signature("cyber", "what happened?", ["A"], ["e-1"])
        b = interactive_signature("cyber", "is this an intrusion?", ["A"], ["e-1"])
        assert a != b

    def test_interactive_signature_normalizes_question(self):
        a = interactive_signature("cyber", "  What HAPPENED? ", ["A"], ["e-1"])
        b = interactive_signature("cyber", "what happened", ["A"], ["e-1"])
        assert a == b

    def test_normalize_question(self):
        assert normalize_question("  What   HAPPENED?! ") == "what happened"


class TestGates:
    @pytest.mark.asyncio
    async def test_below_threshold_not_persisted(self):
        valkey = FakeValkeyClient()
        result = await persist_conclusion(
            valkey, CYBER_PROFILE, _conclusion(confidence=0.2), origin="watch"
        )
        assert result is None
        assert await _stored(valkey) == []

    @pytest.mark.asyncio
    async def test_degraded_skipped_only_when_requested(self):
        valkey = FakeValkeyClient()
        skipped = await persist_conclusion(
            valkey, CYBER_PROFILE, _conclusion(degraded=True), origin="interactive",
            question="q", skip_degraded=True,
        )
        assert skipped is None
        # watch semantics: a confident degraded conclusion still persists
        persisted = await persist_conclusion(
            valkey, CYBER_PROFILE, _conclusion(degraded=True), origin="watch"
        )
        assert persisted is not None
        assert len(await _stored(valkey)) == 1

    @pytest.mark.asyncio
    async def test_execution_trace_excluded_from_persisted_record(self):
        """finding 0: execution_trace balloons with every scoped analyst and
        is never read back by Gather — it must not bloat prior_conclusions."""
        valkey = FakeValkeyClient()
        conclusion = _conclusion(
            execution_trace={"llm_call_stats": [{"agent": "x", "prompt_chars": 5000}]}
        )
        result = await persist_conclusion(valkey, CYBER_PROFILE, conclusion, origin="watch")
        assert result is not None
        rows = await _stored(valkey)
        assert "execution_trace" not in rows[0]

    @pytest.mark.asyncio
    async def test_stamps_and_window_fields(self):
        valkey = FakeValkeyClient()
        result = await persist_conclusion(
            valkey,
            CYBER_PROFILE,
            _conclusion(),
            origin="watch",
            window_start="2026-07-18T02:00:00+00:00",
            window_end="2026-07-18T02:10:00+00:00",
        )
        assert result is not None
        assert result.conclusion_id and result.signature and result.created_at
        assert result.origin == "watch"
        rows = await _stored(valkey)
        assert rows[0]["window_start"] == "2026-07-18T02:00:00+00:00"
        assert rows[0]["window_end"] == "2026-07-18T02:10:00+00:00"
        assert rows[0]["origin"] == "watch"


class TestDedup:
    @pytest.mark.asyncio
    async def test_watch_dedups_same_evidence(self):
        valkey = FakeValkeyClient()
        first = await persist_conclusion(valkey, CYBER_PROFILE, _conclusion(), origin="watch")
        assert first is not None
        second = await persist_conclusion(valkey, CYBER_PROFILE, _conclusion(), origin="watch")
        assert second is None
        assert len(await _stored(valkey)) == 1

    @pytest.mark.asyncio
    async def test_interactive_same_evidence_different_question_persists_twice(self):
        valkey = FakeValkeyClient()
        first = await persist_conclusion(
            valkey, CYBER_PROFILE, _conclusion(), origin="interactive",
            question="What happened last night?",
        )
        second = await persist_conclusion(
            valkey, CYBER_PROFILE, _conclusion(), origin="interactive",
            question="Has the assessment changed?",
        )
        assert first is not None and second is not None
        assert len(await _stored(valkey)) == 2

    @pytest.mark.asyncio
    async def test_interactive_same_question_same_evidence_dedups(self):
        valkey = FakeValkeyClient()
        await persist_conclusion(
            valkey, CYBER_PROFILE, _conclusion(), origin="interactive", question="q?"
        )
        second = await persist_conclusion(
            valkey, CYBER_PROFILE, _conclusion(), origin="interactive", question="Q"
        )
        assert second is None
        assert len(await _stored(valkey)) == 1


class TestRevision:
    @pytest.mark.asyncio
    async def test_revised_by_stamped_on_superseded_conclusion(self):
        valkey = FakeValkeyClient()
        prior = await persist_conclusion(
            valkey, CYBER_PROFILE, _conclusion(), origin="interactive", question="q1"
        )
        assert prior is not None

        revising = _conclusion(revises_conclusion_ids=[prior.conclusion_id])
        revising.supporting_evidence.append(
            EvidenceRef(type="event", id="e-9", description="contradicting tick")
        )
        result = await persist_conclusion(
            valkey, CYBER_PROFILE, revising, origin="interactive", question="q2"
        )
        assert result is not None
        stored_prior = await valkey.read(CYBER_PROFILE.conclusion_key(prior.conclusion_id))
        assert stored_prior["revised_by"] == result.conclusion_id
        assert stored_prior["revised_at"] == result.created_at

    @pytest.mark.asyncio
    async def test_revision_stamp_missing_target_is_failsoft(self):
        valkey = FakeValkeyClient()
        revising = _conclusion(revises_conclusion_ids=["does-not-exist"])
        result = await persist_conclusion(
            valkey, CYBER_PROFILE, revising, origin="interactive", question="q"
        )
        assert result is not None  # no raise, conclusion still persisted


class TestFailSoft:
    @pytest.mark.asyncio
    async def test_write_failure_still_returns_conclusion(self):
        class BrokenValkey(FakeValkeyClient):
            async def write(self, key, record):
                raise ConnectionError("valkey down")

        result = await persist_conclusion(
            BrokenValkey(), CYBER_PROFILE, _conclusion(), origin="watch"
        )
        assert result is not None
        assert result.conclusion_id

    @pytest.mark.asyncio
    async def test_write_timeout_logs_degraded_not_persisted(self, monkeypatch, caplog):
        """finding 4: a store_call timeout on the write must not be logged as
        a success — ValkeyClient.write() returns None on success too, so the
        old on_timeout=None made a lost write indistinguishable from one that
        landed. The conclusion is still returned (fail-soft), but nothing
        claims it was persisted, and the record never reaches the store."""
        import asyncio

        class HangingValkey(FakeValkeyClient):
            async def write(self, key, record):
                await asyncio.sleep(10)  # pragma: no cover

        monkeypatch.setenv("DEEPSENSE_REASONING_STORE_TIMEOUT_SECONDS", "0.01")
        with caplog.at_level("WARNING"):
            result = await persist_conclusion(
                HangingValkey(), CYBER_PROFILE, _conclusion(), origin="watch"
            )

        assert result is not None  # still returned; caller keeps its answer
        assert "conclusion persisted" not in caplog.text  # no false success claim
        assert "timed out" in caplog.text
        assert "degraded" in caplog.text

    @pytest.mark.asyncio
    async def test_signature_query_failure_assumes_unseen(self):
        class QueryBroken(FakeValkeyClient):
            async def query(self, pattern, filters, limit=50):
                raise ConnectionError("valkey down")

        result = await persist_conclusion(
            QueryBroken(), CYBER_PROFILE, _conclusion(), origin="watch"
        )
        assert result is not None
