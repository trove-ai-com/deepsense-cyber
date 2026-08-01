"""Profile parity: the cyber and fleet profiles are two configurations of ONE
engine.

The agnosticism claim in code form. Both profiles drive the identical pipeline
(same ordered stage/status stream, only the profile-prefixed agent names
differ) and both namespace their storage under ``domain:{name}:`` with no
cross-talk. Any drift that couples the engine to a single domain — a hard-coded
agent name, a leaked key prefix, a stage that only fires for one profile —
fails here deterministically, with no API key.
"""
from __future__ import annotations

import httpx
import pytest

from cyber_exposure.reasoning.harness import ReasoningEngine
from cyber_exposure.reasoning.profiles import CYBER_PROFILE, FLEET_PROFILE
from tests._fakes import FakeValkeyClient
from tests.reasoning_helpers import install_scripted_llm, synthesizer_reply

# (profile, entity_id, question) — one representative entity per profile
# granularity: a single host (cyber) vs an org/ASN population (fleet).
PROFILE_CASES = [
    pytest.param(CYBER_PROFILE, "HOST-198.51.100.23",
                 "What happened with HOST-198.51.100.23?", id="cyber"),
    pytest.param(FLEET_PROFILE, "ASN-14061",
                 "What is exposed across ASN-14061?", id="fleet"),
]


def _finding(entity: str) -> dict:
    return {
        "finding_id": "f-1",
        "finding_type": "anomaly",
        "entity_identifier": entity,
        "confidence_score": 0.9,
        "severity": "high",
        "reasoning_narrative": "unauthenticated database exposed",
        "detected_at": "2026-07-18T02:00:02+00:00",
        "trigger_event_id": "e-1",
    }


def _findings_client(findings: list[dict]) -> httpx.AsyncClient:
    payload = {"findings": findings, "total": len(findings)}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def _run(engine: ReasoningEngine, question: str, entity_id: str):
    events = []

    async def capture(event):
        events.append(event)

    conclusion = await engine.reason(
        question, entity_id=entity_id, progress=capture, request_id="parity-1"
    )
    return conclusion, [(e.stage, e.status, e.agent) for e in events]


class TestSinglePassParity:
    """Both profiles produce byte-identical stage streams save the two
    profile-prefixed agent ids — the engine is the same code path for each."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("profile,entity_id,question", PROFILE_CASES)
    async def test_llm_disabled_stream_is_profile_agnostic(
        self, monkeypatch, profile, entity_id, question
    ):
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")
        name = profile.name
        engine = ReasoningEngine(
            profile,
            FakeValkeyClient(),
            "http://mon",
            http_client=_findings_client([_finding(entity_id)]),
        )
        conclusion, seq = await _run(engine, question, entity_id)
        assert seq == [
            ("frame", "started", f"{name}-query-interpreter"),
            ("frame", "completed", f"{name}-query-interpreter"),
            ("plan", "started", "reasoning-orchestrator"),
            ("plan", "completed", "reasoning-orchestrator"),
            ("gather", "started", "context-gatherer"),
            ("gather", "completed", "context-gatherer"),
            ("analyze", "skipped", f"{name}-scoped-analysts"),
            ("synthesize", "started", "deterministic-fallback-composer"),
            ("synthesize", "completed", "deterministic-fallback-composer"),
            ("verify", "completed", "evidence-verifier"),
        ]
        assert conclusion.degraded is True
        assert conclusion.execution_trace["plan"] == "FALLBACK"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("profile,entity_id,question", PROFILE_CASES)
    async def test_scripted_simple_stream_is_profile_agnostic(
        self, monkeypatch, profile, entity_id, question
    ):
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "0")
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_EXTRACTION", "0")
        monkeypatch.delenv("DEEPSENSE_REASONING_LLM_DISABLED", raising=False)
        name = profile.name
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Something is exposed.",
                    0.8,
                    [{"type": "finding", "id": "f-1", "description": "real"}],
                )
            },
        )
        engine = ReasoningEngine(
            profile,
            FakeValkeyClient(),
            "http://mon",
            http_client=_findings_client([_finding(entity_id)]),
        )
        conclusion, seq = await _run(engine, question, entity_id)
        assert seq == [
            ("frame", "started", f"{name}-query-interpreter"),
            ("frame", "completed", f"{name}-query-interpreter"),
            ("plan", "started", "reasoning-orchestrator"),
            ("plan", "completed", "reasoning-orchestrator"),
            ("gather", "started", "context-gatherer"),
            ("gather", "completed", "context-gatherer"),
            ("analyze", "skipped", f"{name}-scoped-analysts"),
            ("synthesize", "started", f"{name}-reasoning-synthesizer"),
            ("synthesize", "completed", f"{name}-reasoning-synthesizer"),
            ("verify", "started", "evidence-verifier"),
            ("verify", "completed", "evidence-verifier"),
        ]
        assert conclusion.degraded is False
        assert conclusion.execution_trace["plan"] == "SIMPLE"
        assert conclusion.execution_trace["llm_calls"] == 1


class TestKeyNamespacing:
    """Every store key both profiles emit is prefixed with its own
    ``domain:{name}:`` namespace, so cyber and fleet never read each other's
    windows, entities, conclusions, or watermarks off one Valkey."""

    def test_cyber_keys_namespace_under_domain_cyber(self):
        assert CYBER_PROFILE.window_key() == "domain:cyber:window"
        assert CYBER_PROFILE.entity_key("HOST-1") == "domain:cyber:entity:HOST-1"
        assert CYBER_PROFILE.conclusion_key("c-1") == "domain:cyber:conclusion:c-1"
        assert CYBER_PROFILE.conclusion_pattern() == "domain:cyber:conclusion:*"
        assert CYBER_PROFILE.entity_pattern() == "domain:cyber:entity:*"
        assert CYBER_PROFILE.watermark_key() == "domain:cyber:reasoning:watermark"

    def test_fleet_keys_namespace_under_domain_fleet(self):
        assert FLEET_PROFILE.window_key() == "domain:fleet:window"
        assert FLEET_PROFILE.entity_key("ASN-14061") == "domain:fleet:entity:ASN-14061"
        assert FLEET_PROFILE.conclusion_key("c-1") == "domain:fleet:conclusion:c-1"
        assert FLEET_PROFILE.conclusion_pattern() == "domain:fleet:conclusion:*"
        assert FLEET_PROFILE.watermark_key() == "domain:fleet:reasoning:watermark"

    def test_namespaces_are_disjoint(self):
        for builder in ("window_key", "conclusion_pattern", "watermark_key"):
            assert getattr(CYBER_PROFILE, builder)() != getattr(FLEET_PROFILE, builder)()
        # A conclusion written under cyber is invisible to a fleet query pattern.
        import fnmatch

        assert not fnmatch.fnmatch(
            CYBER_PROFILE.conclusion_key("c-1"), FLEET_PROFILE.conclusion_pattern()
        )
