"""Unit tests for the reasoning harness: extraction chain, plan policy,
fan-out capability matrix, and the engine's degradation guarantees."""
from __future__ import annotations

import json

import httpx
import pytest

from cyber_exposure.reasoning.harness import (
    ReasoningEngine,
    backend_supports_fanout,
    detect_streams,
    extract_entities,
    plan_execution,
)
from cyber_exposure.reasoning.models import QueryFrame
from cyber_exposure.reasoning.profiles import CYBER_PROFILE
from tests._fakes import FakeValkeyClient
from tests.reasoning_helpers import install_scripted_llm, synthesizer_reply


def _frame(question: str, entities: list[str] | None = None, streams: list[str] | None = None):
    return QueryFrame(
        question=question,
        entities=entities if entities is not None else extract_entities(question, CYBER_PROFILE),
        streams=streams if streams is not None else detect_streams(question, CYBER_PROFILE),
    )


def _findings_client(findings: list[dict] | None = None) -> httpx.AsyncClient:
    payload = {"findings": findings or [], "total": len(findings or [])}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


class TestExtraction:
    def test_extracts_multiple_entities_deduplicated(self):
        question = (
            "Compare HOST-198.51.100.23 with HOST-198.51.100.23 and HOST-203.0.113.7 last night"
        )
        assert extract_entities(question, CYBER_PROFILE) == [
            "HOST-198.51.100.23",
            "HOST-203.0.113.7",
        ]

    def test_no_match_returns_empty(self):
        assert extract_entities("has any host newly exposed a database?", CYBER_PROFILE) == []

    def test_detect_streams_by_keywords(self):
        streams = detect_streams(
            "Compare the service banner and TLS certificate against the database probe",
            CYBER_PROFILE,
        )
        assert set(streams) == {"service", "tls", "database"}


class TestFanoutCapability:
    def test_override_off(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "0")
        assert backend_supports_fanout() is False

    def test_override_on(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "1")
        assert backend_supports_fanout() is True

    def test_claude_with_api_key(self, monkeypatch):
        monkeypatch.delenv("DEEPSENSE_REASONING_FANOUT", raising=False)
        monkeypatch.setenv("DEEPSENSE_LLM_BACKEND", "claude")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
        assert backend_supports_fanout() is True

    def test_claude_without_key_is_cli_path(self, monkeypatch):
        monkeypatch.delenv("DEEPSENSE_REASONING_FANOUT", raising=False)
        monkeypatch.setenv("DEEPSENSE_LLM_BACKEND", "claude")
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        assert backend_supports_fanout() is False

    @pytest.mark.parametrize("backend,expected", [("vllm", True), ("ollama", False), ("codex", False)])
    def test_backend_matrix(self, monkeypatch, backend, expected):
        monkeypatch.delenv("DEEPSENSE_REASONING_FANOUT", raising=False)
        monkeypatch.setenv("DEEPSENSE_LLM_BACKEND", backend)
        assert backend_supports_fanout() is expected


class TestPlanExecution:
    def test_single_entity_simple(self):
        plan = plan_execution(
            _frame("What happened with HOST-198.51.100.23 last night?", streams=[]),
            CYBER_PROFILE,
            fanout_capable=True,
        )
        assert plan.mode == "SIMPLE"
        assert [s.scope_key for s in plan.scopes] == ["entity:HOST-198.51.100.23"]

    def test_single_entity_multi_stream_fans_out_per_stream(self):
        plan = plan_execution(
            _frame(
                "Compare HOST-198.51.100.23 across the service, tls, and database streams"
            ),
            CYBER_PROFILE,
            fanout_capable=True,
        )
        assert plan.mode == "FANOUT"
        assert {s.stream for s in plan.scopes} == {"service", "tls", "database"}
        assert all(s.entity == "HOST-198.51.100.23" for s in plan.scopes)

    def test_multi_entity_fans_out_per_entity(self):
        plan = plan_execution(
            _frame(
                "Do HOST-198.51.100.23 and HOST-203.0.113.7 share an exposure?", streams=[]
            ),
            CYBER_PROFILE,
            fanout_capable=True,
        )
        assert plan.mode == "FANOUT"
        assert [s.entity for s in plan.scopes] == ["HOST-198.51.100.23", "HOST-203.0.113.7"]

    def test_fanout_incapable_backend_degrades_to_simple(self):
        plan = plan_execution(
            _frame("Compare HOST-198.51.100.23 across the service and database streams"),
            CYBER_PROFILE,
            fanout_capable=False,
        )
        assert plan.mode == "SIMPLE"

    def test_no_entities_yields_global_scope(self):
        plan = plan_execution(
            _frame("anything unusual recently?", entities=[], streams=[]),
            CYBER_PROFILE,
            fanout_capable=True,
        )
        assert plan.mode == "SIMPLE"
        assert [s.scope_key for s in plan.scopes] == ["global"]

    def test_scope_cap_respected(self):
        entities = [f"HOST-198.51.100.{i}" for i in range(9)]
        plan = plan_execution(
            _frame("compare " + " ".join(entities), entities=entities, streams=[]),
            CYBER_PROFILE,
            fanout_capable=True,
        )
        assert len(plan.scopes) <= CYBER_PROFILE.fanout.max_scopes


class TestEngine:
    @pytest.fixture(autouse=True)
    def _no_llm_extraction(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_EXTRACTION", "0")
        monkeypatch.delenv("DEEPSENSE_REASONING_LLM_DISABLED", raising=False)

    @pytest.mark.asyncio
    async def test_simple_path_verifies_and_drops_hallucinated_ids(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "0")
        valkey = FakeValkeyClient()
        await valkey.write(
            "entity:baseline:HOST-198.51.100.23", {"active_hours": {"start": 10, "end": 10}}
        )
        findings = [
            {
                "finding_id": "f-real-1",
                "finding_type": "anomaly",
                "entity_identifier": "HOST-198.51.100.23",
                "confidence_score": 0.8,
                "severity": "high",
                "reasoning_narrative": "after-hours access",
                "detected_at": "2026-07-18T02:00:02+00:00",
                "trigger_event_id": "e-real-1",
            }
        ]
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Something happened.",
                    0.99,
                    [
                        {"type": "finding", "id": "f-real-1", "description": "real"},
                        {"type": "event", "id": "e-real-1", "description": "real"},
                        {"type": "finding", "id": "f-hallucinated", "description": "fake"},
                    ],
                )
            },
        )
        engine = ReasoningEngine(
            CYBER_PROFILE, valkey, "http://mon", http_client=_findings_client(findings)
        )
        conclusion = await engine.reason("What happened with HOST-198.51.100.23?")

        cited = {e.id for e in conclusion.supporting_evidence}
        assert cited == {"f-real-1", "e-real-1"}
        # clamp: 0.8 finding + 0.15 margin = 0.95, then the citation-survival
        # penalty (proposed=3, dropped=1) scales it by (3-1)/3.
        assert conclusion.confidence_score == pytest.approx(round(0.95 * 2 / 3, 4))
        assert conclusion.degraded is False
        assert conclusion.execution_trace["plan"] == "SIMPLE"
        assert conclusion.execution_trace["llm_calls"] == 1
        assert conclusion.entity_identifiers == ["HOST-198.51.100.23"]
        # Anti-hallucination trust signal: 3 proposed, 1 unknown id dropped.
        assert conclusion.execution_trace["citations_proposed"] == 3
        assert conclusion.execution_trace["citations_dropped"] == 1

    @pytest.mark.asyncio
    async def test_fanout_runs_analysts_and_synthesizer(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "1")
        analyst_reply = json.dumps(
            {
                "assessment": "unusual",
                "notable_evidence_ids": [],
                "deviations_vs_baseline": ["after-hours"],
            }
        )
        graphs = install_scripted_llm(
            monkeypatch,
            {
                "analyst": analyst_reply,
                "synthesizer": synthesizer_reply("Cross-stream anomaly.", 0.7, []),
            },
        )
        findings = [
            {
                "finding_id": "f-fanout-1",
                "finding_type": "anomaly",
                "entity_identifier": "HOST-198.51.100.23",
                "confidence_score": 0.7,
                "severity": "medium",
                "reasoning_narrative": "baseline deviation",
                "detected_at": "2026-07-18T02:00:00+00:00",
            }
        ]
        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client(findings)
        )
        conclusion = await engine.reason(
            "Compare HOST-198.51.100.23 across the service, tls, and database streams"
        )

        assert conclusion.execution_trace["plan"] == "FANOUT"
        analyst_agents = [name for name in graphs if "analyst" in name]
        assert len(analyst_agents) == 3
        assert conclusion.execution_trace["llm_calls"] == 4
        analysts = conclusion.execution_trace["analysts"]
        assert all(a["status"] == "ok" for a in analysts)
        # Per-agent reasoning must reach the trace so the UI can show it.
        assert all(a["assessment"] == "unusual" for a in analysts)
        assert all(a["deviations"] == ["after-hours"] for a in analysts)

    @pytest.mark.asyncio
    async def test_analyst_failure_degrades_that_scope_only(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "1")
        install_scripted_llm(
            monkeypatch,
            {
                "analyst": "NOT JSON AT ALL",
                "synthesizer": synthesizer_reply("Still answered.", 0.6, []),
            },
        )
        findings = [
            {
                "finding_id": "f-analyst-failure-1",
                "finding_type": "anomaly",
                "entity_identifier": "HOST-198.51.100.23",
                "confidence_score": 0.7,
                "severity": "medium",
                "reasoning_narrative": "baseline deviation",
                "detected_at": "2026-07-18T02:00:00+00:00",
            }
        ]
        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client(findings)
        )
        conclusion = await engine.reason(
            "Compare HOST-198.51.100.23 across the service and database streams"
        )
        assert conclusion.answer == "Still answered."
        assert all(
            a["status"] == "degraded" for a in conclusion.execution_trace["analysts"]
        )
        # finding 3: a top-level marker so the UI can warn without gating on
        # the plan field or adding a Conclusion field.
        assert conclusion.execution_trace["degraded_scopes"] == len(
            conclusion.execution_trace["analysts"]
        )

    @pytest.mark.asyncio
    async def test_llm_disabled_composes_grounded_fallback(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")
        findings = [
            {
                "finding_id": "f-1",
                "finding_type": "anomaly",
                "entity_identifier": "HOST-198.51.100.23",
                "confidence_score": 0.99,
                "severity": "critical",
                "reasoning_narrative": "Unauthenticated MongoDB exposed on port 27017.",
                "detected_at": "2026-07-18T02:01:32+00:00",
            }
        ]
        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client(findings)
        )
        conclusion = await engine.reason("What happened with HOST-198.51.100.23?")

        assert conclusion.degraded is True
        assert conclusion.execution_trace["plan"] == "FALLBACK"
        assert conclusion.execution_trace["llm_calls"] == 0
        assert "Unauthenticated MongoDB" in conclusion.answer
        assert {e.id for e in conclusion.supporting_evidence} == {"f-1"}
        assert conclusion.confidence_score == pytest.approx(0.6 * 0.99, abs=1e-3)

    @pytest.mark.asyncio
    async def test_synthesis_failure_falls_back_never_raises(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "0")
        install_scripted_llm(monkeypatch, {"synthesizer": "garbage {not json"})
        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client()
        )
        conclusion = await engine.reason("What happened with HOST-198.51.100.23?")
        assert conclusion.degraded is True
        assert conclusion.execution_trace["plan"] == "FALLBACK"
        assert "degraded_reason" in conclusion.execution_trace

    @pytest.mark.asyncio
    async def test_no_entity_falls_back_to_recent_scan(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")
        valkey = FakeValkeyClient()
        await valkey.write(
            "domain:cyber:entity:HOST-198.51.100.10",
            {"entity_id": "HOST-198.51.100.10", "last_seen_at": "2026-07-18T01:00:00+00:00"},
        )
        await valkey.write(
            "domain:cyber:entity:HOST-198.51.100.20",
            {"entity_id": "HOST-198.51.100.20", "last_seen_at": "2026-07-18T02:00:00+00:00"},
        )
        engine = ReasoningEngine(
            CYBER_PROFILE, valkey, "http://mon", http_client=_findings_client()
        )
        conclusion = await engine.reason("Has any host newly exposed a service recently?")
        assert conclusion.execution_trace["extraction_method"] == "recent_scan"
        # ranked by last_seen_at, newest first
        assert conclusion.entity_identifiers[0] == "HOST-198.51.100.20"

    @pytest.mark.asyncio
    async def test_explicit_entity_id_skips_extraction(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")
        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client()
        )
        conclusion = await engine.reason(
            "why was the exposure flagged?", entity_id="HOST-198.51.100.23"
        )
        assert conclusion.execution_trace["extraction_method"] == "explicit"
        assert conclusion.entity_identifiers == ["HOST-198.51.100.23"]

    @pytest.mark.asyncio
    async def test_progress_callback_reports_bounded_public_stages(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")
        events = []

        async def capture(event):
            events.append(event)

        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client()
        )
        await engine.reason(
            "What happened with HOST-198.51.100.23?",
            progress=capture,
            request_id="request-1",
        )

        assert {event.stage for event in events} == {
            "frame",
            "plan",
            "gather",
            "analyze",
            "synthesize",
            "verify",
        }
        assert all(event.request_id == "request-1" for event in events)
        assert all(event.summary and "prompt" not in event.details for event in events)

    @pytest.mark.asyncio
    async def test_empty_registry_short_circuits_before_any_llm_call(self, monkeypatch):
        """A typo'd entity that matches no findings/events/context must never
        reach the LLM — it should fall back immediately (finding 4)."""
        monkeypatch.delenv("DEEPSENSE_REASONING_LLM_DISABLED", raising=False)
        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client()
        )
        conclusion = await engine.reason(
            "What happened with HOST-203.0.113.99?", entity_id="HOST-203.0.113.99"
        )
        assert conclusion.degraded is True
        assert conclusion.execution_trace["plan"] == "FALLBACK"
        assert conclusion.execution_trace["llm_calls"] == 0
        assert conclusion.execution_trace["degraded_reason"] == "no_evidence"

    @pytest.mark.asyncio
    async def test_unsupported_claim_clamps_confidence_at_harness_level(self, monkeypatch):
        """T13 (finding: claims audit): audit_claims itself never clamps
        (pinned in test_reasoning_synthesize.py) — this pins the caller,
        ReasoningEngine.reason, which DOES apply the confidence cap
        (harness.py:868-871) whenever the answer's own prose mentions an
        entity id absent from frame.entities/registry/timeline. Previously
        untested at this level (DEMO_TASKLIST.md T13 gap)."""
        findings = [
            {
                "finding_id": "f-real-1",
                "finding_type": "anomaly",
                "entity_identifier": "HOST-198.51.100.23",
                "confidence_score": 0.95,
                "severity": "high",
                "reasoning_narrative": "after-hours access",
                "detected_at": "2026-07-18T02:00:02+00:00",
            }
        ]
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    # Mentions an entity id (HOST-203.0.113.99) that never
                    # appeared in the frame, evidence, or timeline.
                    "HOST-198.51.100.23 acted together with HOST-203.0.113.99.",
                    0.95,
                    [{"type": "finding", "id": "f-real-1", "description": "real"}],
                )
            },
        )
        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client(findings)
        )
        conclusion = await engine.reason("What happened with HOST-198.51.100.23?")

        assert conclusion.execution_trace["unsupported_claims"] == ["HOST-203.0.113.99"]
        assert conclusion.confidence_score <= 0.6

    @pytest.mark.asyncio
    async def test_model_and_effort_reach_agent_creation_and_reset_after(self, monkeypatch):
        """The operator-selected model/effort (spec: reasoning demo config
        bar) must reach create_deepsense_agent for every LLM call in the run,
        and must not leak into a subsequent run that doesn't set them."""
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "0")
        captured: list[dict] = []
        findings = [
            {
                "finding_id": "f-real-1",
                "finding_type": "anomaly",
                "entity_identifier": "HOST-198.51.100.23",
                "confidence_score": 0.8,
                "severity": "high",
                "reasoning_narrative": "after-hours access",
                "detected_at": "2026-07-18T02:00:02+00:00",
                "trigger_event_id": "e-real-1",
            }
        ]

        def _factory(agent_name, tools=None, system_prompt=None, model_override=None,
                     temperature=None, thinking=None, effort=None, **kwargs):
            captured.append({"model_override": model_override, "effort": effort})
            from tests.reasoning_helpers import ScriptedGraph

            return ScriptedGraph(
                synthesizer_reply(
                    "Something happened.",
                    0.9,
                    [{"type": "finding", "id": "f-real-1", "description": "real"}],
                )
            )

        monkeypatch.setattr("src.agents.base.agent.create_deepsense_agent", _factory)

        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client(findings)
        )
        await engine.reason(
            "What happened with HOST-198.51.100.23?",
            entity_id="HOST-198.51.100.23",
            model="claude-fable-5",
            effort="high",
        )
        assert captured
        assert all(c == {"model_override": "claude-fable-5", "effort": "high"} for c in captured)

        captured.clear()
        await engine.reason(
            "What happened with HOST-198.51.100.23?", entity_id="HOST-198.51.100.23"
        )
        assert captured
        assert all(c == {"model_override": None, "effort": None} for c in captured)


class TestContradictionDetection:
    """Finding 8: a new conclusion sharing an entity with a prior working
    conclusion, but diverging sharply in severity, is deterministically
    flagged — never silently overridden."""

    @pytest.mark.asyncio
    async def test_stamps_tension_with_diverging_prior_severity(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "0")
        valkey = FakeValkeyClient()
        await valkey.write(
            CYBER_PROFILE.conclusion_key("prior-1"),
            {
                "conclusion_id": "prior-1",
                "entity_identifiers": ["HOST-198.51.100.23"],
                "severity_label": "informational",
                "created_at": "2026-07-17T00:00:00+00:00",
                "answer": "Nothing notable.",
                "confidence_score": 0.5,
            },
        )
        findings = [
            {
                "finding_id": "f-1",
                "finding_type": "anomaly",
                "entity_identifier": "HOST-198.51.100.23",
                "confidence_score": 0.9,
                "severity": "critical",
                "reasoning_narrative": "critical anomaly",
                "detected_at": "2026-07-18T02:00:00+00:00",
            }
        ]
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Critical escalation detected.",
                    0.9,
                    [{"type": "finding", "id": "f-1", "description": "real"}],
                ),
            },
        )
        engine = ReasoningEngine(
            CYBER_PROFILE, valkey, "http://mon", http_client=_findings_client(findings)
        )
        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.23?", entity_id="HOST-198.51.100.23"
        )
        assert conclusion.severity_label == "critical"
        assert conclusion.tension_with == ["prior-1"]

    @pytest.mark.asyncio
    async def test_already_superseded_prior_is_not_flagged(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "0")
        valkey = FakeValkeyClient()
        await valkey.write(
            CYBER_PROFILE.conclusion_key("prior-1"),
            {
                "conclusion_id": "prior-1",
                "entity_identifiers": ["HOST-198.51.100.23"],
                "severity_label": "informational",
                "created_at": "2026-07-17T00:00:00+00:00",
                "answer": "Nothing notable.",
                "confidence_score": 0.5,
                "revised_by": "some-other-conclusion",
            },
        )
        findings = [
            {
                "finding_id": "f-1",
                "finding_type": "anomaly",
                "entity_identifier": "HOST-198.51.100.23",
                "confidence_score": 0.9,
                "severity": "critical",
                "reasoning_narrative": "critical anomaly",
                "detected_at": "2026-07-18T02:00:00+00:00",
            }
        ]
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Critical escalation detected.",
                    0.9,
                    [{"type": "finding", "id": "f-1", "description": "real"}],
                ),
            },
        )
        engine = ReasoningEngine(
            CYBER_PROFILE, valkey, "http://mon", http_client=_findings_client(findings)
        )
        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.23?", entity_id="HOST-198.51.100.23"
        )
        assert conclusion.tension_with == []


class TestEvidenceSeeking:
    """Finding 9: a named entity that yields nothing on the first pass gets
    one deterministic expansion round with the entity filter dropped —
    *provided* the entity is recognized elsewhere (core/baseline/domain-
    context doc). This gate (T6/P2) is what keeps a genuinely unknown/typo'd
    entity from getting the same unfiltered fetch_findings(None), which would
    otherwise hand it unrelated evidence instead of the empty-registry
    fallback (see TestEngine.test_empty_registry_short_circuits_before_any_llm_call)."""

    @pytest.mark.asyncio
    async def test_expands_search_when_named_entity_yields_nothing(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.params.get("entity_identifier"):
                return httpx.Response(200, json={"findings": [], "total": 0})
            return httpx.Response(
                200,
                json={
                    "findings": [
                        {
                            "finding_id": "f-global-1",
                            "finding_type": "anomaly",
                            "entity_identifier": "SOMEONE-ELSE",
                            "confidence_score": 0.7,
                            "severity": "medium",
                            "reasoning_narrative": "unrelated but registered",
                            "detected_at": "2026-07-18T02:00:00+00:00",
                        }
                    ],
                    "total": 1,
                },
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        valkey = FakeValkeyClient()
        # HOST-198.51.100.23 is a recognized entity (has a core-entity doc) —
        # just thin on findings — so expansion is expected to fire.
        await valkey.write("entity:HOST-198.51.100.23", {"entity_id": "HOST-198.51.100.23"})
        engine = ReasoningEngine(CYBER_PROFILE, valkey, "http://mon", http_client=client)
        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.23?", entity_id="HOST-198.51.100.23"
        )
        assert conclusion.execution_trace["gather_rounds"] == 2
        assert conclusion.execution_trace["expansion_reason"] == "thin_evidence"
        assert "f-global-1" in {e.id for e in conclusion.supporting_evidence}

    @pytest.mark.asyncio
    async def test_no_expansion_for_unrecognized_entity(self, monkeypatch):
        """T6/P2: an entity with no core/baseline/domain-context doc anywhere
        (i.e. not just thin on findings, but genuinely unknown) must not
        trigger the unfiltered fetch_findings(None) expansion — otherwise a
        typo'd entity gets handed unrelated evidence pulled from the whole
        store instead of hitting the empty-registry short-circuit."""
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")
        calls: list[dict] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(dict(request.url.params))
            if request.url.params.get("entity_identifier"):
                return httpx.Response(200, json={"findings": [], "total": 0})
            return httpx.Response(
                200,
                json={
                    "findings": [
                        {
                            "finding_id": "f-global-1",
                            "finding_type": "anomaly",
                            "entity_identifier": "SOMEONE-ELSE",
                            "confidence_score": 0.7,
                            "severity": "medium",
                            "reasoning_narrative": "unrelated but registered",
                            "detected_at": "2026-07-18T02:00:00+00:00",
                        }
                    ],
                    "total": 1,
                },
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=client
        )
        conclusion = await engine.reason(
            "What happened with HOST-203.0.113.98?", entity_id="HOST-203.0.113.98"
        )
        assert conclusion.execution_trace["gather_rounds"] == 1
        assert conclusion.execution_trace.get("expansion_reason") is None
        assert "f-global-1" not in {e.id for e in conclusion.supporting_evidence}
        # only the entity-scoped fetch ran — never the unfiltered global one
        assert all(c.get("entity_identifier") for c in calls)

    @pytest.mark.asyncio
    async def test_no_expansion_when_evidence_is_already_sufficient(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")
        calls: list[dict] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(dict(request.url.params))
            return httpx.Response(
                200,
                json={
                    "findings": [
                        {
                            "finding_id": f"f-{i}",
                            "finding_type": "anomaly",
                            "entity_identifier": "HOST-198.51.100.23",
                            "confidence_score": 0.7,
                            "severity": "medium",
                            "reasoning_narrative": f"finding {i}",
                            "detected_at": "2026-07-18T02:00:00+00:00",
                        }
                        for i in range(3)
                    ],
                    "total": 3,
                },
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        engine = ReasoningEngine(CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=client)
        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.23?", entity_id="HOST-198.51.100.23"
        )
        assert conclusion.execution_trace["gather_rounds"] == 1
        assert len(calls) == 1
