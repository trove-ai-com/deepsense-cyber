"""Unit tests for the feedback loop (spec011): FeedbackDirective application,
post-hoc refine() re-entry, mid-run inbox steering, and the bounded
self-critique. The state-reset guarantee — a correction can never leave
since-corrected evidence citable — is the correctness-critical bit here."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import httpx
import pytest

from cyber_exposure.reasoning.critique import critique_conclusion
from cyber_exposure.reasoning.harness import CheckpointProceed, ReasoningEngine, RunState
from cyber_exposure.reasoning.models import FeedbackDirective
from cyber_exposure.reasoning.profiles import CYBER_PROFILE
from tests._fakes import FakeValkeyClient
from tests.reasoning_helpers import install_scripted_llm, synthesizer_reply


def _finding(finding_id: str, entity: str, narrative: str = "unauthenticated database exposed"):
    return {
        "finding_id": finding_id,
        "finding_type": "anomaly",
        "entity_identifier": entity,
        "confidence_score": 0.8,
        "severity": "high",
        "reasoning_narrative": narrative,
        "detected_at": "2026-07-18T02:00:02+00:00",
    }


def _per_entity_findings_client(by_entity: dict[str, list[dict]]) -> httpx.AsyncClient:
    """GET /findings filtered by entity_identifier; GET /findings/{id} by id."""
    all_findings = [f for findings in by_entity.values() for f in findings]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.startswith("/findings/"):
            finding_id = path.rsplit("/", 1)[-1]
            for f in all_findings:
                if f["finding_id"] == finding_id:
                    return httpx.Response(200, json=f)
            return httpx.Response(404, json={"detail": "not found"})
        entity = request.url.params.get("entity_identifier")
        findings = by_entity.get(entity, []) if entity else all_findings
        return httpx.Response(200, json={"findings": findings, "total": len(findings)})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.fixture(autouse=True)
def _simple_llm_env(monkeypatch):
    monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "0")
    monkeypatch.setenv("DEEPSENSE_REASONING_LLM_EXTRACTION", "0")
    monkeypatch.delenv("DEEPSENSE_REASONING_LLM_DISABLED", raising=False)
    monkeypatch.delenv("DEEPSENSE_REASONING_SELF_CRITIQUE", raising=False)


class TestPostHocRefine:
    @pytest.mark.asyncio
    async def test_wrong_entity_refine_rebuilds_registry_and_supersedes(self, monkeypatch):
        """Frame-targeted correction: the re-run must gather for the corrected
        entity, the OLD entity's evidence must no longer be citable (fresh
        registry), and the new conclusion supersedes the prior one."""
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Grounded answer.",
                    0.8,
                    # Proposes BOTH entities' finding ids every time — Verify
                    # must drop whichever is not in the current registry.
                    [
                        {"type": "finding", "id": "f-A", "description": "a"},
                        {"type": "finding", "id": "f-B", "description": "b"},
                    ],
                )
            },
        )
        client = _per_entity_findings_client(
            {
                "HOST-198.51.100.10": [_finding("f-A", "HOST-198.51.100.10")],
                "HOST-198.51.100.20": [_finding("f-B", "HOST-198.51.100.20")],
            }
        )
        engine = ReasoningEngine(CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=client)

        run_state: dict[str, RunState] = {}
        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.10?",
            entity_id="HOST-198.51.100.10",
            request_id="run-1",
            run_state=run_state,
        )
        assert {e.id for e in conclusion.supporting_evidence} == {"f-A"}

        state = run_state["run-1"]
        state.conclusion.conclusion_id = "prior-conclusion-1"  # simulate persistence
        events = []

        async def capture(event):
            events.append(event)

        directive = FeedbackDirective(
            source="human",
            target_stage="frame",
            reason="Wrong host — I meant HOST-198.51.100.20",
            set_entities=["HOST-198.51.100.20"],
        )
        revised = await engine.refine(state, directive, progress=capture)

        assert revised.entity_identifiers == ["HOST-198.51.100.20"]
        # Anti-hallucination survives the correction: the old entity's
        # evidence is gone from the fresh registry, so f-A was dropped.
        assert {e.id for e in revised.supporting_evidence} == {"f-B"}
        assert "prior-conclusion-1" in revised.revises_conclusion_ids
        trace = revised.execution_trace
        assert trace["refine_rounds"] == 1
        assert trace["directives"][0]["target_stage"] == "frame"
        assert trace["directives"][0]["source"] == "human"
        assert trace["extraction_method"] == "human"
        # Refine-round events are stamped with their round for UI grouping.
        assert events and all(e.details.get("round") == 2 for e in events)
        router = [e for e in events if e.agent == "feedback-router"]
        assert router and router[0].details["refine_source"] == "human"

    @pytest.mark.asyncio
    async def test_synthesize_refine_threads_guidance_and_reruns_one_llm_call(self, monkeypatch):
        from tests.reasoning_helpers import ScriptedGraph

        synth_graph = ScriptedGraph(
            synthesizer_reply(
                "Answer.", 0.8, [{"type": "finding", "id": "f-A", "description": "a"}]
            )
        )
        install_scripted_llm(monkeypatch, {}, graphs={"synthesizer": synth_graph})
        client = _per_entity_findings_client(
            {"HOST-198.51.100.10": [_finding("f-A", "HOST-198.51.100.10")]}
        )
        engine = ReasoningEngine(CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=client)
        run_state: dict[str, RunState] = {}
        await engine.reason(
            "What happened with HOST-198.51.100.10?",
            entity_id="HOST-198.51.100.10",
            request_id="run-1",
            run_state=run_state,
        )
        state = run_state["run-1"]
        gather_rounds_before = state.gather_rounds

        revised = await engine.refine(
            state,
            FeedbackDirective(
                source="human",
                target_stage="synthesize",
                reason="You're over-weighting the database stream",
                guidance="Weigh the database anomaly less; it was a sanctioned staging endpoint.",
            ),
        )

        trace = revised.execution_trace
        assert trace["refine_rounds"] == 1
        assert trace["llm_calls"] == 2  # one per synthesize round, no re-gather
        assert state.gather_rounds == gather_rounds_before
        prompts = [str(call["messages"][-1].content) for call in synth_graph.invocations]
        assert len(prompts) == 2
        assert "sanctioned staging" in prompts[-1]
        assert "sanctioned staging" not in prompts[0]

    @pytest.mark.asyncio
    async def test_add_finding_ids_folds_new_evidence_into_gather(self, monkeypatch):
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Answer.",
                    0.8,
                    [{"type": "finding", "id": "f-extra", "description": "new info"}],
                )
            },
        )
        client = _per_entity_findings_client(
            {
                "HOST-198.51.100.10": [_finding("f-A", "HOST-198.51.100.10")],
                "OTHER": [_finding("f-extra", "OTHER", "operator-confirmed context")],
            }
        )
        engine = ReasoningEngine(CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=client)
        run_state: dict[str, RunState] = {}
        await engine.reason(
            "What happened with HOST-198.51.100.10?",
            entity_id="HOST-198.51.100.10",
            request_id="run-1",
            run_state=run_state,
        )
        state = run_state["run-1"]
        revised = await engine.refine(
            state,
            FeedbackDirective(
                source="human",
                target_stage="gather",
                reason="Also consider finding f-extra",
                add_finding_ids=["f-extra"],
            ),
        )
        # The operator-referenced finding became citable evidence.
        assert {e.id for e in revised.supporting_evidence} == {"f-extra"}
        assert revised.execution_trace["directives"][0]["add_finding_ids"] == ["f-extra"]


class TestMidRunSteering:
    @pytest.mark.asyncio
    async def test_inbox_directive_redirects_before_synthesize(self, monkeypatch):
        """A correction queued while the run is in flight is drained at the
        next stage boundary and re-frames the run — the corrected entity is
        what reaches Synthesize."""
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Answer.", 0.8, [{"type": "finding", "id": "f-B", "description": "b"}]
                )
            },
        )
        client = _per_entity_findings_client(
            {
                "HOST-198.51.100.10": [_finding("f-A", "HOST-198.51.100.10")],
                "HOST-198.51.100.20": [_finding("f-B", "HOST-198.51.100.20")],
            }
        )
        engine = ReasoningEngine(CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=client)
        inbox: asyncio.Queue = asyncio.Queue()
        inbox.put_nowait(
            FeedbackDirective(
                source="human",
                target_stage="frame",
                reason="Wrong host — track HOST-198.51.100.20",
                set_entities=["HOST-198.51.100.20"],
            )
        )
        events = []

        async def capture(event):
            events.append(event)

        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.10?",
            entity_id="HOST-198.51.100.10",
            progress=capture,
            request_id="run-1",
            feedback_inbox=inbox,
        )
        assert conclusion.entity_identifiers == ["HOST-198.51.100.20"]
        assert {e.id for e in conclusion.supporting_evidence} == {"f-B"}
        assert conclusion.execution_trace["refine_rounds"] == 1
        # Round 1 framed the original entity; round 2 re-framed the corrected one.
        frame_events = [e for e in events if e.stage == "frame" and e.status == "completed"]
        assert [e.details["entities"] for e in frame_events] == [
            ["HOST-198.51.100.10"],
            ["HOST-198.51.100.20"],
        ]
        assert frame_events[1].details["round"] == 2

    @pytest.mark.asyncio
    async def test_forward_directive_steers_without_rerun(self, monkeypatch):
        """A synthesize-targeted directive arriving before Synthesize ran is
        pure steering: no refine round, guidance still lands in the prompt."""
        graphs = install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Answer.", 0.8, [{"type": "finding", "id": "f-A", "description": "a"}]
                )
            },
        )
        client = _per_entity_findings_client(
            {"HOST-198.51.100.10": [_finding("f-A", "HOST-198.51.100.10")]}
        )
        engine = ReasoningEngine(CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=client)
        inbox: asyncio.Queue = asyncio.Queue()
        inbox.put_nowait(
            FeedbackDirective(
                source="human",
                target_stage="synthesize",
                reason="Context from the operator",
                guidance="The exposure was a pre-authorized staging endpoint.",
            )
        )
        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.10?",
            entity_id="HOST-198.51.100.10",
            request_id="run-1",
            feedback_inbox=inbox,
        )
        trace = conclusion.execution_trace
        assert "refine_rounds" not in trace  # steered, never re-ran
        assert trace["directives"][0]["guidance"] == "The exposure was a pre-authorized staging endpoint."
        assert trace["llm_calls"] == 1
        prompts = [
            str(call["messages"][-1].content)
            for name, graph in graphs.items()
            if "synthesizer" in name
            for call in graph.invocations
        ]
        assert prompts and "pre-authorized staging" in prompts[0]


def _scripted_engine(monkeypatch, entity: str = "HOST-198.51.100.10", finding_id: str = "f-A"):
    graphs = install_scripted_llm(
        monkeypatch,
        {
            "synthesizer": synthesizer_reply(
                "Answer.", 0.8, [{"type": "finding", "id": finding_id, "description": "a"}]
            )
        },
    )
    client = _per_entity_findings_client({entity: [_finding(finding_id, entity)]})
    engine = ReasoningEngine(CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=client)
    return engine, graphs


async def _wait_for(predicate, timeout: float = 5.0) -> None:
    """Poll until predicate() is truthy — for tests that must interact with a
    run mid-flight (e.g. while the checkpoint hold is open)."""
    for _ in range(int(timeout / 0.01)):
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("timed out waiting for condition")


class TestCheckpoint:
    """Interim-finding checkpoint at the gather→synthesize boundary: emitted
    only on steerable (inbox-carrying) runs; the optional review hold is
    INDEFINITE — released only by operator approval or a correction, never by
    a timer."""

    @pytest.mark.asyncio
    async def test_checkpoint_event_between_gather_and_synthesize(self, monkeypatch):
        engine, _ = _scripted_engine(monkeypatch)
        events = []

        async def capture(event):
            events.append(event)

        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.10?",
            entity_id="HOST-198.51.100.10",
            progress=capture,
            request_id="run-1",
            feedback_inbox=asyncio.Queue(),
        )
        reviews = [e for e in events if e.agent == "interim-review"]
        assert [e.status for e in reviews] == ["completed"]
        assert reviews[0].details["checkpoint"] is True
        assert reviews[0].details["entities"] == ["HOST-198.51.100.10"]
        assert reviews[0].details["findings"] == 1
        # It lands after Gather finished and before Synthesize starts — the
        # cheapest moment to correct the run.
        order = [(e.agent, e.status) for e in events]
        assert order.index(("interim-review", "completed")) > order.index(
            ("context-gatherer", "completed")
        )
        assert order.index(("interim-review", "completed")) < order.index(
            ("cyber-reasoning-synthesizer", "started")
        )
        # No hold ran, so the trace carries no checkpoint outcome.
        assert "checkpoint" not in conclusion.execution_trace

    @pytest.mark.asyncio
    async def test_no_checkpoint_event_without_inbox(self, monkeypatch):
        """The parity-pinned no-inbox stream stays untouched: the checkpoint
        is a review affordance and only exists where feedback can arrive."""
        engine, _ = _scripted_engine(monkeypatch)
        events = []

        async def capture(event):
            events.append(event)

        await engine.reason(
            "What happened with HOST-198.51.100.10?",
            entity_id="HOST-198.51.100.10",
            progress=capture,
            request_id="run-1",
        )
        assert not [e for e in events if e.agent == "interim-review"]

    @pytest.mark.asyncio
    async def test_hold_approved_releases_and_records_guidance(self, monkeypatch):
        engine, graphs = _scripted_engine(monkeypatch)
        inbox: asyncio.Queue = asyncio.Queue()
        events = []

        async def capture(event):
            events.append(event)

        task = asyncio.create_task(
            engine.reason(
                "What happened with HOST-198.51.100.10?",
                entity_id="HOST-198.51.100.10",
                progress=capture,
                request_id="run-1",
                feedback_inbox=inbox,
                checkpoint=True,
            )
        )
        await _wait_for(
            lambda: any(
                e.agent == "interim-review" and e.details.get("awaiting") for e in events
            )
        )
        inbox.put_nowait(CheckpointProceed())
        conclusion = await asyncio.wait_for(task, timeout=10.0)

        assert conclusion.execution_trace["checkpoint"] == "approved"
        terminal = [e for e in events if e.agent == "interim-review"][-1]
        assert terminal.status == "completed"
        assert terminal.details["checkpoint_outcome"] == "approved"
        # The approval is real downstream input: it rides the synthesis
        # prompt as operator guidance.
        prompts = [
            str(call["messages"][-1].content)
            for name, graph in graphs.items()
            if "synthesizer" in name
            for call in graph.invocations
        ]
        assert prompts and "approved it" in prompts[0]
        assert "refine_rounds" not in conclusion.execution_trace

    @pytest.mark.asyncio
    async def test_hold_correction_applies_at_the_boundary(self, monkeypatch):
        engine, _ = _scripted_engine(monkeypatch)
        inbox: asyncio.Queue = asyncio.Queue()
        events = []

        async def capture(event):
            events.append(event)

        task = asyncio.create_task(
            engine.reason(
                "What happened with HOST-198.51.100.10?",
                entity_id="HOST-198.51.100.10",
                progress=capture,
                request_id="run-1",
                feedback_inbox=inbox,
                checkpoint=True,
            )
        )
        await _wait_for(
            lambda: any(
                e.agent == "interim-review" and e.details.get("awaiting") for e in events
            )
        )
        inbox.put_nowait(
            FeedbackDirective(
                source="human",
                target_stage="synthesize",
                reason="Context from the operator",
                guidance="The exposure was a pre-authorized staging endpoint.",
            )
        )
        conclusion = await asyncio.wait_for(task, timeout=10.0)

        assert conclusion.execution_trace["checkpoint"] == "correction"
        # A forward (synthesize-target) directive steers rather than re-runs.
        assert "refine_rounds" not in conclusion.execution_trace
        assert conclusion.execution_trace["directives"][0]["guidance"] == (
            "The exposure was a pre-authorized staging endpoint."
        )

    @pytest.mark.asyncio
    async def test_hold_is_indefinite_until_operator_acts(self, monkeypatch):
        """No timer resolves the hold: the run stays parked at the checkpoint
        until a signal arrives — here we let it sit, confirm it has not
        finished, then release it."""
        engine, _ = _scripted_engine(monkeypatch)
        inbox: asyncio.Queue = asyncio.Queue()
        events = []

        async def capture(event):
            events.append(event)

        task = asyncio.create_task(
            engine.reason(
                "What happened with HOST-198.51.100.10?",
                entity_id="HOST-198.51.100.10",
                progress=capture,
                request_id="run-1",
                feedback_inbox=inbox,
                checkpoint=True,
            )
        )
        await _wait_for(
            lambda: any(
                e.agent == "interim-review" and e.details.get("awaiting") for e in events
            )
        )
        # Give it ample time to (wrongly) auto-continue if any timer existed.
        await asyncio.sleep(0.2)
        assert not task.done()
        assert not any(e.agent == "cyber-reasoning-synthesizer" for e in events)

        inbox.put_nowait(CheckpointProceed())
        conclusion = await asyncio.wait_for(task, timeout=10.0)
        assert conclusion.execution_trace["checkpoint"] == "approved"


class TestSelfCritique:
    def _window_events(self):
        now = datetime.now(tz=timezone.utc).isoformat()
        return {
            "e-a": {
                "event_id": "e-a",
                "entity_identifier": "HOST-198.51.100.10",
                "event_type": "auth_missing",
                "source_id": "db-probe-01",
                "source_domain": "database",
                "timestamp": now,
            },
            "e-b": {
                "event_id": "e-b",
                "entity_identifier": "HOST-198.51.100.77",
                "event_type": "auth_missing",
                "source_id": "db-probe-02",
                "source_domain": "database",
                "timestamp": now,
            },
        }

    def _correlated_findings_client(self):
        correlated = {
            **_finding("f-corr", "HOST-198.51.100.10", "correlated exposure across hosts"),
            "source_event_ids": ["e-a", "e-b"],
        }
        return _per_entity_findings_client(
            {
                "HOST-198.51.100.10": [correlated],
                "HOST-198.51.100.77": [_finding("f-77", "HOST-198.51.100.77")],
            }
        )

    @pytest.mark.asyncio
    async def test_fires_once_on_unscoped_linked_entity_then_converges(self, monkeypatch):
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Answer.", 0.8, [{"type": "finding", "id": "f-corr", "description": "x"}]
                )
            },
        )
        valkey = FakeValkeyClient()
        await valkey.write(CYBER_PROFILE.window_key(), self._window_events())
        engine = ReasoningEngine(
            CYBER_PROFILE, valkey, "http://mon", http_client=self._correlated_findings_client()
        )
        events = []

        async def capture(event):
            events.append(event)

        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.10?",
            entity_id="HOST-198.51.100.10",
            progress=capture,
            request_id="run-1",
            self_critique=True,
        )
        trace = conclusion.execution_trace
        assert trace["refine_rounds"] == 1
        directive = trace["directives"][0]
        assert directive["source"] == "self_critique"
        assert directive["target_stage"] == "frame"
        assert "HOST-198.51.100.77" in directive["set_entities"]
        # Round 2 gathered the linked identity as a real scope.
        assert "entity:HOST-198.51.100.77" in trace["scopes"]
        assert conclusion.entity_identifiers == ["HOST-198.51.100.10", "HOST-198.51.100.77"]
        router = [e for e in events if e.agent == "feedback-router"]
        assert len(router) == 1
        assert router[0].details["refine_source"] == "self_critique"

    @pytest.mark.asyncio
    async def test_never_fires_on_degraded_answer(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")
        valkey = FakeValkeyClient()
        await valkey.write(CYBER_PROFILE.window_key(), self._window_events())
        engine = ReasoningEngine(
            CYBER_PROFILE, valkey, "http://mon", http_client=self._correlated_findings_client()
        )
        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.10?",
            entity_id="HOST-198.51.100.10",
            self_critique=True,
        )
        assert conclusion.degraded is True
        assert "refine_rounds" not in conclusion.execution_trace
        assert "directives" not in conclusion.execution_trace

    @pytest.mark.asyncio
    async def test_off_by_default(self, monkeypatch):
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Answer.", 0.8, [{"type": "finding", "id": "f-corr", "description": "x"}]
                )
            },
        )
        valkey = FakeValkeyClient()
        await valkey.write(CYBER_PROFILE.window_key(), self._window_events())
        engine = ReasoningEngine(
            CYBER_PROFILE, valkey, "http://mon", http_client=self._correlated_findings_client()
        )
        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.10?", entity_id="HOST-198.51.100.10"
        )
        assert "refine_rounds" not in conclusion.execution_trace

    def test_critique_returns_none_when_all_linked_entities_scoped(self):
        state = RunState(request_id="r", question="q")
        assert critique_conclusion(state, CYBER_PROFILE) is None
