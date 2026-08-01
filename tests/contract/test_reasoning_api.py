"""Contract tests for the reasoning agent API (create_reasoning_app).

House pattern (tests/contract/test_monitoring_api.py): the app is driven
in-process via httpx.ASGITransport without running the lifespan; dependencies
are wired directly (here: app.state) with fakes.
"""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest
import pytest_asyncio

from cyber_exposure.reasoning.api import create_reasoning_app
from cyber_exposure.reasoning.harness import ReasoningEngine
from cyber_exposure.reasoning.profiles import CYBER_PROFILE
from cyber_exposure.simulation import core_sim_api
from cyber_exposure.simulation.scenario import build_scenario, load_scenario
from cyber_exposure.simulation.seeder import ScenarioSeeder
from tests._fakes import FakeValkeyClient
from tests.reasoning_helpers import (
    core_sim_asgi_client,
    install_scripted_llm,
    seed_into_fakes,
    synthesizer_reply,
)

CYBER_FIXTURE = "tests/fixtures/scenarios/cyber_exposure_v1.json"


def _findings_transport() -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "findings": [
                    {
                        "finding_id": "f-1",
                        "finding_type": "anomaly",
                        "entity_identifier": "HOST-198.51.100.23",
                        "confidence_score": 0.9,
                        "severity": "critical",
                        "reasoning_narrative": "Unauthenticated MongoDB readable on port 27017.",
                        "detected_at": "2026-07-18T02:01:32+00:00",
                        "trigger_event_id": "e-1",
                    }
                ]
            },
        )

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest_asyncio.fixture
async def client(monkeypatch):
    # Deterministic reasoning: no LLM, grounded fallback composer.
    monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")

    app = create_reasoning_app(CYBER_PROFILE)
    valkey = FakeValkeyClient()
    await valkey.write(
        "domain:cyber:entity:HOST-198.51.100.23",
        {
            "entity_id": "HOST-198.51.100.23",
            "last_seen_at": "2026-07-18T02:00:45+00:00",
            "latest_narration": "MongoDB 4.4.6 answered listDatabases without credentials.",
        },
    )
    await valkey.write("entity:HOST-198.51.100.23", {"confirmed_findings_count": 0})
    await valkey.write(
        "domain:cyber:conclusion:c-1",
        {
            "conclusion_id": "c-1",
            "answer": "watch conclusion",
            "signature": "abc",
            "created_at": "2026-07-18T02:15:02+00:00",
        },
    )
    await valkey.write(
        "domain:cyber:reasoning:watermark", {"timestamp": "2026-07-18T02:15:00+00:00"}
    )

    app.state.valkey = valkey
    app.state.engine = ReasoningEngine(
        CYBER_PROFILE, valkey, "http://mon", http_client=_findings_transport()
    )
    app.state.watch = None
    app.state.watch_task = None

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://reasoning") as c:
        yield c


class TestReasonEndpoint:
    @pytest.mark.asyncio
    async def test_contract_shape(self, client):
        resp = await client.post(
            "/reason",
            json={"question": "What happened with HOST-198.51.100.23 last night?"},
        )
        assert resp.status_code == 200
        body = resp.json()
        # spec001 US3 contract keys
        assert set(body) >= {"answer", "confidence_score", "supporting_evidence"}
        assert 0.0 <= body["confidence_score"] <= 1.0
        assert body["supporting_evidence"], "must cite evidence"
        for item in body["supporting_evidence"]:
            assert set(item) == {"type", "id", "description"}
        # additive fields
        assert body["entity_identifiers"] == ["HOST-198.51.100.23"]
        assert body["degraded"] is True  # LLM disabled in this fixture
        assert body["execution_trace"]["plan"] == "FALLBACK"

    @pytest.mark.asyncio
    async def test_evidence_ids_resolve_to_findings(self, client):
        resp = await client.post(
            "/reason", json={"question": "How serious is HOST-198.51.100.23?"}
        )
        cited = {e["id"] for e in resp.json()["supporting_evidence"]}
        assert cited <= {"f-1", "e-1"}

    @pytest.mark.asyncio
    async def test_explicit_entity_id_param(self, client):
        resp = await client.post(
            "/reason",
            json={"question": "why was the exposure flagged?", "entity_id": "HOST-198.51.100.23"},
        )
        assert resp.json()["execution_trace"]["extraction_method"] == "explicit"

    @pytest.mark.asyncio
    async def test_empty_question_is_422(self, client):
        resp = await client.post("/reason", json={"question": "   "})
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_model_and_effort_are_accepted_and_forwarded(self, client, monkeypatch):
        captured = {}
        real_reason = ReasoningEngine.reason

        async def spy_reason(self, *args, **kwargs):
            captured["model"] = kwargs.get("model")
            captured["effort"] = kwargs.get("effort")
            return await real_reason(self, *args, **kwargs)

        monkeypatch.setattr(ReasoningEngine, "reason", spy_reason)

        resp = await client.post(
            "/reason",
            json={
                "question": "What happened with HOST-198.51.100.23?",
                "model": "claude-fable-5",
                "effort": "high",
            },
        )

        assert resp.status_code == 200
        assert captured == {"model": "claude-fable-5", "effort": "high"}

    @pytest.mark.asyncio
    async def test_no_model_or_effort_is_back_compatible(self, client, monkeypatch):
        captured = {}
        real_reason = ReasoningEngine.reason

        async def spy_reason(self, *args, **kwargs):
            captured["model"] = kwargs.get("model")
            captured["effort"] = kwargs.get("effort")
            return await real_reason(self, *args, **kwargs)

        monkeypatch.setattr(ReasoningEngine, "reason", spy_reason)

        resp = await client.post(
            "/reason", json={"question": "What happened with HOST-198.51.100.23?"}
        )

        assert resp.status_code == 200
        assert captured == {"model": None, "effort": None}

    @pytest.mark.asyncio
    async def test_stream_exposes_safe_stage_progress_then_result(self, client):
        resp = await client.post(
            "/reason/stream",
            json={"question": "What happened with HOST-198.51.100.23 last night?"},
        )
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("application/x-ndjson")

        records = [json.loads(line) for line in resp.text.splitlines() if line]
        progress = [record["event"] for record in records if record["type"] == "progress"]
        assert records[-1]["type"] == "result"
        assert {event["stage"] for event in progress} == {
            "frame",
            "plan",
            "gather",
            "analyze",
            "synthesize",
            "verify",
        }
        assert all(event["summary"] for event in progress)
        assert all("prompt" not in event["details"] for event in progress)
        assert records[-1]["result"]["execution_trace"]["request_id"]

    @pytest.mark.asyncio
    async def test_empty_stream_question_is_422(self, client):
        resp = await client.post("/reason/stream", json={"question": "   "})
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_stream_forwards_model_and_effort(self, client, monkeypatch):
        captured = {}
        real_reason = ReasoningEngine.reason

        async def spy_reason(self, *args, **kwargs):
            captured["model"] = kwargs.get("model")
            captured["effort"] = kwargs.get("effort")
            return await real_reason(self, *args, **kwargs)

        monkeypatch.setattr(ReasoningEngine, "reason", spy_reason)

        resp = await client.post(
            "/reason/stream",
            json={
                "question": "What happened with HOST-198.51.100.23 last night?",
                "model": "claude-haiku-4-5",
                "effort": "low",
            },
        )
        assert resp.status_code == 200
        assert captured == {"model": "claude-haiku-4-5", "effort": "low"}

    @pytest.mark.asyncio
    async def test_engine_exception_returns_degraded_not_500(self, client, monkeypatch):
        """finding 5/integration-day insurance: an unhandled engine crash must
        surface as a degraded 200 answer, never a raw 500 mid-demo."""

        async def boom(*args, **kwargs):
            raise RuntimeError("engine exploded")

        monkeypatch.setattr(ReasoningEngine, "reason", boom)

        resp = await client.post(
            "/reason", json={"question": "What happened with HOST-198.51.100.23?"}
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["degraded"] is True
        assert body["confidence_score"] == 0.0
        assert body["execution_trace"]["degraded_reason"] == "engine_exception"

    @pytest.mark.asyncio
    async def test_engine_exception_stream_returns_error_not_crash(self, client, monkeypatch):
        """Stream counterpart: same crash must reach the client as a safe
        NDJSON error record instead of tearing down the connection."""

        async def boom(*args, **kwargs):
            raise RuntimeError("engine exploded")

        monkeypatch.setattr(ReasoningEngine, "reason", boom)

        resp = await client.post(
            "/reason/stream", json={"question": "What happened with HOST-198.51.100.23?"}
        )
        assert resp.status_code == 200
        records = [json.loads(line) for line in resp.text.splitlines() if line]
        assert records[-1]["type"] == "error"
        assert "RuntimeError" in records[-1]["error"]

    @pytest.mark.asyncio
    async def test_ping_keeps_stream_alive_during_slow_synthesis(self, monkeypatch):
        """finding 5: between synthesize start/complete the socket must not
        go silent — a ping fills the gap on a slow (e.g. OAuth) backend."""
        import asyncio

        from cyber_exposure.reasoning import api as reasoning_api

        monkeypatch.setattr(reasoning_api, "_STREAM_HEARTBEAT_SECONDS", 0.01)
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")

        app = create_reasoning_app(CYBER_PROFILE)
        valkey = FakeValkeyClient()
        app.state.valkey = valkey
        app.state.engine = ReasoningEngine(
            CYBER_PROFILE, valkey, "http://mon", http_client=_findings_transport()
        )
        app.state.watch = None
        app.state.watch_task = None

        real_reason = app.state.engine.reason

        async def slow_reason(*args, **kwargs):
            await asyncio.sleep(0.05)
            return await real_reason(*args, **kwargs)

        monkeypatch.setattr(app.state.engine, "reason", slow_reason)

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://reasoning") as c:
            resp = await c.post(
                "/reason/stream",
                json={"question": "What happened with HOST-198.51.100.23?"},
            )
        records = [json.loads(line) for line in resp.text.splitlines() if line]
        assert any(record["type"] == "ping" for record in records)
        assert records[-1]["type"] == "result"


class TestNarrativeContract:
    @pytest.mark.asyncio
    async def test_reasoning_narrative_non_empty_on_fallback(self, client):
        """§6.4 auditability: even the deterministic floor explains itself."""
        resp = await client.post(
            "/reason", json={"question": "What happened with HOST-198.51.100.23?"}
        )
        body = resp.json()
        assert body["degraded"] is True
        assert body["reasoning_narrative"].strip()
        # new additive fields are present with safe defaults
        assert body["hypotheses"] == []
        assert body["assessment_changers"] == []


class TestInteractiveMemory:
    @pytest.mark.asyncio
    async def test_llm_disabled_app_does_not_persist(self, client):
        """Degraded interactive answers must not pollute memory."""
        await client.post("/reason", json={"question": "How serious is HOST-198.51.100.23?"})
        listing = (await client.get("/conclusions")).json()
        assert listing["total"] == 1  # only the seeded watch conclusion c-1

    @pytest_asyncio.fixture
    async def memory_client(self, monkeypatch):
        """LLM-enabled app with a scripted synthesizer (house pattern)."""
        monkeypatch.delenv("DEEPSENSE_REASONING_LLM_DISABLED", raising=False)
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_EXTRACTION", "0")
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "0")

        app = create_reasoning_app(CYBER_PROFILE)
        valkey = FakeValkeyClient()
        app.state.valkey = valkey
        app.state.engine = ReasoningEngine(
            CYBER_PROFILE, valkey, "http://mon", http_client=_findings_transport()
        )
        app.state.watch = None
        app.state.watch_task = None

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://reasoning") as c:
            yield c, monkeypatch

    @pytest.mark.asyncio
    async def test_second_question_builds_on_and_revises_first_conclusion(
        self, memory_client
    ):
        client, monkeypatch = memory_client
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Likely intrusion.",
                    0.9,
                    [{"type": "finding", "id": "f-1", "description": "critical"}],
                )
            },
        )
        first = (
            await client.post(
                "/reason",
                json={"question": "What happened with HOST-198.51.100.23 last night?"},
            )
        ).json()
        assert first["conclusion_id"], "confident interactive answer must persist"
        assert first["origin"] == "interactive"
        prior_id = first["conclusion_id"]

        # Second, different question: the scripted synthesizer cites the
        # first conclusion and declares it superseded.
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Assessment revised after the benign explanation surfaced.",
                    0.85,
                    [
                        {"type": "finding", "id": "f-1", "description": "critical"},
                        {"type": "conclusion", "id": prior_id, "description": "prior"},
                    ],
                    revises_conclusion_ids=[prior_id],
                )
            },
        )
        second = (
            await client.post(
                "/reason",
                json={
                    "question": "Given what we know now, has the assessment for HOST-198.51.100.23 changed?"
                },
            )
        ).json()
        assert second["built_on_conclusion_ids"] == [prior_id]
        assert second["revises_conclusion_ids"] == [prior_id]
        assert second["conclusion_id"] and second["conclusion_id"] != prior_id

        listing = (await client.get("/conclusions")).json()
        assert listing["total"] == 2
        by_id = {row["conclusion_id"]: row for row in listing["conclusions"]}
        assert by_id[prior_id]["revised_by"] == second["conclusion_id"]
        assert by_id[second["conclusion_id"]]["origin"] == "interactive"

    @pytest.mark.asyncio
    async def test_persist_failure_still_returns_answer_not_500(self, memory_client):
        """finding 5: persist_conclusion is fail-soft internally, but the
        endpoint must ALSO tolerate a persistence-layer bug directly — a raw
        500 on an otherwise-successful answer would be strictly worse than a
        degraded-memory answer."""
        client, monkeypatch = memory_client
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Likely intrusion.",
                    0.9,
                    [{"type": "finding", "id": "f-1", "description": "critical"}],
                )
            },
        )

        from cyber_exposure.reasoning import api as reasoning_api

        async def broken_persist(*args, **kwargs):
            raise RuntimeError("persistence layer exploded")

        monkeypatch.setattr(reasoning_api, "persist_conclusion", broken_persist)

        resp = await client.post(
            "/reason",
            json={"question": "What happened with HOST-198.51.100.23 last night?"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["answer"] == "Likely intrusion."
        assert body["conclusion_id"] is None  # persistence failed before stamping

    @pytest.mark.asyncio
    async def test_stream_result_carries_conclusion_id(self, memory_client):
        client, monkeypatch = memory_client
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Likely intrusion.",
                    0.9,
                    [{"type": "finding", "id": "f-1", "description": "critical"}],
                )
            },
        )
        resp = await client.post(
            "/reason/stream",
            json={"question": "What happened with HOST-198.51.100.23 last night?"},
        )
        records = [json.loads(line) for line in resp.text.splitlines() if line]
        result = records[-1]["result"]
        assert result["conclusion_id"]
        listing = (await client.get("/conclusions")).json()
        assert listing["total"] == 1

    @pytest.mark.asyncio
    async def test_interactive_memory_env_kill_switch(self, memory_client):
        client, monkeypatch = memory_client
        monkeypatch.setenv("DEEPSENSE_REASONING_INTERACTIVE_MEMORY", "0")
        install_scripted_llm(
            monkeypatch,
            {
                "synthesizer": synthesizer_reply(
                    "Likely intrusion.",
                    0.9,
                    [{"type": "finding", "id": "f-1", "description": "critical"}],
                )
            },
        )
        body = (
            await client.post(
                "/reason", json={"question": "What happened with HOST-198.51.100.23?"}
            )
        ).json()
        assert body["conclusion_id"] is None
        assert (await client.get("/conclusions")).json()["total"] == 0


class TestAuxEndpoints:
    @pytest.mark.asyncio
    async def test_health_and_ready(self, client):
        health = await client.get("/health")
        assert health.json() == {"status": "ok", "profile": "cyber"}
        ready = await client.get("/ready")
        body = ready.json()
        assert body["status"] == "ready"
        assert body["profile"] == "cyber"
        assert body["watch_enabled"] is False
        assert [agent["id"] for agent in body["core_agents"]] == [
            "query-interpreter",
            "reasoning-orchestrator",
            "context-gatherer",
            "exposure-scorer",
            "cve-correlator",
            "scoped-analyst",
            "reasoning-synthesizer",
            "evidence-verifier",
        ]
        # Fan-out capability is surfaced so the UI can warn when a comparative
        # question would silently degrade to SIMPLE on the current backend.
        assert set(body["fanout"]) >= {"capable", "forced", "reason", "max_scopes"}
        assert isinstance(body["fanout"]["capable"], bool)
        assert body["fanout"]["max_scopes"] == 5

    @pytest.mark.asyncio
    async def test_agents_catalog_marks_conditional_and_execution_kind(self, client):
        resp = await client.get("/agents")
        assert resp.status_code == 200
        agents = resp.json()["agents"]
        analyst = next(agent for agent in agents if agent["id"] == "scoped-analyst")
        verifier = next(agent for agent in agents if agent["id"] == "evidence-verifier")
        assert analyst == {
            "id": "scoped-analyst",
            "label": "Scoped Analysts",
            "kind": "llm",
            "responsibility": "Analyze one entity or stream each when fan-out is useful.",
            "conditional": True,
        }
        assert verifier["kind"] == "deterministic"

    @pytest.mark.asyncio
    async def test_conclusions_listing(self, client):
        resp = await client.get("/conclusions")
        body = resp.json()
        assert body["total"] == 1
        assert body["conclusions"][0]["conclusion_id"] == "c-1"
        assert body["watermark"] == "2026-07-18T02:15:00+00:00"

    @pytest.mark.asyncio
    async def test_entity_context_merges_domain_and_core(self, client):
        resp = await client.get("/entities/HOST-198.51.100.23/context")
        assert resp.status_code == 200
        body = resp.json()
        assert body["entity_id"] == "HOST-198.51.100.23"
        assert body["latest_narration"]
        assert body["core"]["confirmed_findings_count"] == 0

    @pytest.mark.asyncio
    async def test_entity_context_404_when_unknown(self, client):
        resp = await client.get("/entities/NOPE-XX-1/context")
        assert resp.status_code == 404


class TestBeliefRevisionE2E:
    """Contract-level e2e: the flagship cyber scenario's named
    ``revision_tick_event_refs`` (FIX1 — MongoDB authentication re-enabled,
    benign remediation counter-evidence) driving the full belief-revision
    chain end to end. Every prior test of this chain (TestInteractiveMemory
    above) scripts a generic prior conclusion id; this one seeds the actual
    demo scenario, fires the real ScenarioSeeder.tick(refs=...) codepath the
    demo UI's "Simulate live activity" button exercises, and asserts every
    hop: tick emits FIX1 -> re-ask cites it -> revises_conclusion_ids/
    built_on_conclusion_ids on the response -> revised_by stamped on the
    superseded record in /conclusions."""

    @pytest.fixture(autouse=True)
    def _clean_core_sim(self):
        core_sim_api._findings.clear()
        yield
        core_sim_api._findings.clear()

    @pytest.mark.asyncio
    async def test_fix_tick_drives_full_revision_chain(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_EXTRACTION", "0")
        monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "0")
        monkeypatch.delenv("DEEPSENSE_REASONING_LLM_DISABLED", raising=False)

        build = build_scenario(load_scenario(CYBER_FIXTURE), run_id="e2e-fix")
        assert build.scenario.revision_tick_event_refs == ["FIX1"]
        core_client = core_sim_asgi_client()
        valkey = await seed_into_fakes(build, core_sim_client=core_client)
        seeder = ScenarioSeeder(valkey, core_sim_url="http://core-sim", http_client=core_client)
        correlation = build.findings_by_ref["G6"]

        app = create_reasoning_app(CYBER_PROFILE)
        app.state.valkey = valkey
        app.state.engine = ReasoningEngine(
            CYBER_PROFILE, valkey, "http://mon", http_client=core_client
        )
        app.state.watch = None
        app.state.watch_task = None

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://reasoning") as client:
            install_scripted_llm(
                monkeypatch,
                {
                    "synthesizer": synthesizer_reply(
                        "HOST-198.51.100.23 newly exposed an unauthenticated MongoDB on "
                        "27017 with readable data — a critical exposure.",
                        0.9,
                        [{"type": "finding", "id": correlation["finding_id"], "description": "flagship correlation"}],
                    )
                },
            )
            first = (
                await client.post(
                    "/reason",
                    json={"question": "What happened with HOST-198.51.100.23 last night, and how serious is it?"},
                )
            ).json()
            assert first["conclusion_id"], "confident interactive answer must persist"
            prior_id = first["conclusion_id"]
            # The cyber-domain deterministic novelties ride the /reason trace.
            assert first["execution_trace"]["exposure"]["grade"] == "F"
            assert "CVE-2023-38408" in {
                m["cve_id"] for m in first["execution_trace"]["cves"]
            }

            # Fire the scenario's named revision tick (FIX1): exactly what the
            # demo UI's "Simulate live activity" button triggers via
            # POST /_sim/tick with refs overridden to revision_tick_event_refs.
            new_ids = await seeder.tick(build, refs=build.scenario.revision_tick_event_refs)
            assert len(new_ids) == 1
            fix_event_id = new_ids[0]

            install_scripted_llm(
                monkeypatch,
                {
                    "synthesizer": synthesizer_reply(
                        "Authentication was re-enabled on 27017 (change ticket CHG-8842) "
                        "and 27017 firewalled; assessment revised to remediated.",
                        0.8,
                        [
                            {"type": "finding", "id": correlation["finding_id"], "description": "flagship correlation"},
                            {"type": "event", "id": fix_event_id, "description": "authentication re-enabled"},
                            {"type": "conclusion", "id": prior_id, "description": "prior"},
                        ],
                        revises_conclusion_ids=[prior_id],
                    )
                },
            )
            second = (
                await client.post(
                    "/reason",
                    json={
                        "question": "Given the new remediation, has the assessment for "
                        "HOST-198.51.100.23 changed?"
                    },
                )
            ).json()

            assert second["built_on_conclusion_ids"] == [prior_id]
            assert second["revises_conclusion_ids"] == [prior_id]
            assert fix_event_id in {e["id"] for e in second["supporting_evidence"]}
            assert second["conclusion_id"] and second["conclusion_id"] != prior_id

            listing = (await client.get("/conclusions")).json()
            by_id = {row["conclusion_id"]: row for row in listing["conclusions"]}
            assert by_id[prior_id]["revised_by"] == second["conclusion_id"]


class TestCheckpointEndpoints:
    """Interim-finding checkpoint: the `checkpoint` request flag holds the
    stream at the gather→synthesize boundary; /reason/proceed releases it."""

    @pytest.mark.asyncio
    async def test_proceed_on_unknown_run_is_404(self, client):
        resp = await client.post("/reason/proceed", json={"request_id": "nope"})
        assert resp.status_code == 404

    @pytest.mark.asyncio
    async def test_stream_emits_interim_finding_without_hold(self, client):
        """A normal stream (no checkpoint flag) still surfaces the interim
        finding as a single completed review event — visible, but not
        holding, and carrying no outcome in the trace."""
        resp = await client.post(
            "/reason/stream",
            json={"question": "What happened with HOST-198.51.100.23?"},
        )
        assert resp.status_code == 200
        records = [json.loads(line) for line in resp.text.splitlines() if line]
        reviews = [
            r["event"]
            for r in records
            if r["type"] == "progress" and r["event"]["agent"] == "interim-review"
        ]
        assert [e["status"] for e in reviews] == ["completed"]
        assert "awaiting" not in reviews[0]["details"]
        assert records[-1]["type"] == "result"
        assert "checkpoint" not in records[-1]["result"]["execution_trace"]

    @pytest.mark.asyncio
    async def test_proceed_releases_a_holding_stream(self, client):
        """Full loop: a checkpoint stream holds INDEFINITELY (no timer);
        /reason/proceed sent while it holds is the only thing that releases
        it, as `approved`."""
        stream_task = asyncio.create_task(
            client.post(
                "/reason/stream",
                json={
                    "question": "What happened with HOST-198.51.100.23?",
                    "checkpoint": True,
                },
            )
        )
        # The fixture yields only the client; reach the app through the ASGI
        # transport to discover the live run's request id mid-flight.
        app = client._transport.app  # type: ignore[union-attr]
        for _ in range(500):
            if app.state.live_runs:
                break
            await asyncio.sleep(0.01)
        else:
            stream_task.cancel()
            raise AssertionError("stream never registered a live run")
        request_id = next(iter(app.state.live_runs))

        proceed = await client.post("/reason/proceed", json={"request_id": request_id})
        assert proceed.status_code == 200
        assert proceed.json() == {"queued": True, "request_id": request_id}

        resp = await asyncio.wait_for(stream_task, timeout=10.0)
        records = [json.loads(line) for line in resp.text.splitlines() if line]
        assert records[-1]["type"] == "result"
        assert records[-1]["result"]["execution_trace"]["checkpoint"] == "approved"


class TestFeedbackEndpoints:
    """spec011: mid-run feedback (live inbox) and post-hoc refine (run cache)."""

    @pytest.mark.asyncio
    async def test_feedback_on_unknown_run_is_404(self, client):
        resp = await client.post(
            "/reason/feedback",
            json={
                "request_id": "nope",
                "directive": {
                    "source": "human",
                    "target_stage": "synthesize",
                    "reason": "reconsider",
                },
            },
        )
        assert resp.status_code == 404

    @pytest.mark.asyncio
    async def test_refine_on_unknown_run_is_404(self, client):
        resp = await client.post(
            "/reason/refine",
            json={
                "request_id": "nope",
                "directive": {
                    "source": "human",
                    "target_stage": "gather",
                    "reason": "missed a stream",
                },
            },
        )
        assert resp.status_code == 404

    @pytest.mark.asyncio
    async def test_bad_target_stage_is_422(self, client):
        resp = await client.post(
            "/reason/feedback",
            json={
                "request_id": "nope",
                "directive": {
                    "source": "human",
                    "target_stage": "verify",
                    "reason": "x",
                },
            },
        )
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_stream_then_refine_reenters_cached_run(self, client):
        """The full post-hoc loop: /reason/stream caches the RunState; a
        frame-targeted /reason/refine re-runs it and streams a revised answer
        whose trace narrates the directive."""
        first = await client.post(
            "/reason/stream",
            json={"question": "What happened with HOST-198.51.100.23 last night?"},
        )
        assert first.status_code == 200
        request_id = first.headers["X-Reasoning-Request-ID"]
        records = [json.loads(line) for line in first.text.splitlines() if line]
        assert records[-1]["type"] == "result"

        refine = await client.post(
            "/reason/refine",
            json={
                "request_id": request_id,
                "directive": {
                    # The server must force source="human" regardless.
                    "source": "self_critique",
                    "target_stage": "frame",
                    "reason": "The time window should be the last 24 hours",
                    "guidance": "Focus on the overnight window.",
                },
            },
        )
        assert refine.status_code == 200
        assert refine.headers["X-Reasoning-Request-ID"] == request_id
        refine_records = [json.loads(line) for line in refine.text.splitlines() if line]
        assert refine_records[-1]["type"] == "result"
        result = refine_records[-1]["result"]
        trace = result["execution_trace"]
        assert trace["refine_rounds"] == 1
        assert trace["directives"][0]["target_stage"] == "frame"
        assert trace["directives"][0]["source"] == "human"
        # Refine progress events carry the round for UI grouping.
        progress = [r["event"] for r in refine_records if r["type"] == "progress"]
        assert progress and all(e["details"].get("round") == 2 for e in progress)

    @pytest.mark.asyncio
    async def test_refine_twice_chains_rounds(self, client):
        first = await client.post(
            "/reason/stream",
            json={"question": "What happened with HOST-198.51.100.23 last night?"},
        )
        request_id = first.headers["X-Reasoning-Request-ID"]
        directive = {
            "source": "human",
            "target_stage": "synthesize",
            "reason": "reconsider",
            "guidance": "Reconsider the severity.",
        }
        second = await client.post(
            "/reason/refine", json={"request_id": request_id, "directive": directive}
        )
        assert second.status_code == 200
        third = await client.post(
            "/reason/refine", json={"request_id": request_id, "directive": directive}
        )
        assert third.status_code == 200
        records = [json.loads(line) for line in third.text.splitlines() if line]
        trace = records[-1]["result"]["execution_trace"]
        assert trace["refine_rounds"] == 2
        assert len(trace["directives"]) == 2

    @pytest.mark.asyncio
    async def test_live_feedback_reaches_inflight_run(self, monkeypatch):
        """End-to-end wiring of the live inbox: /reason/stream registers it,
        /reason/feedback queues onto it while the run is gated mid-Gather,
        and the directive shows up in the finished run's trace."""
        import asyncio

        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")
        app = create_reasoning_app(CYBER_PROFILE)
        app.state.valkey = FakeValkeyClient()
        app.state.engine = ReasoningEngine(
            CYBER_PROFILE, app.state.valkey, "http://mon", http_client=_findings_transport()
        )
        app.state.watch = None
        app.state.watch_task = None

        gathering = asyncio.Event()
        release = asyncio.Event()
        orig_gather = ReasoningEngine._stage_gather

        async def gated_gather(self, state, progress):
            gathering.set()
            await asyncio.wait_for(release.wait(), timeout=5)
            return await orig_gather(self, state, progress)

        monkeypatch.setattr(ReasoningEngine, "_stage_gather", gated_gather)

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://reasoning") as client:
            stream_task = asyncio.create_task(
                client.post(
                    "/reason/stream",
                    json={"question": "What happened with HOST-198.51.100.23?"},
                )
            )
            await asyncio.wait_for(gathering.wait(), timeout=5)
            request_id = next(iter(app.state.live_runs))
            feedback = await client.post(
                "/reason/feedback",
                json={
                    "request_id": request_id,
                    "directive": {
                        "source": "human",
                        "target_stage": "synthesize",
                        "reason": "operator context",
                        "guidance": "The visit was pre-authorized.",
                    },
                },
            )
            assert feedback.status_code == 200
            assert feedback.json() == {"queued": True, "request_id": request_id}
            release.set()
            resp = await stream_task

        records = [json.loads(line) for line in resp.text.splitlines() if line]
        assert records[-1]["type"] == "result"
        trace = records[-1]["result"]["execution_trace"]
        # The directive was drained at a checkpoint and narrated in the trace
        # (synthesize hadn't run yet, so it steered — no refine round needed).
        assert trace["directives"][0]["guidance"] == "The visit was pre-authorized."
        assert "refine_rounds" not in trace
        # The run deregistered its inbox and cached its state for /reason/refine.
        assert request_id not in app.state.live_runs
        assert request_id in app.state.run_cache
