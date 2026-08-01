"""End-to-end reasoning test over the fully simulated upstream.

Real pieces: ScenarioSeeder -> real Valkey (testcontainer) -> ContextGatherer
-> ReasoningEngine -> reasoning API app. Simulated pieces: core-sim served
in-process via httpx.ASGITransport (exactly how the demo stack works, minus
the network). The LLM is scripted per house convention; a second pass runs
with the LLM disabled to prove the deterministic floor.
"""
from __future__ import annotations

import httpx
import pytest

from cyber_exposure.reasoning.api import create_reasoning_app
from cyber_exposure.reasoning.harness import ReasoningEngine
from cyber_exposure.reasoning.profiles import CYBER_PROFILE
from cyber_exposure.reasoning.watch import WatchLoop
from cyber_exposure.simulation import core_sim_api
from cyber_exposure.simulation.scenario import build_scenario, load_scenario
from cyber_exposure.simulation.seeder import ScenarioSeeder
from tests.reasoning_helpers import (
    core_sim_asgi_client,
    install_scripted_llm,
    scenario_evidence_ids,
    synthesizer_reply,
)

CYBER_FIXTURE = "tests/fixtures/scenarios/cyber_exposure_v1.json"


@pytest.fixture(autouse=True)
def _clean_core_sim():
    core_sim_api._findings.clear()
    yield
    core_sim_api._findings.clear()
    core_sim_api._valkey = None


async def _seed(valkey_client, fixture: str, run_id: str):
    build = build_scenario(load_scenario(fixture), run_id=run_id)
    core_client = core_sim_asgi_client()
    seeder = ScenarioSeeder(
        valkey_client,
        raw_valkey=valkey_client._client,
        core_sim_url="http://core-sim",
        http_client=core_client,
    )
    await seeder.seed(build, reset=True)
    return build, seeder, core_client


@pytest.mark.asyncio
async def test_cyber_e2e_through_api(monkeypatch, valkey_client):
    build, _, core_client = await _seed(valkey_client, CYBER_FIXTURE, "e2e-cyber")
    critical = build.findings_by_ref["G3"]
    correlation = build.findings_by_ref["G6"]

    install_scripted_llm(
        monkeypatch,
        {
            "entity-extractor": '{"entities": []}',
            "synthesizer": synthesizer_reply(
                "HOST-198.51.100.23 newly exposed an unauthenticated MongoDB on port 27017 "
                "whose users, payments, and sessions databases are readable. Critical severity.",
                0.95,
                [
                    {"type": "finding", "id": critical["finding_id"], "description": "critical"},
                    {"type": "finding", "id": correlation["finding_id"], "description": "exposed-db-chain"},
                    {"type": "event", "id": critical["trigger_event_id"], "description": "data readable"},
                    {"type": "finding", "id": "00000000-dead-beef-0000-000000000000",
                     "description": "hallucinated"},
                ],
                actions=[{"action_type": "notify", "urgency": "high", "rationale": "critical"}],
            ),
        },
    )

    app = create_reasoning_app(CYBER_PROFILE)
    app.state.valkey = valkey_client
    app.state.engine = ReasoningEngine(
        CYBER_PROFILE, valkey_client, "http://core-sim", http_client=core_client
    )
    app.state.watch = None
    app.state.watch_task = None

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://reasoning") as client:
        resp = await client.post(
            "/reason",
            json={"question": "What happened with HOST-198.51.100.23 last night?"},
        )
        assert resp.status_code == 200
        body = resp.json()

        cited = {e["id"] for e in body["supporting_evidence"]}
        assert critical["finding_id"] in cited
        assert "00000000-dead-beef-0000-000000000000" not in cited
        assert cited <= scenario_evidence_ids(build)
        # clamp: critical finding 0.97 + 0.15 margin > scripted 0.95 -> untouched,
        # then the citation-survival penalty (proposed=4, dropped=1) scales it
        # by (4-1)/4.
        assert body["confidence_score"] == pytest.approx(round(0.95 * 3 / 4, 4))
        # Anti-hallucination trust signal: 4 proposed, 1 unknown id dropped.
        assert body["execution_trace"]["citations_proposed"] == 4
        assert body["execution_trace"]["citations_dropped"] == 1
        assert body["recommended_actions"][0]["autonomy"] == "recommend_only"
        assert body["degraded"] is False
        # Deterministic cyber-domain novelties reach the trace.
        assert body["execution_trace"]["exposure"]["grade"] == "F"
        assert {m["cve_id"] for m in body["execution_trace"]["cves"]} == {
            "CVE-2023-38408", "CVE-2018-15473", "CVE-2021-20329"
        }

        # the board endpoints the demo shows
        context = await client.get("/entities/HOST-198.51.100.23/context")
        assert context.status_code == 200
        assert context.json()["latest_db_probe"]

    # operator confirm loop against the core-sim, mirrored into real Valkey
    core_sim_api._valkey = valkey_client
    confirm = await core_client.patch(
        f"/findings/{critical['finding_id']}/confirm", json={"confirmed": True}
    )
    assert confirm.json()["ground_truth_updated"] is True
    doc = await valkey_client.read("entity:HOST-198.51.100.23")
    assert doc["confirmed_findings_count"] == 1


@pytest.mark.asyncio
async def test_exposure_and_cves_reach_the_trace(monkeypatch, valkey_client):
    """The cyber-domain novelty end to end: the engine's own deterministic
    attack-surface score and banner->CVE correlation surface in the trace."""
    build, _, core_client = await _seed(valkey_client, CYBER_FIXTURE, "e2e-exposure")
    correlation = build.findings_by_ref["G6"]

    install_scripted_llm(
        monkeypatch,
        {
            "entity-extractor": '{"entities": []}',
            "synthesizer": synthesizer_reply(
                "HOST-198.51.100.23 is critically exposed: readable databases, an outdated "
                "OpenSSH with a known CVE, and an expired TLS certificate.",
                0.9,
                [{"type": "finding", "id": correlation["finding_id"], "description": "exposure"}],
            ),
        },
    )
    engine = ReasoningEngine(
        CYBER_PROFILE, valkey_client, "http://core-sim", http_client=core_client
    )
    conclusion = await engine.reason("How exposed is HOST-198.51.100.23?")

    assert conclusion.entity_identifiers == ["HOST-198.51.100.23"]
    assert {e.id for e in conclusion.supporting_evidence} <= scenario_evidence_ids(build)
    assert conclusion.execution_trace["plan"] == "SIMPLE"
    assert conclusion.execution_trace["exposure"]["score"] == 100
    assert "CVE-2023-38408" in {m["cve_id"] for m in conclusion.execution_trace["cves"]}


@pytest.mark.asyncio
async def test_llm_disabled_floor_still_grounded(monkeypatch, valkey_client):
    build, _, core_client = await _seed(valkey_client, CYBER_FIXTURE, "e2e-disabled")
    monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")

    engine = ReasoningEngine(
        CYBER_PROFILE, valkey_client, "http://core-sim", http_client=core_client
    )
    conclusion = await engine.reason(
        "What happened with HOST-198.51.100.23 last night, and how exposed is it?"
    )
    assert conclusion.degraded is True
    assert conclusion.supporting_evidence, "fallback must still cite evidence"
    assert {e.id for e in conclusion.supporting_evidence} <= scenario_evidence_ids(build)
    # confidence derived from the critical finding, never a constant
    assert conclusion.confidence_score == pytest.approx(0.6 * 0.97, abs=1e-3)


@pytest.mark.asyncio
async def test_watch_mode_tick_produces_unprompted_conclusion(monkeypatch, valkey_client):
    build, seeder, core_client = await _seed(valkey_client, CYBER_FIXTURE, "e2e-watch")
    critical = build.findings_by_ref["G3"]

    install_scripted_llm(
        monkeypatch,
        {
            "synthesizer": synthesizer_reply(
                "Host re-scanned while a critical exposure finding is pending approval.",
                0.9,
                [{"type": "finding", "id": critical["finding_id"], "description": "crit"}],
                actions=[{"action_type": "escalate_to_operator", "urgency": "high",
                          "rationale": "critical pending"}],
            ),
        },
    )
    engine = ReasoningEngine(
        CYBER_PROFILE, valkey_client, "http://core-sim", http_client=core_client
    )
    watch = WatchLoop(engine, valkey_client)

    # seeded history is behind the watermark -> quiet
    assert await watch.tick() is None

    # live tick events arrive (what scripts/seed_scenario.py --tick does)
    await seeder.tick(build)
    conclusion = await watch.tick()
    assert conclusion is not None
    assert conclusion.intent == "surveillance"
    assert conclusion.recommended_actions[0].autonomy == "recommend_only"

    stored = await valkey_client.query("domain:cyber:conclusion:*", {}, limit=50)
    stored_ids = {c.get("conclusion_id") for c in stored}
    assert conclusion.conclusion_id in stored_ids

    # quiet again until new events arrive
    assert await watch.tick() is None
