"""Contract tests for the core simulator: it must serve the monitoring READ
contract shape (mirroring src/api/monitoring.py's FindingResponse) plus the
provenance fields, and mirror ground-truth behaviour on confirm."""
from __future__ import annotations

import httpx
import pytest
import pytest_asyncio

from cyber_exposure.simulation import core_sim_api
from cyber_exposure.simulation.scenario import build_scenario, load_scenario
from tests._fakes import FakeValkeyClient

FIXTURE = "tests/fixtures/scenarios/cyber_exposure_v1.json"


@pytest_asyncio.fixture
async def client():
    build = build_scenario(load_scenario(FIXTURE), run_id="contract")
    core_sim_api._findings.clear()
    core_sim_api._findings.update({f["finding_id"]: f for f in build.findings})
    core_sim_api._valkey = FakeValkeyClient()

    transport = httpx.ASGITransport(app=core_sim_api.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://core-sim") as c:
        yield c, build

    core_sim_api._findings.clear()
    core_sim_api._valkey = None


class TestFindingsContract:
    @pytest.mark.asyncio
    async def test_list_shape_matches_monitoring_contract(self, client):
        c, build = client
        resp = await c.get("/findings", params={"entity_identifier": "HOST-198.51.100.23"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["total"] == 6
        finding = body["findings"][0]
        # FindingResponse mirror (src/api/monitoring.py)
        for key in (
            "finding_id",
            "finding_type",
            "entity_identifier",
            "confidence_score",
            "severity",
            "reasoning_narrative",
            "detected_at",
            "confirmed",
            "action_status",
            "occurrence_count",
        ):
            assert key in finding
        # provenance additions (the ask filed with the monitoring team)
        anomalies = [f for f in body["findings"] if f["finding_type"] == "anomaly"]
        correlations = [f for f in body["findings"] if f["finding_type"] == "correlation"]
        assert all(f["trigger_event_id"] for f in anomalies)
        assert all(f["source_event_ids"] for f in correlations)
        assert all(f["source_ids"] for f in correlations)

    @pytest.mark.asyncio
    async def test_filters(self, client):
        c, build = client
        by_type = await c.get("/findings", params={"finding_type": "correlation"})
        assert by_type.json()["total"] == 1  # G6 is the single correlation finding

        by_status = await c.get("/findings", params={"action_status": "pending_approval"})
        assert by_status.json()["total"] == 2

        by_entity_miss = await c.get("/findings", params={"entity_identifier": "NOPE-XX-1"})
        assert by_entity_miss.json()["total"] == 0

        limited = await c.get("/findings", params={"limit": 2})
        assert len(limited.json()["findings"]) == 2

    @pytest.mark.asyncio
    async def test_sorted_newest_first(self, client):
        c, _ = client
        resp = await c.get("/findings")
        detected = [f["detected_at"] for f in resp.json()["findings"]]
        assert detected == sorted(detected, reverse=True)

    @pytest.mark.asyncio
    async def test_get_by_id_and_404(self, client):
        c, build = client
        finding_id = build.findings[0]["finding_id"]
        assert (await c.get(f"/findings/{finding_id}")).status_code == 200
        assert (await c.get("/findings/does-not-exist")).status_code == 404


class TestConfirmFlow:
    @pytest.mark.asyncio
    async def test_confirm_updates_finding_and_entity_ground_truth(self, client):
        c, build = client
        critical = build.findings_by_ref["G3"]
        entity = critical["entity_identifier"]
        await core_sim_api._valkey.write(f"entity:{entity}", {"confirmed_findings_count": 0})

        resp = await c.patch(
            f"/findings/{critical['finding_id']}/confirm", json={"confirmed": True}
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["confirmed"] is True
        assert body["ground_truth_updated"] is True
        assert body["action_triggered"] is False

        # finding now served as confirmed
        served = (await c.get(f"/findings/{critical['finding_id']}")).json()
        assert served["confirmed"] is True

        # entity hash bumped, mirroring ground_truth.confirm_finding
        doc = await core_sim_api._valkey.read(f"entity:{entity}")
        assert doc["confirmed_findings_count"] == 1

    @pytest.mark.asyncio
    async def test_confirm_404(self, client):
        c, _ = client
        resp = await c.patch("/findings/missing/confirm", json={"confirmed": True})
        assert resp.status_code == 404


class TestSimLoadingDock:
    @pytest.mark.asyncio
    async def test_load_replace_and_reset(self, client):
        c, _ = client
        resp = await c.post(
            "/_sim/load",
            json={
                "findings": [
                    {
                        "finding_id": "x-1",
                        "finding_type": "anomaly",
                        "entity_identifier": "A-AA-1",
                        "confidence_score": 0.5,
                        "reasoning_narrative": "n",
                        "detected_at": "2026-07-18T00:00:00+00:00",
                    }
                ],
                "replace": True,
            },
        )
        assert resp.json() == {"loaded": 1, "total": 1}
        assert (await c.get("/findings")).json()["total"] == 1

        assert (await c.post("/_sim/reset")).json() == {"cleared": 1}
        assert (await c.get("/findings")).json()["total"] == 0

    @pytest.mark.asyncio
    async def test_health_declares_simulation(self, client):
        c, _ = client
        body = (await c.get("/health")).json()
        assert body["status"] == "ok"
        assert body["simulated"] is True


class TestSimTick:
    """finding 39: /_sim/tick fires live events off the retained
    ScenarioBuild — the seeder's tick() plays upstream's role of writing
    Valkey directly, no core_sim_url involved."""

    @pytest.mark.asyncio
    async def test_tick_without_a_loaded_build_is_409(self, client):
        c, _ = client
        assert core_sim_api._build is None
        resp = await c.post("/_sim/tick")
        assert resp.status_code == 409

    @pytest.mark.asyncio
    async def test_tick_emits_events_into_the_window(self, client):
        c, build = client
        core_sim_api._build = build
        try:
            resp = await c.post("/_sim/tick")
            assert resp.status_code == 200
            emitted = resp.json()["emitted"]
            assert emitted
            window = await core_sim_api._valkey.read(f"domain:{build.domain}:window")
            assert window and all(event_id in window for event_id in emitted)
        finally:
            core_sim_api._build = None

    @pytest.mark.asyncio
    async def test_tick_refs_override_the_scenario_default(self, client):
        c, build = client
        core_sim_api._build = build
        try:
            ref = build.scenario.events[0].ref
            resp = await c.post("/_sim/tick", json={"refs": [ref]})
            assert resp.status_code == 200
            assert len(resp.json()["emitted"]) == 1
        finally:
            core_sim_api._build = None
