"""Core Simulator API: impersonates the Data Monitoring Agent's READ contract.

Serves the endpoints the reasoning agent consumes, shape-matched to
src/api/monitoring.py's FindingResponse (mirrored here, import-free, so this
module never touches the monitoring team's code) plus the provenance fields
the spec001 acceptance criterion needs and the real API does not yet expose
(source_event_ids / trigger_event_id / source_ids — flagged as an ask in
DEMO_REASONING.md).

Run on the REAL monitoring port so demo config is production-identical:

    uvicorn cyber_exposure.simulation.core_sim_api:app --port 8081

PATCH /findings/{id}/confirm mirrors real ground-truth behaviour: it bumps
confirmed_findings_count on the entity:{id} hash in Valkey. /_sim/* endpoints
are the seeder's loading dock.
"""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field
from src.storage.valkey.client import ValkeyClient

if TYPE_CHECKING:
    from cyber_exposure.simulation.scenario import ScenarioBuild

logger = logging.getLogger(__name__)

logging.basicConfig(level=os.getenv("DEEPSENSE_LOG_LEVEL", "INFO"))

_findings: dict[str, dict[str, Any]] = {}
_valkey: ValkeyClient | None = None
# Retained (not just discarded after finding-preload) so /_sim/tick can fire
# live events off the same scenario without a second fixture load.
_build: "ScenarioBuild | None" = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _valkey, _build
    _valkey = ValkeyClient(
        host=os.getenv("VALKEY_HOST", "localhost"),
        port=int(os.getenv("VALKEY_PORT", "6379")),
    )
    try:
        await _valkey.connect()
    except Exception:
        logger.warning("Could not connect to Valkey; confirm side-effects disabled")

    fixture = os.getenv("SCENARIO_FIXTURE")
    if fixture:
        try:
            from cyber_exposure.simulation.scenario import build_scenario, load_scenario

            _build = build_scenario(
                load_scenario(fixture),
                run_id=os.getenv("SIM_RUN_ID", "default"),
                entity_override=os.getenv("SIM_ENTITY_ID") or None,
            )
            _findings.clear()
            _findings.update({f["finding_id"]: f for f in _build.findings})
            logger.info("Preloaded %d finding(s) from %s", len(_findings), fixture)
        except Exception:
            logger.exception("Could not preload scenario fixture %s", fixture)

    yield

    if _valkey:
        await _valkey.close()


app = FastAPI(title="DeepSense Core Simulator (Monitoring API)", version="1.0.0", lifespan=lifespan)


# ---------------------------------------------------------------------------
# Response schemas — mirror src/api/monitoring.py FindingResponse; keep in sync.
# ---------------------------------------------------------------------------


class SimFindingResponse(BaseModel):
    finding_id: str
    finding_type: str
    entity_identifier: str
    confidence_score: float
    severity: str | None = None
    reasoning_narrative: str
    detected_at: str
    confirmed: bool | None = None
    action_status: str = "not_applicable"
    proposed_action: dict[str, Any] | None = None
    action_outcome: dict[str, Any] | None = None
    occurrence_count: int = 1
    signal_source: str = "kafka"
    correlation_group_id: str | None = None
    evidence: dict[str, Any] | None = None
    # Provenance fields the real API stores but does not yet expose — the
    # spec001 acceptance criterion needs them (ask filed with monitoring team).
    source_event_ids: list[str] | None = None
    trigger_event_id: str | None = None
    source_ids: list[str] | None = None


class SimFindingsListResponse(BaseModel):
    findings: list[SimFindingResponse]
    total: int
    next_cursor: str | None = None


class ConfirmRequest(BaseModel):
    confirmed: bool


class ConfirmResponse(BaseModel):
    finding_id: str
    confirmed: bool
    ground_truth_updated: bool
    action_triggered: bool = False


class SimLoadRequest(BaseModel):
    findings: list[dict[str, Any]] = Field(default_factory=list)
    replace: bool = True


class SimTickRequest(BaseModel):
    # Overrides the loaded scenario's tick_event_refs (e.g. the belief-
    # revision demo's revision_tick_event_refs benign counter-evidence).
    refs: list[str] | None = None


class SimTickResponse(BaseModel):
    emitted: list[str] = Field(default_factory=list)


def _to_response(f: dict[str, Any]) -> SimFindingResponse:
    return SimFindingResponse(
        finding_id=str(f.get("finding_id", "")),
        finding_type=f.get("finding_type", "unknown"),
        entity_identifier=f.get("entity_identifier", ""),
        confidence_score=f.get("confidence_score", 0.0),
        severity=f.get("severity"),
        reasoning_narrative=f.get("reasoning_narrative", ""),
        detected_at=str(f.get("detected_at", "")),
        confirmed=f.get("confirmed"),
        action_status=f.get("action_status") or "not_applicable",
        proposed_action=f.get("proposed_action"),
        action_outcome=f.get("action_outcome"),
        occurrence_count=f.get("occurrence_count", 1),
        signal_source=f.get("signal_source", "kafka"),
        correlation_group_id=f.get("correlation_group_id"),
        evidence=f.get("evidence"),
        source_event_ids=[str(i) for i in f["source_event_ids"]]
        if f.get("source_event_ids")
        else None,
        trigger_event_id=str(f["trigger_event_id"]) if f.get("trigger_event_id") else None,
        source_ids=f.get("source_ids"),
    )


# ---------------------------------------------------------------------------
# Monitoring read contract
# ---------------------------------------------------------------------------


@app.get("/findings", response_model=SimFindingsListResponse)
async def list_findings(
    entity_identifier: str | None = Query(default=None),
    finding_type: str | None = Query(default=None),
    confirmed: bool | None = Query(default=None),
    action_status: str | None = Query(default=None),
    since: str | None = Query(default=None),
    limit: int = Query(default=50, le=500),
) -> SimFindingsListResponse:
    results = list(_findings.values())
    if entity_identifier:
        results = [f for f in results if f.get("entity_identifier") == entity_identifier]
    if finding_type:
        results = [f for f in results if f.get("finding_type") == finding_type]
    if confirmed is not None:
        results = [f for f in results if f.get("confirmed") is confirmed]
    if action_status:
        results = [f for f in results if f.get("action_status") == action_status]
    if since:
        results = [f for f in results if str(f.get("detected_at", "")) >= since]
    results.sort(key=lambda f: str(f.get("detected_at", "")), reverse=True)
    results = results[:limit]
    return SimFindingsListResponse(
        findings=[_to_response(f) for f in results], total=len(results)
    )


@app.get("/findings/{finding_id}", response_model=SimFindingResponse)
async def get_finding(finding_id: str) -> SimFindingResponse:
    finding = _findings.get(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found")
    return _to_response(finding)


@app.patch("/findings/{finding_id}/confirm", response_model=ConfirmResponse)
async def confirm_finding(finding_id: str, request: ConfirmRequest) -> ConfirmResponse:
    finding = _findings.get(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found")

    finding["confirmed"] = request.confirmed
    finding["confirmed_at"] = datetime.now(tz=timezone.utc).isoformat()

    ground_truth_updated = False
    if request.confirmed and _valkey is not None:
        entity = finding.get("entity_identifier", "")
        try:
            doc = await _valkey.read(f"entity:{entity}") or {"entity_id": entity}
            doc["confirmed_findings_count"] = int(doc.get("confirmed_findings_count", 0)) + 1
            await _valkey.write(f"entity:{entity}", doc)
            ground_truth_updated = True
        except Exception:
            logger.warning("Could not update entity ground truth for %s", entity)

    return ConfirmResponse(
        finding_id=finding_id,
        confirmed=request.confirmed,
        ground_truth_updated=ground_truth_updated,
    )


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "simulated": True, "findings": len(_findings)}


@app.get("/fleet")
async def fleet() -> dict[str, Any]:
    """The scanned-host inventory for the UI Fleet view (mirrors the raw
    scan-data table). Each host's exposure score/grade comes from the same
    reasoning.exposure scorer the reasoning agent uses."""
    from cyber_exposure.simulation.fleet import fleet_inventory

    hosts = fleet_inventory()
    return {"hosts": hosts, "total": len(hosts)}


# ---------------------------------------------------------------------------
# Simulation loading dock (seeder-facing; not part of the mirrored contract)
# ---------------------------------------------------------------------------


@app.post("/_sim/load")
async def sim_load(request: SimLoadRequest) -> dict[str, Any]:
    if request.replace:
        _findings.clear()
    for finding in request.findings:
        finding_id = str(finding.get("finding_id", ""))
        if finding_id:
            _findings[finding_id] = finding
    return {"loaded": len(request.findings), "total": len(_findings)}


@app.post("/_sim/reset")
async def sim_reset() -> dict[str, Any]:
    count = len(_findings)
    _findings.clear()
    return {"cleared": count}


@app.post("/_sim/tick", response_model=SimTickResponse)
async def sim_tick(request: SimTickRequest | None = None) -> SimTickResponse:
    """Fires the scenario's live-tick events now (Beat 4/5c): re-emits the
    given (or the scenario's default) event refs with fresh ids and
    now-timestamps into the domain rolling window, exactly as a live
    upstream feed would — so the reasoning agent's watch loop notices new
    activity without a reseed. Requires SCENARIO_FIXTURE to have been set on
    startup (the seeder plays upstream's role of writing Valkey directly)."""
    if _build is None:
        raise HTTPException(
            status_code=409,
            detail="No scenario loaded — set SCENARIO_FIXTURE on startup before ticking.",
        )
    if _valkey is None:
        raise HTTPException(status_code=503, detail="Valkey is not connected.")

    from cyber_exposure.simulation.seeder import ScenarioSeeder

    seeder = ScenarioSeeder(_valkey)
    emitted = await seeder.tick(_build, refs=request.refs if request else None)
    return SimTickResponse(emitted=emitted)
