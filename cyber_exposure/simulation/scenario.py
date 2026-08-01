"""Scenario fixtures: what upstream WOULD have produced, stated declaratively.

A scenario file describes entities, a relative-time event timeline, the
findings the monitoring agent would have raised, and the processing-pod
outputs. build_scenario() resolves it deterministically for a given run_id:

- events validate through the REAL src/schemas/v1/unified_event.py model
- findings are constructed through the REAL monitoring models
  (src/agents/monitoring/models.py, import-only) — if the monitoring team
  changes their models, the simulation breaks loudly (drift detection)
- ids are uuid5(scenario_id, run_id, ref): same run -> same ids (idempotent
  reseeds), new run-id -> a fresh, dedup-safe set
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from src.agents.monitoring.models import (
    ActionStatus,
    AnomalyFinding,
    AnomalySeverity,
    CorrelationFinding,
    ProposedAction,
    SpecUpdateReason,
)
from src.schemas.v1.unified_event import UnifiedEvent

SIM_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_DNS, "deepsense.simulation")
SIM_AGENT_ID = "sim-monitoring-agent"
SIM_CONNECTOR_VERSION = "sim-1.0"

# The core UnifiedEvent.source_domain is a closed enum (video/badge/sensor/
# network/log/custom). A domain like cyber host-scanning has finer-grained
# streams — service / tls / http / database / dns — that are not enum members.
# We validate each event through the REAL UnifiedEvent using a mapped enum value
# (so genuine model drift on every other field still breaks the sim loudly), but
# preserve the fixture's fine-grained stream label on the serialized event dict
# that flows through Valkey → timeline → gather → UI. Everything downstream reads
# source_domain as an opaque string, so the richer label is what the operator
# sees and what fan-out splits on. Fixtures whose source_domain is already an
# enum member (video/network) are unaffected — the map is the identity there.
_CORE_SOURCE_DOMAINS = {"video", "badge", "sensor", "network", "log", "custom"}


def _core_source_domain(stream: str) -> str:
    """Map a fixture stream label onto a valid core SourceDomain for validation."""
    return stream if stream in _CORE_SOURCE_DOMAINS else "custom"

# Friendly domain-context field names per pod family; unknown pod types get
# latest_{pod_type}. Lives here (upstream impersonation), not in the engine.
_POD_CONTEXT_FIELDS = {
    "banner_grab": "latest_banner",
    "tls_probe": "latest_tls",
    "db_probe": "latest_db_probe",
    "http_probe": "latest_http",
    "cve_scan": "latest_cve",
    "geo_enrichment": "latest_geo",
}


# ---------------------------------------------------------------------------
# Fixture schema
# ---------------------------------------------------------------------------


class ScenarioPhase(BaseModel):
    model_config = ConfigDict(frozen=True)

    anchor: Literal["yesterday", "last_night", "now"]
    hour: int | None = Field(default=None, ge=0, le=23)


class ScenarioEvent(BaseModel):
    model_config = ConfigDict(frozen=True)

    ref: str
    phase: str
    offset_s: int = 0
    source_id: str
    source_domain: str
    event_type: str
    confidence_score: float = 0.9
    location: str | None = None
    source_payload: dict[str, Any] = Field(default_factory=dict)
    entity: str | None = None  # defaults to the scenario entity_id


class ScenarioPodResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    event_ref: str
    pod_type: str
    summary: str


class ScenarioFinding(BaseModel):
    model_config = ConfigDict(frozen=True)

    ref: str
    finding_type: Literal["anomaly", "correlation"]
    confidence_score: float
    reasoning_narrative: str
    severity: str | None = None  # anomaly only
    deviation_description: str = ""
    deviation_signature: str = ""
    trigger_event_ref: str | None = None  # anomaly only
    source_event_refs: list[str] = Field(default_factory=list)  # correlation only
    action_status: str = "not_applicable"
    proposed_action_target: str | None = None
    occurrence_count: int = 1


class Scenario(BaseModel):
    model_config = ConfigDict(frozen=True)

    scenario_id: str
    description: str = ""
    domain: str
    entity_id: str
    baseline_phase: str = "baseline"
    phases: dict[str, ScenarioPhase]
    events: list[ScenarioEvent]
    pod_results: list[ScenarioPodResult] = Field(default_factory=list)
    findings: list[ScenarioFinding] = Field(default_factory=list)
    # Event refs re-emitted with fresh ids and now-timestamps by seeder ticks.
    tick_event_refs: list[str] = Field(default_factory=list)
    # Named alternate tick set for the belief-revision demo beat: benign
    # counter-evidence (e.g. an approved change ticket) that flips the
    # synthesizer's selected hypothesis on re-ask. Fired via
    # `seeder.tick(build, refs=scenario.revision_tick_event_refs)`.
    revision_tick_event_refs: list[str] = Field(default_factory=list)


def load_scenario(path: str | Path) -> Scenario:
    return Scenario.model_validate(json.loads(Path(path).read_text()))


# ---------------------------------------------------------------------------
# Deterministic build
# ---------------------------------------------------------------------------


@dataclass
class ScenarioBuild:
    scenario: Scenario
    run_id: str
    entity_ids: list[str] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    events_by_ref: dict[str, dict[str, Any]] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    findings_by_ref: dict[str, dict[str, Any]] = field(default_factory=dict)
    pod_results: list[dict[str, Any]] = field(default_factory=list)
    window: dict[str, dict[str, Any]] = field(default_factory=dict)
    baseline_docs: dict[str, dict[str, Any]] = field(default_factory=dict)
    entity_docs: dict[str, dict[str, Any]] = field(default_factory=dict)
    domain_context_docs: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def domain(self) -> str:
        return self.scenario.domain


def sim_id(scenario_id: str, run_id: str, kind: str, ref: str) -> str:
    return str(uuid.uuid5(SIM_NAMESPACE, f"{scenario_id}:{run_id}:{kind}:{ref}"))


def resolve_phase_base(phase: ScenarioPhase, now: datetime) -> datetime:
    hour = phase.hour if phase.hour is not None else now.hour
    if phase.anchor == "now":
        return now
    base = now.replace(hour=hour, minute=0, second=0, microsecond=0)
    if phase.anchor == "yesterday":
        return base - timedelta(days=1)
    # last_night: today at `hour` if already past, else the previous day —
    # timestamps must never land in the future.
    if base >= now:
        base -= timedelta(days=1)
    return base


def _entity_for(event: ScenarioEvent, scenario: Scenario, entity_override: str | None) -> str:
    if event.entity:
        return event.entity
    return entity_override or scenario.entity_id


def build_scenario(
    scenario: Scenario,
    run_id: str = "default",
    now: datetime | None = None,
    entity_override: str | None = None,
) -> ScenarioBuild:
    now = now or datetime.now(tz=timezone.utc)
    build = ScenarioBuild(scenario=scenario, run_id=run_id)

    # -- events (validated through the real UnifiedEvent model) --------------
    for spec in scenario.events:
        phase = scenario.phases[spec.phase]
        timestamp = resolve_phase_base(phase, now) + timedelta(seconds=spec.offset_s)
        entity = _entity_for(spec, scenario, entity_override)
        event = UnifiedEvent(
            event_id=uuid.UUID(sim_id(scenario.scenario_id, run_id, "event", spec.ref)),
            timestamp=timestamp,
            ingested_at=timestamp + timedelta(seconds=1),
            source_id=spec.source_id,
            source_domain=_core_source_domain(spec.source_domain),  # type: ignore[arg-type]
            entity_identifier=entity,
            event_type=spec.event_type,
            confidence_score=spec.confidence_score,
            location=spec.location,
            source_payload=spec.source_payload,
            connector_version=SIM_CONNECTOR_VERSION,
        ).model_dump(mode="json")
        # Preserve the fixture's fine-grained stream label (see _core_source_domain).
        event["source_domain"] = spec.source_domain
        build.events.append(event)
        build.events_by_ref[spec.ref] = event
        build.window[event["event_id"]] = event
        if entity not in build.entity_ids:
            build.entity_ids.append(entity)

    # -- findings (constructed through the real monitoring models) -----------
    for spec in scenario.findings:
        finding = _build_finding(scenario, spec, build, run_id, entity_override)
        build.findings.append(finding)
        build.findings_by_ref[spec.ref] = finding

    # -- pod-result envelopes -------------------------------------------------
    for spec in scenario.pod_results:
        event = build.events_by_ref[spec.event_ref]
        build.pod_results.append(
            {
                "event_id": event["event_id"],
                "entity_identifier": event["entity_identifier"],
                "source_id": event["source_id"],
                "timestamp": event["timestamp"],
                "event_type": event["event_type"],
                "pod_type": spec.pod_type,
                f"{spec.pod_type}_result": spec.summary,
                "summary": spec.summary,
            }
        )

    _build_store_docs(build, now)
    return build


def _build_finding(
    scenario: Scenario,
    spec: ScenarioFinding,
    build: ScenarioBuild,
    run_id: str,
    entity_override: str | None,
) -> dict[str, Any]:
    finding_id = uuid.UUID(sim_id(scenario.scenario_id, run_id, "finding", spec.ref))
    entity = entity_override or scenario.entity_id

    if spec.finding_type == "anomaly":
        if not spec.trigger_event_ref:
            raise ValueError(f"anomaly finding {spec.ref} needs trigger_event_ref")
        trigger = build.events_by_ref[spec.trigger_event_ref]
        detected_at = datetime.fromisoformat(trigger["timestamp"]) + timedelta(seconds=2)
        proposed = None
        if spec.proposed_action_target:
            proposed = ProposedAction(
                target_source_id=spec.proposed_action_target,
                reason=SpecUpdateReason.ANOMALY_FIELD_GAP,
                proposed_at=detected_at,
            )
        finding = AnomalyFinding(
            finding_id=finding_id,
            entity_identifier=trigger["entity_identifier"],
            trigger_event_id=uuid.UUID(trigger["event_id"]),
            deviation_description=spec.deviation_description or spec.reasoning_narrative,
            deviation_signature=spec.deviation_signature,
            confidence_score=spec.confidence_score,
            severity=AnomalySeverity(spec.severity or "medium"),
            reasoning_narrative=spec.reasoning_narrative,
            detected_at=detected_at,
            action_status=ActionStatus(spec.action_status),
            proposed_action=proposed,
            occurrence_count=spec.occurrence_count,
            agent_id=SIM_AGENT_ID,
        )
        return finding.model_dump(mode="json")

    if len(spec.source_event_refs) < 2:
        raise ValueError(f"correlation finding {spec.ref} needs >=2 source_event_refs")
    source_events = [build.events_by_ref[r] for r in spec.source_event_refs]
    timestamps = sorted(datetime.fromisoformat(e["timestamp"]) for e in source_events)
    finding = CorrelationFinding(
        finding_id=finding_id,
        entity_identifier=entity,
        source_event_ids=[uuid.UUID(e["event_id"]) for e in source_events],
        source_ids=sorted({e["source_id"] for e in source_events}),
        time_window_start=timestamps[0],
        time_window_end=timestamps[-1],
        confidence_score=spec.confidence_score,
        reasoning_narrative=spec.reasoning_narrative,
        detected_at=timestamps[-1] + timedelta(seconds=2),
        deviation_signature=spec.deviation_signature,
        occurrence_count=spec.occurrence_count,
        agent_id=SIM_AGENT_ID,
    )
    return finding.model_dump(mode="json")


def _build_store_docs(build: ScenarioBuild, now: datetime) -> None:
    """Materialize what upstream would have written per entity: the monitoring
    baseline (entity:baseline:{id}), the core entity record (entity:{id}), and
    the domain context (domain:{d}:entity:{id}) folded from pod results."""
    scenario = build.scenario
    for entity in build.entity_ids:
        events = [e for e in build.events if e["entity_identifier"] == entity]
        events.sort(key=lambda e: e["timestamp"])
        baseline_events = [
            e
            for e, spec in zip(build.events, scenario.events)
            if spec.phase == scenario.baseline_phase and e["entity_identifier"] == entity
        ]

        if baseline_events:
            hours = sorted(
                datetime.fromisoformat(e["timestamp"]).hour for e in baseline_events
            )
            frequencies: dict[str, int] = {}
            for e in baseline_events:
                frequencies[e["event_type"]] = frequencies.get(e["event_type"], 0) + 1
            build.baseline_docs[entity] = {
                "entity_id": entity,
                "active_hours": {"start": hours[0], "end": hours[-1]},
                "typical_sources": sorted({e["source_id"] for e in baseline_events}),
                "event_type_frequencies": frequencies,
                "updated_at": now.isoformat(),
            }

        if events:
            build.entity_docs[entity] = {
                "entity_id": entity,
                "first_seen_at": events[0]["timestamp"],
                "last_seen_at": events[-1]["timestamp"],
                "seen_in_sources": sorted({e["source_id"] for e in events}),
                "recent_event_ids": [e["event_id"] for e in events[-20:]],
                "confirmed_findings_count": 0,
            }

        build.domain_context_docs[entity] = _domain_context_doc(build, entity, events)


def _domain_context_doc(
    build: ScenarioBuild, entity: str, events: list[dict[str, Any]]
) -> dict[str, Any]:
    pod_results = [
        p for p in build.pod_results if p["entity_identifier"] == entity
    ]
    pod_results.sort(key=lambda p: p["timestamp"])
    detections = [
        {
            "event_id": p["event_id"],
            "pod_type": p["pod_type"],
            "source_id": p["source_id"],
            "timestamp": p["timestamp"],
            "summary": p["summary"][:300],
        }
        for p in pod_results
    ] or [
        {
            "event_id": e["event_id"],
            "pod_type": "event",
            "source_id": e["source_id"],
            "timestamp": e["timestamp"],
            "summary": f"{e['event_type']} at {e.get('location') or e['source_id']}",
        }
        for e in events
    ]
    detections = detections[-20:][::-1]  # keep 20, newest first

    doc: dict[str, Any] = {
        "entity_id": entity,
        "sources": sorted({d["source_id"] for d in detections}),
        "recent_detections": detections,
        "pod_result_counts": {},
        "first_seen_at": min((d["timestamp"] for d in detections), default=None),
        "last_seen_at": max((d["timestamp"] for d in detections), default=None),
    }
    counts: dict[str, int] = {}
    for p in pod_results:
        counts[p["pod_type"]] = counts.get(p["pod_type"], 0) + 1
        field_name = _POD_CONTEXT_FIELDS.get(p["pod_type"], f"latest_{p['pod_type']}")
        doc[field_name] = p["summary"]
    doc["pod_result_counts"] = counts
    return doc
