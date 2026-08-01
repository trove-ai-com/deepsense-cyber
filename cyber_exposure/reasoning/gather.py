"""Gather stage: deterministic, fail-soft context assembly.

Reads exactly the three sanctioned core integration points
(domain-extension-interface.md) plus the domain's own namespace:
  1. core findings via GET {MONITORING_AGENT_URL}/findings
  2. read-only core Valkey: entity:{id} and entity:baseline:{id}
  3. domain-owned Valkey namespace: domain:{name}:entity:{id},
     domain:{name}:window, domain:{name}:conclusion:*

Every fetch is isolated in its own try/except (the monitoring agent's
per-source isolation lesson): one unreachable dependency degrades the
answer, it never sinks the pipeline. Alongside the bundles this stage
builds the EvidenceRegistry — the universe of citable ids for Verify.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from cyber_exposure.reasoning.models import (
    ContextBundle,
    DomainProfile,
    EvidenceRegistry,
    ExecutionPlan,
    QueryFrame,
)
from cyber_exposure.reasoning.store_guard import store_call

logger = logging.getLogger(__name__)

FINDINGS_FETCH_LIMIT = 10
WINDOW_EVENTS_LIMIT = 50
PRIOR_CONCLUSIONS_LIMIT = 5
RECENT_ENTITY_SCAN_LIMIT = 25

_EPOCH = datetime.min.replace(tzinfo=timezone.utc)


def parse_iso(value: Any) -> datetime | None:
    """Timestamp strings arrive in mixed ISO shapes ('Z' vs '+00:00'), so
    ordering must happen on parsed datetimes, never on raw strings."""
    if not value:
        return None
    text = str(value)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def event_timestamp(event: dict[str, Any]) -> datetime:
    return parse_iso(event.get("timestamp")) or _EPOCH


class ContextGatherer:
    """Fetches per-scope ContextBundles and populates the EvidenceRegistry."""

    def __init__(
        self,
        profile: DomainProfile,
        valkey: Any,
        monitoring_url: str,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._profile = profile
        self._valkey = valkey
        self._monitoring_url = monitoring_url.rstrip("/")
        self._http_client = http_client

    # -- individual fetchers (each fail-soft) --------------------------------

    async def fetch_findings(
        self,
        entity_identifier: str | None,
        since: str | None = None,
        limit: int = FINDINGS_FETCH_LIMIT,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if entity_identifier:
            params["entity_identifier"] = entity_identifier
        if since:
            params["since"] = since
        try:
            if self._http_client is not None:
                resp = await self._http_client.get(f"{self._monitoring_url}/findings", params=params)
            else:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    resp = await client.get(f"{self._monitoring_url}/findings", params=params)
            if resp.status_code == 200:
                findings = resp.json().get("findings", [])
                findings.sort(key=lambda f: f.get("detected_at") or "", reverse=True)
                return findings
        except Exception:
            logger.warning("Could not fetch findings (entity=%s)", entity_identifier)
        return []

    async def fetch_finding(self, finding_id: str) -> dict[str, Any] | None:
        """Fetch one finding by id (a FeedbackDirective's add_finding_ids) —
        same fail-soft contract as fetch_findings."""
        url = f"{self._monitoring_url}/findings/{finding_id}"
        try:
            if self._http_client is not None:
                resp = await self._http_client.get(url)
            else:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    resp = await client.get(url)
            if resp.status_code == 200:
                payload = resp.json()
                if isinstance(payload, dict) and payload.get("finding_id"):
                    return payload
        except Exception:
            logger.warning("Could not fetch finding %s", finding_id)
        return None

    async def _read_key(self, key: str) -> dict[str, Any]:
        try:
            return await store_call(self._valkey.read(key), {}) or {}
        except Exception:
            logger.warning("Could not read %s", key)
            return {}

    async def fetch_core_entity(self, entity_id: str) -> dict[str, Any]:
        return await self._read_key(f"entity:{entity_id}")

    async def fetch_baseline(self, entity_id: str) -> dict[str, Any]:
        return await self._read_key(f"entity:baseline:{entity_id}")

    async def fetch_domain_context(self, entity_id: str) -> dict[str, Any]:
        return await self._read_key(self._profile.entity_key(entity_id))

    async def fetch_window_events(
        self,
        since: datetime | None = None,
        entity_id: str | None = None,
        stream: str | None = None,
        limit: int = WINDOW_EVENTS_LIMIT,
    ) -> list[dict[str, Any]]:
        """The domain rolling window is one hash: field=event_id, value=event.
        In the demo the simulator materializes it; a Kafka consumer on
        deepsense.events.normalized can populate the same key later (M3)."""
        window = await self._read_key(self._profile.window_key())
        events = [e for e in window.values() if isinstance(e, dict)]
        if since is not None:
            events = [e for e in events if event_timestamp(e) >= since]
        if entity_id:
            events = [e for e in events if e.get("entity_identifier") == entity_id]
        if stream:
            events = [e for e in events if e.get("source_domain") == stream]
        events.sort(key=event_timestamp, reverse=True)
        return events[:limit]

    async def fetch_prior_conclusions(
        self, entity_id: str | None = None, limit: int = PRIOR_CONCLUSIONS_LIMIT
    ) -> list[dict[str, Any]]:
        try:
            filters: dict[str, Any] = {}
            rows = await store_call(
                self._valkey.query(self._profile.conclusion_pattern(), filters, limit=50), []
            )
        except Exception:
            logger.warning("Could not query prior conclusions")
            return []
        if entity_id:
            rows = [
                r for r in rows if entity_id in (r.get("entity_identifiers") or [])
            ]
        rows.sort(key=lambda r: str(r.get("created_at", "")), reverse=True)
        return rows[:limit]

    async def scan_recent_entities(self, limit: int = 3) -> list[str]:
        """No-entity fallback: the most recently active entities in the
        domain context store, ranked by last_seen_at."""
        try:
            rows = await store_call(
                self._valkey.query(
                    self._profile.entity_pattern(), {}, limit=RECENT_ENTITY_SCAN_LIMIT
                ),
                [],
            )
        except Exception:
            logger.warning("Could not scan recent entities")
            return []
        rows.sort(key=lambda r: str(r.get("last_seen_at", "")), reverse=True)
        return [r["entity_id"] for r in rows if r.get("entity_id")][:limit]

    # -- registry -------------------------------------------------------------

    @staticmethod
    def register_findings(registry: EvidenceRegistry, findings: list[dict[str, Any]]) -> None:
        for f in findings:
            finding_id = str(f.get("finding_id", ""))
            confirmed = f.get("confirmed") is True
            prefix = "[OPERATOR-CONFIRMED] " if confirmed else ""
            registry.add(
                finding_id,
                "finding",
                f"{prefix}{f.get('finding_type', 'finding')} "
                f"({f.get('severity') or 'n/a'}): {f.get('reasoning_narrative', '')}",
            )
            if confirmed and finding_id:
                registry.confirmed_finding_ids.add(finding_id)
            registry.note_finding_confidence(f.get("confidence_score"))
            registry.note_finding_severity(f.get("severity"))
            for event_id in f.get("source_event_ids") or []:
                registry.add(str(event_id), "event", "referenced by finding "
                             f"{f.get('finding_id', '')}")
            if f.get("trigger_event_id"):
                registry.add(
                    str(f["trigger_event_id"]),
                    "event",
                    f"trigger of finding {f.get('finding_id', '')}",
                )

    @staticmethod
    def register_domain_context(registry: EvidenceRegistry, context: dict[str, Any]) -> None:
        for det in context.get("recent_detections") or []:
            if isinstance(det, dict):
                registry.add(
                    str(det.get("event_id", "")),
                    "pod_result",
                    f"{det.get('pod_type', 'pod')}: {det.get('summary', '')}",
                )

    @staticmethod
    def register_events(registry: EvidenceRegistry, events: list[dict[str, Any]]) -> None:
        for e in events:
            registry.add(
                str(e.get("event_id", "")),
                "event",
                f"{e.get('event_type', 'event')} from {e.get('source_id', '?')} "
                f"at {e.get('timestamp', '?')}",
            )

    @staticmethod
    def register_conclusions(
        registry: EvidenceRegistry, conclusions: list[dict[str, Any]]
    ) -> None:
        """Prior conclusions register as re-evaluable WORKING conclusions —
        framing that invites revision instead of narrative anchoring."""
        for c in conclusions:
            confidence = c.get("confidence_score")
            conf_text = f"{confidence:.2f}" if isinstance(confidence, (int, float)) else "?"
            registry.add(
                str(c.get("conclusion_id", "")),
                "conclusion",
                f"working conclusion ({c.get('origin', 'watch')}, "
                f"{c.get('created_at', '?')}, conf {conf_text}) — re-evaluate "
                f"against current evidence: {str(c.get('answer', ''))[:160]}",
            )

    # -- orchestrated gather ---------------------------------------------------

    async def gather(
        self, frame: QueryFrame, plan: ExecutionPlan
    ) -> tuple[list[ContextBundle], EvidenceRegistry]:
        registry = EvidenceRegistry()
        window_since = frame.time_window_start or (
            datetime.now(tz=timezone.utc) - timedelta(seconds=self._profile.window.span_seconds)
        )

        bundles: list[ContextBundle] = []
        for scope in plan.scopes:
            findings = await self.fetch_findings(scope.entity)
            core_entity: dict[str, Any] = {}
            baseline: dict[str, Any] = {}
            domain_context: dict[str, Any] = {}
            if scope.entity:
                core_entity = await self.fetch_core_entity(scope.entity)
                baseline = await self.fetch_baseline(scope.entity)
                domain_context = await self.fetch_domain_context(scope.entity)
            window_events = await self.fetch_window_events(
                since=window_since, entity_id=scope.entity, stream=scope.stream
            )
            prior = await self.fetch_prior_conclusions(scope.entity)

            self.register_findings(registry, findings)
            self.register_domain_context(registry, domain_context)
            self.register_events(registry, window_events)
            self.register_conclusions(registry, prior)

            bundles.append(
                ContextBundle(
                    scope_key=scope.scope_key,
                    entity=scope.entity,
                    stream=scope.stream,
                    findings=findings,
                    core_entity=core_entity,
                    baseline=baseline,
                    domain_context=domain_context,
                    window_events=window_events,
                    prior_conclusions=prior,
                )
            )
        return bundles, registry
