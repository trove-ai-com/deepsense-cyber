"""Seeder: writes a ScenarioBuild into the stores exactly where upstream
components would have written it.

Playing the core's role (Valkey writes) is the point of the simulation — the
reasoning agent itself never writes core storage. Findings go to the core-sim
API (POST /_sim/load) so GET /findings serves them. tick() re-emits selected
events with fresh ids and now-timestamps so the watch loop fires live.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx

from cyber_exposure.simulation.scenario import ScenarioBuild

logger = logging.getLogger(__name__)


class ScenarioSeeder:
    def __init__(
        self,
        valkey: Any,
        raw_valkey: Any | None = None,
        core_sim_url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        """valkey: a ValkeyClient-compatible object (write/read/query) —
        writes go through it so hash-field JSON encoding matches what the
        reasoning agent reads back. raw_valkey: optional raw valkey.asyncio
        client used only for admin ops (scan/delete on --reset)."""
        self._valkey = valkey
        self._raw = raw_valkey
        self._core_sim_url = core_sim_url.rstrip("/") if core_sim_url else None
        self._http_client = http_client

    # -- keys -------------------------------------------------------------------

    @staticmethod
    def _window_key(domain: str) -> str:
        return f"domain:{domain}:window"

    @staticmethod
    def _domain_entity_key(domain: str, entity: str) -> str:
        return f"domain:{domain}:entity:{entity}"

    @staticmethod
    def _watermark_key(domain: str) -> str:
        return f"domain:{domain}:reasoning:watermark"

    # -- reset --------------------------------------------------------------------

    async def reset(self, build: ScenarioBuild) -> None:
        """Deletes the scenario's domain namespace + seeded core keys. Needs
        the raw client; skipped (with a warning) when one wasn't provided."""
        if self._raw is None:
            logger.warning("No raw Valkey client; skipping reset")
            return
        patterns = [f"domain:{build.domain}:*"]
        keys: list[str] = []
        for pattern in patterns:
            cursor = 0
            while True:
                cursor, found = await self._raw.scan(cursor=cursor, match=pattern, count=200)
                keys.extend(found)
                if cursor == 0:
                    break
        for entity in build.entity_ids:
            keys.extend([f"entity:{entity}", f"entity:baseline:{entity}"])
        if keys:
            await self._raw.delete(*keys)
        logger.info("Reset %d key(s) for domain=%s", len(keys), build.domain)

    # -- seed ---------------------------------------------------------------------

    async def seed(
        self,
        build: ScenarioBuild,
        reset: bool = False,
        watermark: str = "events-max",
    ) -> dict[str, Any]:
        """watermark: 'events-max' marks seeded history as already processed
        (watch mode only reacts to newer/tick events); 'none' leaves the
        watermark unset so the first watch tick sweeps the whole window."""
        if reset:
            await self.reset(build)

        domain = build.domain
        if build.window:
            await self._valkey.write(self._window_key(domain), build.window)
        for entity, doc in build.entity_docs.items():
            await self._valkey.write(f"entity:{entity}", doc)
        for entity, doc in build.baseline_docs.items():
            await self._valkey.write(f"entity:baseline:{entity}", doc)
        for entity, doc in build.domain_context_docs.items():
            await self._valkey.write(self._domain_entity_key(domain, entity), doc)

        if watermark == "events-max" and build.window:
            from cyber_exposure.reasoning.gather import event_timestamp

            max_ts = max(event_timestamp(e) for e in build.window.values()).isoformat()
            await self._valkey.write(self._watermark_key(domain), {"timestamp": max_ts})

        findings_loaded = await self._load_findings(build.findings)
        summary = {
            "scenario_id": build.scenario.scenario_id,
            "run_id": build.run_id,
            "domain": domain,
            "entities": build.entity_ids,
            "events": len(build.events),
            "findings": len(build.findings),
            "findings_loaded_to_core_sim": findings_loaded,
            "pod_results": len(build.pod_results),
        }
        logger.info("Seeded scenario: %s", summary)
        return summary

    async def _load_findings(self, findings: list[dict[str, Any]]) -> bool:
        if not self._core_sim_url or not findings:
            return False
        payload = {"findings": findings, "replace": True}
        try:
            if self._http_client is not None:
                resp = await self._http_client.post(
                    f"{self._core_sim_url}/_sim/load", json=payload
                )
            else:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    resp = await client.post(f"{self._core_sim_url}/_sim/load", json=payload)
            return resp.status_code == 200
        except Exception:
            logger.warning(
                "Could not load findings into core-sim at %s (is it running?)",
                self._core_sim_url,
            )
            return False

    # -- tick ----------------------------------------------------------------------

    async def tick(self, build: ScenarioBuild, refs: list[str] | None = None) -> list[str]:
        """Re-emits the given event refs as fresh events happening now:
        appends to the rolling window and folds them into the domain
        context, exactly as live upstream would. Returns new event ids.

        `refs` overrides the fixture's default tick_event_refs — used to
        fire a named alternate tick set (e.g. a scenario's
        revision_tick_event_refs, the belief-revision demo's benign
        counter-evidence) without reseeding."""
        refs = refs or build.scenario.tick_event_refs or [
            s.ref for s in build.scenario.events[-2:]
        ]
        now = datetime.now(tz=timezone.utc)
        domain = build.domain
        new_ids: list[str] = []

        for i, ref in enumerate(refs):
            template = build.events_by_ref.get(ref)
            if template is None:
                continue
            event = dict(template)
            event["event_id"] = str(uuid.uuid4())
            event["timestamp"] = (now).isoformat()
            event["ingested_at"] = now.isoformat()
            await self._valkey.write(self._window_key(domain), {event["event_id"]: event})
            new_ids.append(event["event_id"])

            entity = event["entity_identifier"]
            key = self._domain_entity_key(domain, entity)
            doc = await self._valkey.read(key) or {"entity_id": entity}
            detections = [
                {
                    "event_id": event["event_id"],
                    "pod_type": "event",
                    "source_id": event["source_id"],
                    "timestamp": event["timestamp"],
                    "summary": f"{event['event_type']} at "
                    f"{event.get('location') or event['source_id']}",
                }
            ] + (doc.get("recent_detections") or [])
            doc["recent_detections"] = detections[:20]
            doc["last_seen_at"] = event["timestamp"]
            await self._valkey.write(key, doc)

            entity_doc = await self._valkey.read(f"entity:{entity}") or {"entity_id": entity}
            entity_doc["last_seen_at"] = event["timestamp"]
            await self._valkey.write(f"entity:{entity}", entity_doc)

        logger.info("Tick emitted %d event(s): %s", len(new_ids), new_ids)
        return new_ids
