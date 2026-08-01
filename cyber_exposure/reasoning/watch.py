"""Watch mode: the continuous reasoning loop (white paper §5.1).

Every profile.window.interval_seconds the loop reads the domain rolling
window, and if events newer than the watermark exist it runs the shared
pipeline with the profile's standing questions (intent=surveillance).
Conclusions are deduplicated by signature (entity set + evidence set —
mirroring the monitoring agent's deviation_signature pattern) and persisted
to the domain-owned namespace only. Watermark + signatures are the loop's
memory; prior conclusions feed later Gather stages.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from cyber_exposure.reasoning.gather import event_timestamp, parse_iso
from cyber_exposure.reasoning.harness import ReasoningEngine

# Re-export: the signature helper moved to reasoning.memory (shared with the
# interactive persistence path).
from cyber_exposure.reasoning.memory import (  # noqa: F401
    conclusion_signature,
    persist_conclusion,
)
from cyber_exposure.reasoning.models import Conclusion, DomainProfile
from cyber_exposure.reasoning.store_guard import store_call

logger = logging.getLogger(__name__)

_ENTITY_CAP_PER_TICK = 3
# Quiet windows back off to interval*2 max — a live demo (and a live operator)
# should never wait more than ~2 intervals for the loop to notice new events.
_MAX_IDLE_BACKOFF_MULTIPLIER = 2


class WatchLoop:
    def __init__(self, engine: ReasoningEngine, valkey: Any) -> None:
        self._engine = engine
        self._valkey = valkey
        self._running = False
        self._idle_ticks = 0

    @property
    def profile(self) -> DomainProfile:
        return self._engine.profile

    async def start(self) -> None:
        self._running = True
        interval = self.profile.window.interval_seconds
        logger.info(
            "Watch loop started (domain=%s, interval=%ss)", self.profile.name, interval
        )
        while self._running:
            try:
                produced = await self.tick()
                self._idle_ticks = 0 if produced else self._idle_ticks + 1
            except Exception:
                logger.exception("Watch tick failed (domain=%s)", self.profile.name)
            backoff = min(1 + self._idle_ticks // 3, _MAX_IDLE_BACKOFF_MULTIPLIER)
            await asyncio.sleep(interval * backoff)

    async def stop(self) -> None:
        self._running = False
        logger.info("Watch loop stopped (domain=%s)", self.profile.name)

    # -- one sweep -------------------------------------------------------------

    async def _read_watermark(self) -> datetime:
        try:
            record = await store_call(self._valkey.read(self.profile.watermark_key()), None) or {}
            parsed = parse_iso(record.get("timestamp"))
            if parsed is not None:
                return parsed
        except Exception:
            logger.warning("Could not read watermark; using window span")
        return datetime.now(tz=timezone.utc) - timedelta(
            seconds=self.profile.window.span_seconds
        )

    async def _advance_watermark(self, timestamp: str) -> None:
        try:
            await store_call(
                self._valkey.write(self.profile.watermark_key(), {"timestamp": timestamp}), None
            )
        except Exception:
            logger.warning("Could not advance watermark")

    async def tick(self) -> Conclusion | None:
        """One sweep. Returns the persisted Conclusion, or None when the
        window was quiet / the conclusion was below threshold or duplicate."""
        watermark = await self._read_watermark()
        new_events = await self._engine.gatherer.fetch_window_events(since=watermark)
        new_events = [e for e in new_events if event_timestamp(e) > watermark]
        if not new_events:
            return None

        entities: list[str] = []
        for event in new_events:  # newest first
            entity = event.get("entity_identifier")
            if entity and entity not in entities:
                entities.append(entity)
        entities = entities[:_ENTITY_CAP_PER_TICK]

        question = " ".join(self.profile.standing_questions)
        conclusion = await self._engine.reason(
            question,
            entities=entities,
            intent="surveillance",
            window_start=watermark,
        )

        max_timestamp = max(event_timestamp(e) for e in new_events).isoformat()
        await self._advance_watermark(max_timestamp)

        # Threshold gate, evidence-signature dedup, stamps, and the fail-soft
        # write all live in memory.persist_conclusion (shared with the
        # interactive path). Watch keeps skip_degraded=False: a confident
        # degraded conclusion still persists (the --llm off demo beat).
        return await persist_conclusion(
            self._valkey,
            self.profile,
            conclusion,
            origin="watch",
            window_start=watermark.isoformat(),
            window_end=max_timestamp,
        )
