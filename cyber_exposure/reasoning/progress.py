"""Public, evidence-safe progress events for interactive reasoning.

These events intentionally describe work and outcomes without exposing model
scratchpads, prompts, or hidden chain-of-thought. They are a stable operator
contract, not a debug dump of a particular LLM backend.
"""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class CoreReasoningRole(BaseModel):
    """One user-visible role in the bounded reasoning pipeline."""

    model_config = ConfigDict(frozen=True)

    id: str
    label: str
    kind: Literal["deterministic", "llm", "hybrid"]
    responsibility: str
    conditional: bool = False


CORE_REASONING_ROLES = (
    CoreReasoningRole(
        id="query-interpreter",
        label="Query Interpreter",
        kind="hybrid",
        responsibility="Resolves entities, streams, intent, and the time window.",
    ),
    CoreReasoningRole(
        id="reasoning-orchestrator",
        label="Reasoning Orchestrator",
        kind="deterministic",
        responsibility="Selects a simple or bounded fan-out execution plan.",
    ),
    CoreReasoningRole(
        id="context-gatherer",
        label="Context Gatherer",
        kind="deterministic",
        responsibility="Loads findings, entity context, baselines, and recent events.",
    ),
    CoreReasoningRole(
        id="exposure-scorer",
        label="Exposure Scorer",
        kind="deterministic",
        responsibility="Scores the host's attack surface from open ports, weak configs, and CVEs — every factor cites an event id.",
        conditional=True,
    ),
    CoreReasoningRole(
        id="cve-correlator",
        label="CVE Correlator",
        kind="deterministic",
        responsibility="Matches service banners (product + version) to known CVEs; never invents a CVE id.",
        conditional=True,
    ),
    CoreReasoningRole(
        id="scoped-analyst",
        label="Scoped Analysts",
        kind="llm",
        responsibility="Analyze one entity or stream each when fan-out is useful.",
        conditional=True,
    ),
    CoreReasoningRole(
        id="reasoning-synthesizer",
        label="Reasoning Synthesizer",
        kind="llm",
        responsibility="Combines grounded context and analyst reports into one answer.",
    ),
    CoreReasoningRole(
        id="evidence-verifier",
        label="Evidence Verifier",
        kind="deterministic",
        responsibility="Drops unknown citations and clamps confidence to known evidence.",
    ),
)


class ReasoningProgressEvent(BaseModel):
    """A safe lifecycle update suitable for direct operator display."""

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    request_id: str
    stage: Literal["frame", "plan", "gather", "analyze", "synthesize", "verify"]
    status: Literal["started", "progress", "completed", "skipped", "failed"]
    agent: str
    agent_kind: Literal["deterministic", "llm", "hybrid"]
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    duration_ms: int | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(tz=timezone.utc))


ProgressCallback = Callable[[ReasoningProgressEvent], Awaitable[None]]


async def emit_progress(
    callback: ProgressCallback | None,
    request_id: str,
    *,
    stage: Literal["frame", "plan", "gather", "analyze", "synthesize", "verify"],
    status: Literal["started", "progress", "completed", "skipped", "failed"],
    agent: str,
    agent_kind: Literal["deterministic", "llm", "hybrid"],
    summary: str,
    details: dict[str, Any] | None = None,
    duration_ms: int | None = None,
) -> None:
    if callback is None:
        return
    await callback(
        ReasoningProgressEvent(
            request_id=request_id,
            stage=stage,
            status=status,
            agent=agent,
            agent_kind=agent_kind,
            summary=summary,
            details=details or {},
            duration_ms=duration_ms,
        )
    )
