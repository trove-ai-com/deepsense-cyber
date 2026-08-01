"""The reasoning harness: Frame -> Plan -> Gather -> Analyze -> Synthesize -> Verify.

The loop is owned by deterministic code; LLMs reason inside bounded, scoped
calls (no unbounded ReAct loop). Sub-agent fan-out is an explicit, testable
policy decision made by plan_execution(), not an LLM tool call: simple
questions run single-pass, complex ones spawn parallel scoped analysts, and
the whole Analyze stage degrades gracefully per-scope.

Feedback loop (spec011): the stages run under a small driver that consults a
routing function at every stage boundary. A FeedbackDirective — from a human
(mid-run chat or post-hoc refine) or from the bounded self-critique pass —
re-enters the pipeline at its target stage, discarding and recomputing
everything that stage and later stages own (fresh EvidenceRegistry on a
Gather re-entry, so corrected-away evidence can never stay citable). With no
directives and self-critique off, the driver is a single linear pass emitting
exactly the same progress stream as before the refactor
(tests/unit/test_reasoning_parity.py pins this).
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import httpx

from cyber_exposure.reasoning.critique import critique_conclusion
from cyber_exposure.reasoning.cve import match_cves, render_cves
from cyber_exposure.reasoning.exposure import render_exposure, score_exposure
from cyber_exposure.reasoning.gather import ContextGatherer
from cyber_exposure.reasoning.llm import (
    LlmCallStats,
    ReasoningRunConfig,
    collect_llm_stats,
    invoke_llm_json,
    llm_disabled,
    reset_run_config,
    set_run_config,
)
from cyber_exposure.reasoning.models import (
    SEVERITY_ORDER,
    AnalystReport,
    Conclusion,
    ContextBundle,
    DomainProfile,
    ExecutionPlan,
    FeedbackDirective,
    QueryFrame,
    ScopedTask,
    normalize_severity,
)
from cyber_exposure.reasoning.progress import ProgressCallback, emit_progress
from cyber_exposure.reasoning.synthesize import (
    analyst_system_prompt,
    analyst_user_prompt,
    audit_claims,
    compose_fallback,
    parse_analyst_report,
    parse_draft_conclusion,
    synthesis_user_prompt,
    synthesizer_system_prompt,
    verify,
)
from cyber_exposure.reasoning.timeline import (
    build_timeline,
    detect_motifs,
    format_span,
    render_timeline,
    timeline_summary,
)

logger = logging.getLogger(__name__)

FANOUT_ENV = "DEEPSENSE_REASONING_FANOUT"
LLM_EXTRACTION_ENV = "DEEPSENSE_REASONING_LLM_EXTRACTION"
LLM_BACKEND_ENV = "DEEPSENSE_LLM_BACKEND"
ANTHROPIC_API_KEY_ENV = "ANTHROPIC_API_KEY"
SELF_CRITIQUE_ENV = "DEEPSENSE_REASONING_SELF_CRITIQUE"
MAX_REFINE_ROUNDS_ENV = "DEEPSENSE_REASONING_MAX_REFINE_ROUNDS"

_SIMPLE_MODE_ENTITY_CAP = 3
# Below this many registered evidence items, a named-entity question is
# "thin" enough to warrant one deterministic expansion round (finding 9).
_THIN_EVIDENCE_THRESHOLD = 3
# Severity-rank divergence that counts as a contradiction signal (finding 8).
_TENSION_SEVERITY_GAP = 2
# Bound on how many additional identities deterministic entity-linking (B.2)
# will fold into the timeline filter from a single question — caps transitive
# expansion through chained multi-entity correlation findings.
_MAX_LINKED_ENTITIES = 3
# Full-rolling-window fetch for the cross-stream timeline (build_timeline's
# stratified cap keeps the prompt/trace payload bounded regardless).
_TIMELINE_FETCH_LIMIT = 100
_COMPARATIVE_WORDS = (
    "compare", "compared", "versus", "vs ", "across", "baseline", "trend",
    "history", "historical", "usual", "normally", "pattern",
)

# Driver stages in execution order. "plan" is the re-entry point for a
# "gather"-targeted directive: plan is pure and cheap, and a correction that
# changed entities/streams must be able to change the scopes it gathers.
_STAGE_ORDER = {"frame": 0, "plan": 1, "gather": 2, "synthesize": 3, "done": 4}
_REENTRY_STAGE = {"frame": "frame", "gather": "plan", "synthesize": "synthesize"}
# Self-critique budget (per run, across reason+refine turns). Human directives
# have their own generous hard backstop so a misbehaving client can't loop a
# run forever.
_DEFAULT_MAX_REFINE_ROUNDS = 1
_MAX_TOTAL_REDIRECTS = 8


class CheckpointProceed:
    """Sentinel the API puts on a live run's feedback inbox when the operator
    approves the interim-finding checkpoint. Anything on the inbox that is not
    a FeedbackDirective is ignored by the stage router, so this can never be
    mistaken for a correction."""


def self_critique_enabled() -> bool:
    """Bounded automatic self-critique (spec011 phase 4). Off by default:
    without an objective oracle a critique loop can manufacture confidence,
    so it only ever fires on genuinely-new gatherable evidence (critique.py)
    and only when explicitly enabled."""
    return os.getenv(SELF_CRITIQUE_ENV, "0") == "1"


def max_refine_rounds() -> int:
    try:
        return max(0, int(os.getenv(MAX_REFINE_ROUNDS_ENV, str(_DEFAULT_MAX_REFINE_ROUNDS))))
    except ValueError:
        return _DEFAULT_MAX_REFINE_ROUNDS


# ---------------------------------------------------------------------------
# Frame helpers (deterministic-first extraction chain)
# ---------------------------------------------------------------------------


def extract_entities(question: str, profile: DomainProfile) -> list[str]:
    """Multi-entity extraction via the profile's patterns, order-preserving."""
    seen: list[str] = []
    for pattern in profile.entity_patterns:
        for match in re.findall(pattern, question):
            value = match if isinstance(match, str) else match[0]
            if value and value not in seen:
                seen.append(value)
    return seen


def detect_streams(question: str, profile: DomainProfile) -> list[str]:
    lowered = question.lower()
    streams = [
        stream
        for stream, keywords in profile.stream_keywords.items()
        if any(keyword in lowered for keyword in keywords)
    ]
    return streams


def _comparative_intent(question: str) -> bool:
    lowered = question.lower()
    return any(word in lowered for word in _COMPARATIVE_WORDS)


def backend_supports_fanout() -> bool:
    """Fan-out multiplies LLM calls, so it is only worth it on fast backends
    with reliable JSON output. DEEPSENSE_REASONING_FANOUT=0/1 overrides."""
    override = os.getenv(FANOUT_ENV)
    if override == "0":
        return False
    if override == "1":
        return True
    backend = os.getenv(LLM_BACKEND_ENV, "claude").lower()
    if backend == "claude":
        # Without an API key the claude backend runs through the CLI-OAuth
        # runner at 10-30s per call — too slow to multiply.
        return bool(os.getenv(ANTHROPIC_API_KEY_ENV))
    if backend == "vllm":
        return True
    return False  # ollama (weak JSON discipline), codex (tool-free, slow)


def fanout_capability() -> dict[str, Any]:
    """Report whether scoped-analyst fan-out will run on the current backend,
    and why — surfaced by /ready so the UI can warn when a comparative or
    multi-stream question would silently degrade to SIMPLE.

    Fan-out is a latency policy, not a capability limit: the concurrency
    semaphore in llm.py already runs scoped analysts in parallel, so
    DEEPSENSE_REASONING_FANOUT=1 forces it on any backend (on the OAuth CLI the
    N analysts overlap, so wall-clock stays close to a single call)."""
    override = os.getenv(FANOUT_ENV)
    disabled = llm_disabled()
    capable = backend_supports_fanout() and not disabled
    backend = os.getenv(LLM_BACKEND_ENV, "claude").lower()
    if disabled:
        reason = "LLM path disabled; every question runs the deterministic fallback."
    elif override == "1":
        reason = (
            "Fan-out forced on (DEEPSENSE_REASONING_FANOUT=1): comparative and "
            "multi-stream questions dispatch parallel scoped analysts."
        )
    elif override == "0":
        reason = "Fan-out forced off (DEEPSENSE_REASONING_FANOUT=0): every question runs single-pass."
    elif capable:
        reason = f"The {backend} backend fans out automatically for comparative and multi-stream questions."
    else:
        reason = (
            f"The {backend} OAuth backend runs single-pass by default (each call is too "
            "slow to multiply); set DEEPSENSE_REASONING_FANOUT=1 to force parallel scoped analysts."
        )
    return {"capable": capable, "forced": override == "1", "reason": reason}


def llm_extraction_enabled() -> bool:
    return os.getenv(LLM_EXTRACTION_ENV, "1") != "0" and not llm_disabled()


async def llm_extract_entities(question: str, profile: DomainProfile) -> list[str]:
    """Last-resort LLM extraction when patterns miss. Fail-soft to []."""
    try:
        payload = await invoke_llm_json(
            agent_name=f"{profile.name}-entity-extractor",
            system_prompt=(
                "Extract entity identifiers (tracked people, devices, hosts, or "
                "accounts) from the operator question. Respond with ONLY one JSON "
                'object: {"entities": ["<identifier>", ...]} — an empty list when '
                "the question names no specific entity."
            ),
            user_prompt=question,
            parse_fn=parse_analyst_report,
        )
        entities = payload.get("entities", [])
        return [str(e) for e in entities if e][:5]
    except Exception:
        logger.warning("LLM entity extraction failed; falling back to recent scan")
        return []


# ---------------------------------------------------------------------------
# Plan (pure policy code)
# ---------------------------------------------------------------------------


def plan_execution(
    frame: QueryFrame, profile: DomainProfile, fanout_capable: bool
) -> ExecutionPlan:
    entities = list(frame.entities)
    streams = list(frame.streams)

    fanout_wanted = (
        len(entities) >= 2 or len(streams) >= 2 or _comparative_intent(frame.question)
    )
    use_fanout = fanout_wanted and fanout_capable and profile.fanout.enabled

    scopes: list[ScopedTask] = []
    if entities and use_fanout and len(streams) >= 2 and len(entities) == 1:
        scopes = [
            ScopedTask(
                scope_key=f"entity:{entities[0]}|stream:{stream}",
                entity=entities[0],
                stream=stream,
                description=f"Assess {entities[0]} within the {stream} stream",
            )
            for stream in streams
        ]
    elif entities:
        cap = profile.fanout.max_scopes if use_fanout else _SIMPLE_MODE_ENTITY_CAP
        scopes = [
            ScopedTask(
                scope_key=f"entity:{entity}",
                entity=entity,
                description=f"Assess entity {entity} across all streams",
            )
            for entity in entities[:cap]
        ]
    else:
        scopes = [
            ScopedTask(scope_key="global", description="Assess recent domain activity")
        ]

    scopes = scopes[: profile.fanout.max_scopes]
    if use_fanout and len(scopes) < 2:
        use_fanout = False  # nothing to parallelize

    reason = (
        f"entities={len(entities)} streams={len(streams)} "
        f"comparative={_comparative_intent(frame.question)} "
        f"fanout_capable={fanout_capable}"
    )
    return ExecutionPlan(
        mode="FANOUT" if use_fanout else "SIMPLE", scopes=scopes, reason=reason
    )


# ---------------------------------------------------------------------------
# Analyze (parallel scoped analysts; per-scope degradation)
# ---------------------------------------------------------------------------


def _degraded_report(bundle: ContextBundle) -> AnalystReport:
    notable = [str(f.get("finding_id", "")) for f in bundle.findings[:3]]
    notable += [str(e.get("event_id", "")) for e in bundle.window_events[:2]]
    return AnalystReport(
        scope_key=bundle.scope_key,
        assessment=(
            f"Deterministic summary: {len(bundle.findings)} finding(s), "
            f"{len(bundle.window_events)} recent event(s)"
            + (f" for {bundle.entity}" if bundle.entity else "")
            + "."
        ),
        notable_evidence_ids=[n for n in notable if n],
        deviations_vs_baseline=[],
        status="degraded",
    )


async def run_analysts(
    frame: QueryFrame,
    bundles: list[ContextBundle],
    profile: DomainProfile,
    *,
    progress: ProgressCallback | None = None,
    request_id: str = "",
) -> list[AnalystReport]:
    async def _one(bundle: ContextBundle) -> AnalystReport:
        agent_name = f"{profile.name}-analyst-{bundle.scope_key}"
        started = time.monotonic()
        await emit_progress(
            progress,
            request_id,
            stage="analyze",
            status="started",
            agent=agent_name,
            agent_kind="llm",
            summary=f"Analyzing scoped context for {bundle.scope_key}.",
            details={
                "scope": bundle.scope_key,
                "findings": len(bundle.findings),
                "events": len(bundle.window_events),
            },
        )
        payload = await invoke_llm_json(
            agent_name=agent_name,
            system_prompt=analyst_system_prompt(profile),
            user_prompt=analyst_user_prompt(bundle, frame),
            parse_fn=parse_analyst_report,
        )
        report = AnalystReport(
            scope_key=bundle.scope_key,
            assessment=str(payload.get("assessment", "")),
            notable_evidence_ids=[str(i) for i in payload.get("notable_evidence_ids", [])],
            deviations_vs_baseline=[
                str(d) for d in payload.get("deviations_vs_baseline", [])
            ],
            status="ok",
        )
        await emit_progress(
            progress,
            request_id,
            stage="analyze",
            status="completed",
            agent=agent_name,
            agent_kind="llm",
            summary=f"Completed scoped analysis for {bundle.scope_key}.",
            details={
                "scope": bundle.scope_key,
                "evidence_found": len(report.notable_evidence_ids),
                "deviations_found": len(report.deviations_vs_baseline),
                # Surface the analyst's actual reasoning (structured, evidence-safe)
                # so the UI can show per-agent thinking, not just a count.
                "assessment": report.assessment,
                "deviations": report.deviations_vs_baseline,
                "notable_evidence_ids": report.notable_evidence_ids,
            },
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        return report

    results = await asyncio.gather(
        *(_one(bundle) for bundle in bundles), return_exceptions=True
    )
    reports: list[AnalystReport] = []
    for bundle, result in zip(bundles, results):
        if isinstance(result, AnalystReport):
            reports.append(result)
        else:
            logger.warning("Analyst for %s failed: %s", bundle.scope_key, result)
            report = _degraded_report(bundle)
            reports.append(report)
            await emit_progress(
                progress,
                request_id,
                stage="analyze",
                status="failed",
                agent=f"{profile.name}-analyst-{bundle.scope_key}",
                agent_kind="llm",
                summary=(
                    f"Scoped analyst for {bundle.scope_key} failed; "
                    "using an evidence-derived summary for that scope."
                ),
                details={"scope": bundle.scope_key, "fallback": "deterministic"},
            )
    return reports


# ---------------------------------------------------------------------------
# Run state (the mutable carry the stage driver threads between checkpoints)
# ---------------------------------------------------------------------------


@dataclass
class RunState:
    """Everything one reasoning run accumulates, grouped by owning stage, so a
    FeedbackDirective can re-enter the pipeline at a stage boundary and
    recompute exactly the fields that stage (and later stages) own."""

    request_id: str
    question: str
    entity_id: str | None = None
    entities_arg: list[str] | None = None
    intent: str = "qa"
    window_start: datetime | None = None
    window_end: datetime | None = None
    started: float = 0.0
    llm_stats: LlmCallStats | None = None
    # Frame / plan
    frame: QueryFrame | None = None
    plan: ExecutionPlan | None = None
    streams_override: list[str] | None = None
    extraction_override: str | None = None
    # Gather
    bundles: list[ContextBundle] = field(default_factory=list)
    registry: Any = None
    timeline_entries: list[dict[str, Any]] = field(default_factory=list)
    motifs: list[dict[str, Any]] = field(default_factory=list)
    timeline_payload: dict[str, Any] | None = None
    # Deterministic cyber-domain analyzers (computed pre-LLM in _stage_gather,
    # cited like any other evidence — see exposure.py / cve.py).
    exposure: dict[str, Any] | None = None
    cves: list[dict[str, Any]] = field(default_factory=list)
    linked_entities: list[str] = field(default_factory=list)
    gather_rounds: int = 1
    expansion_reason: str | None = None
    extra_finding_ids: list[str] = field(default_factory=list)
    # Analyze / synthesize / verify
    reports: list[AnalystReport] = field(default_factory=list)
    # True once Analyze has run (or been skipped) for the current frame+bundles;
    # lets a synthesize-only re-entry reuse the reports instead of re-fanning out.
    reports_valid: bool = False
    conclusion: Conclusion | None = None
    degraded_reason: str | None = None
    citations_proposed: int | None = None
    citations_dropped: int | None = None
    unsupported_claims: list[str] | None = None
    unverified_figures: list[str] | None = None
    guidance_notes: list[str] = field(default_factory=list)
    # Bookkeeping
    llm_calls: int = 0
    round: int = 1
    refine_rounds: int = 0
    critique_rounds: int = 0
    directives: list[FeedbackDirective] = field(default_factory=list)
    # Interim-finding checkpoint (operator review at gather→synthesize):
    # whether to hold for review (an INDEFINITE hold — released only by
    # operator approval or a correction, never by a timer), whether the hold
    # already happened (at most once per run), and how it resolved.
    checkpoint: bool = False
    checkpoint_done: bool = False
    checkpoint_outcome: str | None = None


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------


class ReasoningEngine:
    """One profile-configured reasoning engine serving both execution modes."""

    def __init__(
        self,
        profile: DomainProfile,
        valkey: Any,
        monitoring_url: str,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.profile = profile
        self._gatherer = ContextGatherer(profile, valkey, monitoring_url, http_client)

    @property
    def gatherer(self) -> ContextGatherer:
        return self._gatherer

    async def _frame(
        self,
        question: str,
        entity_id: str | None,
        entities: list[str] | None,
        intent: str,
        window_start: datetime | None,
        window_end: datetime | None,
    ) -> tuple[QueryFrame, int]:
        llm_calls = 0
        if entity_id:
            resolved, method = [entity_id], "explicit"
        elif entities is not None:
            resolved, method = list(entities), "window"
        else:
            resolved = extract_entities(question, self.profile)
            method = "pattern"
            if not resolved and intent == "qa" and llm_extraction_enabled():
                resolved = await llm_extract_entities(question, self.profile)
                llm_calls += 1
                method = "llm"
            if not resolved:
                resolved = await self._gatherer.scan_recent_entities()
                method = "recent_scan"

        start = window_start or (
            datetime.now(tz=timezone.utc)
            - timedelta(seconds=self.profile.window.span_seconds)
        )
        frame = QueryFrame(
            question=question,
            intent=intent,  # type: ignore[arg-type]
            entities=resolved,
            streams=detect_streams(question, self.profile),
            time_window_start=start,
            time_window_end=window_end,
            extraction_method=method,
        )
        return frame, llm_calls

    async def reason(
        self,
        question: str,
        entity_id: str | None = None,
        entities: list[str] | None = None,
        intent: str = "qa",
        window_start: datetime | None = None,
        window_end: datetime | None = None,
        progress: ProgressCallback | None = None,
        request_id: str | None = None,
        model: str | None = None,
        effort: str | None = None,
        feedback_inbox: asyncio.Queue | None = None,
        self_critique: bool | None = None,
        run_state: dict[str, RunState] | None = None,
        checkpoint: bool = False,
    ) -> Conclusion:
        # One stats accumulator per pipeline run: every invoke_llm_json made
        # anywhere inside (extraction, analysts, synthesis) lands here.
        with collect_llm_stats() as llm_stats:
            token = set_run_config(ReasoningRunConfig(model=model, effort=effort))
            try:
                state = RunState(
                    request_id=request_id or str(uuid4()),
                    question=question,
                    entity_id=entity_id,
                    entities_arg=entities,
                    intent=intent,
                    window_start=window_start,
                    window_end=window_end,
                    started=time.monotonic(),
                    llm_stats=llm_stats,
                    checkpoint=checkpoint,
                )
                if run_state is not None:
                    # Hand the carry to the caller (the API's post-hoc run
                    # cache) keyed by request id, so /reason/refine can
                    # re-enter this exact run later.
                    run_state[state.request_id] = state
                await self._drive(state, "frame", progress, feedback_inbox, self_critique)
                return state.conclusion
            finally:
                reset_run_config(token)

    async def refine(
        self,
        state: RunState,
        directive: FeedbackDirective,
        *,
        progress: ProgressCallback | None = None,
        feedback_inbox: asyncio.Queue | None = None,
        self_critique: bool | None = None,
        model: str | None = None,
        effort: str | None = None,
    ) -> Conclusion:
        """Post-hoc re-entry (spec011 phase 1): apply one human directive to a
        finished run's carried state and re-run from its target stage. The new
        conclusion supersedes the prior one (revises_conclusion_ids), so the
        compounding-memory panel shows a revision, not a duplicate."""
        prior_id = state.conclusion.conclusion_id if state.conclusion else None
        with collect_llm_stats() as llm_stats:
            token = set_run_config(ReasoningRunConfig(model=model, effort=effort))
            try:
                state.llm_stats = llm_stats
                state.started = time.monotonic()
                target = self._apply_directive(state, directive)
                entry = _REENTRY_STAGE[target]
                state.round += 1
                state.refine_rounds += 1
                await self._emit_redirect(
                    self._with_round(progress, state), state, directive, jumped=True
                )
                self._reset_from(state, entry)
                await self._drive(state, entry, progress, feedback_inbox, self_critique)
            finally:
                reset_run_config(token)
        conclusion = state.conclusion
        if prior_id and prior_id not in conclusion.revises_conclusion_ids:
            conclusion.revises_conclusion_ids = [
                *conclusion.revises_conclusion_ids,
                prior_id,
            ]
        return conclusion

    # -- stage driver ---------------------------------------------------------

    async def _drive(
        self,
        state: RunState,
        entry_stage: str,
        progress: ProgressCallback | None,
        feedback_inbox: asyncio.Queue | None,
        self_critique: bool | None,
    ) -> None:
        progress = self._with_round(progress, state)
        critique_on = (
            self_critique if self_critique is not None else self_critique_enabled()
        )
        stage = entry_stage
        while stage != "done":
            if stage == "frame":
                await self._stage_frame(state, progress)
                nxt = "plan"
            elif stage == "plan":
                await self._stage_plan(state, progress)
                nxt = "gather"
            elif stage == "gather":
                await self._stage_gather(state, progress)
                await self._checkpoint(state, progress, feedback_inbox)
                nxt = "synthesize"
            else:
                await self._stage_synthesize(state, progress)
                nxt = "done"
            stage = await self._route(state, nxt, feedback_inbox, critique_on, progress)
        state.conclusion.execution_trace = self._trace(state)

    @staticmethod
    def _with_round(
        progress: ProgressCallback | None, state: RunState
    ) -> ProgressCallback | None:
        """Stamp refine-round events with their round number so the UI can
        group them; round-1 events stay exactly as they always were."""
        if progress is None:
            return None

        async def wrapped(event: Any) -> None:
            if state.round > 1:
                event.details.setdefault("round", state.round)
            await progress(event)

        return wrapped

    @staticmethod
    def _analysis_text(state: RunState) -> str:
        """The deterministic pre-LLM analysis block handed to the synthesizer
        (and the claims audit): cross-stream timeline + motifs, plus the
        cyber-domain attack-surface score and grounded CVE matches. Every line
        cites an event id already in the registry, so anything the model repeats
        from here stays grounded."""
        parts = [
            render_timeline(state.timeline_entries, state.motifs),
            render_exposure(state.exposure),
            render_cves(state.cves),
        ]
        return "\n\n".join(p for p in parts if p)

    @staticmethod
    def _interim_report(state: RunState) -> dict[str, Any]:
        """A concise, operator-facing brief of the interim finding — the
        substance behind the checkpoint one-liner, assembled from state the
        run already holds so the operator can decide approve-vs-correct
        WITHOUT waiting for the (expensive) synthesis call. Structured, not
        prose: scannable finding rows + timeline highlights the UI renders in
        the report modal.

        Caps keep the payload bounded on large runs; anything trimmed is
        reported via the `*_omitted` counts so the modal never implies it
        showed everything."""
        finding_cap = 12
        timeline_cap = 16

        rows: list[dict[str, Any]] = []
        for bundle in state.bundles:
            for f in bundle.findings:
                narrative = str(f.get("reasoning_narrative", "") or "").strip()
                rows.append(
                    {
                        "finding_id": str(f.get("finding_id", "")),
                        "finding_type": str(f.get("finding_type", "finding")),
                        "severity": normalize_severity(f.get("severity")),
                        "confidence": f.get("confidence_score"),
                        "entity": str(f.get("entity_identifier", "")),
                        "narrative": narrative[:240],
                        "trigger_event_id": str(f.get("trigger_event_id", "") or ""),
                    }
                )
        findings_omitted = max(0, len(rows) - finding_cap)
        rows = rows[:finding_cap]

        entries = state.timeline_entries
        # Prioritise the events that carry cross-stream meaning — stream
        # handoffs and motif members — then backfill with the rest in order.
        motif_event_ids = {
            eid for motif in state.motifs for eid in motif.get("event_ids", [])
        }
        ranked = sorted(
            range(len(entries)),
            key=lambda i: (
                0
                if (
                    entries[i]["stream_change"]
                    or entries[i]["event_id"] in motif_event_ids
                )
                else 1,
                i,
            ),
        )
        keep = sorted(ranked[:timeline_cap])
        highlights = [
            {
                "event_id": entries[i]["event_id"],
                "timestamp": entries[i]["timestamp"],
                "stream": entries[i]["stream"],
                "event_type": entries[i]["event_type"],
                "gap": (
                    format_span(entries[i]["gap_seconds"])
                    if entries[i]["gap_seconds"]
                    else ""
                ),
                "stream_change": entries[i]["stream_change"],
                "in_motif": entries[i]["event_id"] in motif_event_ids,
            }
            for i in keep
        ]

        motifs = [
            {
                "name": motif["name"],
                "chain": " → ".join(motif.get("event_types", [])),
                "span": format_span(motif["span_seconds"]),
                "streams": list(motif.get("streams", [])),
                "event_ids": list(motif.get("event_ids", [])),
            }
            for motif in state.motifs
        ]

        frame = state.frame
        entities = list(frame.entities) if frame else []
        streams = list(frame.streams) if frame else []
        plan_mode = state.plan.mode if state.plan else "FALLBACK"
        return {
            "plan": plan_mode,
            "entities": entities,
            "streams": streams,
            "linked_entities": list(state.linked_entities),
            "findings": rows,
            "findings_total": sum(len(b.findings) for b in state.bundles),
            "findings_omitted": findings_omitted,
            "timeline_summary": timeline_summary(entries, state.motifs),
            "timeline": highlights,
            "timeline_total": len(entries),
            "timeline_omitted": max(0, len(entries) - len(highlights)),
            "motifs": motifs,
            "exposure": state.exposure,
            "cves": state.cves,
        }

    async def _checkpoint(
        self,
        state: RunState,
        progress: ProgressCallback | None,
        feedback_inbox: asyncio.Queue | None,
    ) -> None:
        """Interim-finding checkpoint at the gather→synthesize boundary: a
        deterministic one-line read of what was framed and gathered, emitted
        BEFORE the expensive synthesis call — the moment a correction is
        cheapest. Emitted only for steerable runs (a live inbox exists), so
        the parity-pinned no-inbox event stream stays byte-identical.

        When the run asked for a review hold, it also waits here — released
        immediately by operator approval (CheckpointProceed) or a correction,
        and auto-continues after the hold ceiling so an unattended run can
        never hang on a silent operator."""
        if feedback_inbox is None:
            return
        frame = state.frame
        entities = list(frame.entities) if frame else []
        streams = list(frame.streams) if frame else []
        findings = sum(len(bundle.findings) for bundle in state.bundles)
        motif_names = [motif["name"] for motif in state.motifs]
        plan_mode = state.plan.mode if state.plan else "FALLBACK"
        interim = (
            f"Interim finding: {', '.join(entities) if entities else 'no named entities'} "
            f"over {', '.join(streams) if streams else 'all streams'} ({plan_mode} plan) — "
            f"{findings} finding(s), {len(state.timeline_entries)} timeline event(s)"
            + (f", motif {', '.join(motif_names)}" if motif_names else "")
            + (
                f", linked identity {', '.join(state.linked_entities)}"
                if state.linked_entities
                else ""
            )
            + "."
        )
        details: dict[str, Any] = {
            "checkpoint": True,
            "entities": entities,
            "streams": streams,
            "plan": plan_mode,
            "findings": findings,
            "timeline_events": len(state.timeline_entries),
            "motifs": motif_names,
            "linked_entities": list(state.linked_entities),
            # The full operator brief behind the one-liner — rendered in the
            # checkpoint report modal so the operator can steer on substance.
            "report": self._interim_report(state),
        }

        hold = state.checkpoint and not state.checkpoint_done
        state.checkpoint_done = True
        if not hold:
            await emit_progress(
                progress,
                state.request_id,
                stage="gather",
                status="completed",
                agent="interim-review",
                agent_kind="deterministic",
                summary=(
                    f"{interim} Corrections sent now land before synthesis."
                ),
                details=details,
            )
            return

        await emit_progress(
            progress,
            state.request_id,
            stage="gather",
            status="started",
            agent="interim-review",
            agent_kind="deterministic",
            summary=(
                f"{interim} Holding for operator review — approve to continue, "
                "or send a correction. No time limit."
            ),
            details={**details, "awaiting": True},
        )
        # An INDEFINITE hold by design: the run waits here until the operator
        # approves or corrects — there is no deadline. The only other way out
        # is a client disconnect, which cancels this whole task (the API's
        # stream teardown), so an abandoned run is reclaimed rather than
        # orphaned. Non-signal inbox items are ignored; keep waiting.
        outcome = "approved"
        while True:
            item = await feedback_inbox.get()
            if isinstance(item, CheckpointProceed):
                outcome = "approved"
                # The approval travels downstream: it rides the synthesis
                # prompt as operator guidance alongside any corrections.
                state.guidance_notes.append(
                    "The operator reviewed the interim evidence summary at the "
                    "gather checkpoint and approved it."
                )
                break
            if isinstance(item, FeedbackDirective):
                outcome = "correction"
                # Hand it back to the inbox: the stage router drains and
                # applies it at this very boundary, right after this event.
                feedback_inbox.put_nowait(item)
                break
        state.checkpoint_outcome = outcome
        summaries = {
            "approved": "Operator approved the interim finding — continuing to synthesis.",
            "correction": "Correction received at the checkpoint — applying it now.",
        }
        await emit_progress(
            progress,
            state.request_id,
            stage="gather",
            status="completed",
            agent="interim-review",
            agent_kind="deterministic",
            summary=summaries[outcome],
            details={**details, "checkpoint_outcome": outcome},
        )

    async def _route(
        self,
        state: RunState,
        default: str,
        feedback_inbox: asyncio.Queue | None,
        critique_on: bool,
        progress: ProgressCallback | None,
    ) -> str:
        """The between-stage checkpoint: drain human feedback first, then (at
        the end of a run) consult the bounded self-critique. Returns the next
        driver stage."""
        directives: list[FeedbackDirective] = []
        if feedback_inbox is not None:
            while True:
                try:
                    item = feedback_inbox.get_nowait()
                except asyncio.QueueEmpty:
                    break
                if isinstance(item, FeedbackDirective):
                    directives.append(item)

        jump: str | None = None
        for directive in directives:
            if state.refine_rounds >= _MAX_TOTAL_REDIRECTS:
                logger.warning(
                    "Feedback redirect budget exhausted (%d); ignoring directive",
                    _MAX_TOTAL_REDIRECTS,
                )
                break
            target = self._apply_directive(state, directive)
            entry = _REENTRY_STAGE[target]
            if _STAGE_ORDER[entry] < _STAGE_ORDER[default]:
                # The target stage already ran — this is a re-entry.
                jump = entry if jump is None else min(
                    jump, entry, key=_STAGE_ORDER.__getitem__
                )
                state.refine_rounds += 1
            else:
                # The target stage hasn't run yet: the applied fields will be
                # consumed when it does — steering, not re-running.
                await self._emit_redirect(progress, state, directive, jumped=False)

        if jump is not None:
            state.round += 1
            # Narrate one redirect for the round (the last applied directive
            # carries the operator's most recent wording).
            await self._emit_redirect(progress, state, directives[-1], jumped=True)
            self._reset_from(state, jump)
            return jump

        if default == "done" and critique_on:
            if (
                state.critique_rounds < max_refine_rounds()
                and state.conclusion is not None
                and not state.conclusion.degraded
            ):
                directive = critique_conclusion(state, self.profile)
                if directive is not None:
                    state.critique_rounds += 1
                    state.refine_rounds += 1
                    target = self._apply_directive(state, directive)
                    entry = _REENTRY_STAGE[target]
                    state.round += 1
                    await self._emit_redirect(progress, state, directive, jumped=True)
                    self._reset_from(state, entry)
                    return entry
        return default

    def _apply_directive(self, state: RunState, directive: FeedbackDirective) -> str:
        """Fold one directive's corrections into the carry. Returns the
        directive's target stage. Frame-owned fields are patched both on the
        re-frame inputs (so a Frame re-entry honors them) and directly on the
        current frame (so a Gather/Synthesize re-entry sees them too)."""
        state.directives.append(directive)
        frame_updates: dict[str, Any] = {}
        if directive.set_entities is not None:
            entities = [e for e in (str(e).strip() for e in directive.set_entities) if e]
            state.entities_arg = entities
            state.entity_id = None
            state.extraction_override = directive.source
            frame_updates["entities"] = entities
            frame_updates["extraction_method"] = directive.source
        if directive.set_streams is not None:
            streams = [s for s in (str(s).strip() for s in directive.set_streams) if s]
            state.streams_override = streams
            frame_updates["streams"] = streams
        if directive.set_intent:
            state.intent = directive.set_intent
            frame_updates["intent"] = directive.set_intent
        if directive.time_window_start:
            state.window_start = directive.time_window_start
            frame_updates["time_window_start"] = directive.time_window_start
        if directive.time_window_end:
            state.window_end = directive.time_window_end
            frame_updates["time_window_end"] = directive.time_window_end
        if frame_updates and state.frame is not None:
            state.frame = state.frame.model_copy(update=frame_updates)
        for finding_id in directive.add_finding_ids:
            finding_id = str(finding_id).strip()
            if finding_id and finding_id not in state.extra_finding_ids:
                state.extra_finding_ids.append(finding_id)
        if directive.guidance and directive.guidance.strip():
            state.guidance_notes.append(directive.guidance.strip())
        return directive.target_stage

    @staticmethod
    def _reset_from(state: RunState, entry_stage: str) -> None:
        """State-reset semantics (correctness-critical): re-entering at stage
        S discards everything S and later stages produced — a fresh
        EvidenceRegistry on Gather re-entry means evidence gathered for a
        since-corrected entity can never remain citable."""
        if entry_stage == "frame":
            state.frame = None
        if _STAGE_ORDER[entry_stage] <= _STAGE_ORDER["plan"]:
            state.plan = None
            state.bundles = []
            state.registry = None
            state.timeline_entries = []
            state.motifs = []
            state.timeline_payload = None
            state.exposure = None
            state.cves = []
            state.linked_entities = []
            state.gather_rounds = 1
            state.expansion_reason = None
            state.reports = []
            state.reports_valid = False
        # Synthesize-owned fields reset on every re-entry.
        state.conclusion = None
        state.degraded_reason = None
        state.citations_proposed = None
        state.citations_dropped = None
        state.unsupported_claims = None
        state.unverified_figures = None

    @staticmethod
    async def _emit_redirect(
        progress: ProgressCallback | None,
        state: RunState,
        directive: FeedbackDirective,
        *,
        jumped: bool,
    ) -> None:
        source = "Operator" if directive.source == "human" else "Self-critique"
        if jumped:
            summary = (
                f"{source} feedback: {directive.reason} — re-running from the "
                f"{directive.target_stage} stage."
            )
        else:
            summary = (
                f"{source} feedback received: {directive.reason} — will apply at "
                f"the {directive.target_stage} stage."
            )
        await emit_progress(
            progress,
            state.request_id,
            stage=directive.target_stage,
            status="progress",
            agent="feedback-router",
            agent_kind="deterministic",
            summary=summary,
            details={
                "round": state.round,
                "refine_source": directive.source,
                "refine_reason": directive.reason,
                "target_stage": directive.target_stage,
                "applied": jumped,
            },
        )

    # -- stages ---------------------------------------------------------------

    async def _stage_frame(
        self, state: RunState, progress: ProgressCallback | None
    ) -> None:
        stage_started = time.monotonic()
        await emit_progress(
            progress,
            state.request_id,
            stage="frame",
            status="started",
            agent=f"{self.profile.name}-query-interpreter",
            agent_kind="hybrid",
            summary="Resolving the question's entities, streams, and time window.",
        )
        frame, frame_llm_calls = await self._frame(
            state.question,
            state.entity_id,
            state.entities_arg,
            state.intent,
            state.window_start,
            state.window_end,
        )
        state.llm_calls += frame_llm_calls
        frame_updates: dict[str, Any] = {}
        if state.streams_override is not None:
            frame_updates["streams"] = list(state.streams_override)
        if state.extraction_override and state.entities_arg is not None:
            frame_updates["extraction_method"] = state.extraction_override
        if frame_updates:
            frame = frame.model_copy(update=frame_updates)
        state.frame = frame
        await emit_progress(
            progress,
            state.request_id,
            stage="frame",
            status="completed",
            agent=f"{self.profile.name}-query-interpreter",
            agent_kind="hybrid",
            summary=(
                f"Framed {len(frame.entities)} entity(s) and "
                f"{len(frame.streams)} named stream(s)."
            ),
            details={
                "entities": frame.entities,
                "streams": frame.streams,
                "extraction_method": frame.extraction_method,
                "intent": frame.intent,
            },
            duration_ms=int((time.monotonic() - stage_started) * 1000),
        )

    async def _stage_plan(
        self, state: RunState, progress: ProgressCallback | None
    ) -> None:
        stage_started = time.monotonic()
        await emit_progress(
            progress,
            state.request_id,
            stage="plan",
            status="started",
            agent="reasoning-orchestrator",
            agent_kind="deterministic",
            summary="Selecting a bounded execution strategy.",
        )
        plan = plan_execution(
            state.frame, self.profile, backend_supports_fanout() and not llm_disabled()
        )
        state.plan = plan
        await emit_progress(
            progress,
            state.request_id,
            stage="plan",
            status="completed",
            agent="reasoning-orchestrator",
            agent_kind="deterministic",
            summary=(
                f"Selected {plan.mode} execution across {len(plan.scopes)} scope(s)."
            ),
            details={
                "mode": plan.mode,
                "scopes": [scope.scope_key for scope in plan.scopes],
                "decision_factors": plan.reason,
            },
            duration_ms=int((time.monotonic() - stage_started) * 1000),
        )

    async def _stage_gather(
        self, state: RunState, progress: ProgressCallback | None
    ) -> None:
        frame, plan = state.frame, state.plan
        request_id = state.request_id
        stage_started = time.monotonic()
        await emit_progress(
            progress,
            request_id,
            stage="gather",
            status="started",
            agent="context-gatherer",
            agent_kind="deterministic",
            summary="Loading monitoring findings, context, baselines, and recent events.",
            details={"scopes": [scope.scope_key for scope in plan.scopes]},
        )
        bundles, registry = await self._gatherer.gather(frame, plan)

        # One bounded, deterministic expansion round (finding 9): a named
        # entity that yielded almost nothing is refetched with the entity
        # filter dropped, so a name-matching but sparsely-indexed entity
        # still gets a fair shot at citable evidence before Analyze runs.
        #
        # Gated on the entity being *recognized* (it has a core/baseline/
        # domain-context doc somewhere) rather than firing for any named
        # entity with thin findings (finding/T6): the unfiltered
        # fetch_findings(None) below pulls every finding in the store, so
        # ungating it meant a genuinely unknown/typo'd entity still got
        # handed unrelated evidence instead of hitting the empty-registry
        # short-circuit a few lines down.
        gather_rounds = 1
        expansion_reason: str | None = None
        recognized_scopes = [
            (scope, bundle)
            for scope, bundle in zip(plan.scopes, bundles)
            if scope.entity and (bundle.core_entity or bundle.baseline or bundle.domain_context)
        ]
        if frame.entities and recognized_scopes and (
            len(registry) < _THIN_EVIDENCE_THRESHOLD
            or any(not bundle.findings for _, bundle in recognized_scopes)
        ):
            expansion_reason = "thin_evidence"
            await emit_progress(
                progress,
                request_id,
                stage="gather",
                status="progress",
                agent="context-gatherer",
                agent_kind="deterministic",
                summary=f"Evidence thin ({len(registry)}) — expanding search.",
                details={"reason": expansion_reason, "registry_size": len(registry)},
            )
            expanded = await self._gatherer.fetch_findings(None)
            self._gatherer.register_findings(registry, expanded)
            if expanded:
                known_ids = {f.get("finding_id") for b in bundles for f in b.findings}
                new_findings = [f for f in expanded if f.get("finding_id") not in known_ids]
                if new_findings:
                    for bundle in bundles:
                        bundle.findings = bundle.findings + new_findings
                    gather_rounds = 2

        # Operator-referenced findings (a FeedbackDirective's add_finding_ids,
        # e.g. a just-confirmed finding): fetched by id and registered so the
        # correction's new information is citable evidence, not hearsay.
        if state.extra_finding_ids:
            known_ids = {
                str(f.get("finding_id")) for b in bundles for f in b.findings
            }
            added = []
            for finding_id in state.extra_finding_ids:
                if finding_id in known_ids or registry.get(finding_id) is not None:
                    continue
                fetched = await self._gatherer.fetch_finding(finding_id)
                if fetched:
                    added.append(fetched)
            if added:
                self._gatherer.register_findings(registry, added)
                for bundle in bundles:
                    bundle.findings = bundle.findings + added
                await emit_progress(
                    progress,
                    request_id,
                    stage="gather",
                    status="progress",
                    agent="context-gatherer",
                    agent_kind="deterministic",
                    summary=(
                        f"Folded in {len(added)} operator-referenced finding(s) "
                        "from feedback."
                    ),
                    details={
                        "added_finding_ids": [
                            str(f.get("finding_id", "")) for f in added
                        ],
                        "reason": "feedback_directive",
                    },
                )

        # Cross-stream timeline + profile-declared temporal motifs: computed
        # deterministically BEFORE the model runs (§5.2), zero LLM calls.
        # The timeline reads the WHOLE rolling window (not just the question's
        # time slice) so cross-stream sequences that began before the query
        # window — the motif case — stay visible; the extra events register
        # so every timeline id remains citable.
        timeline_source = list(bundles)
        window_events = await self._gatherer.fetch_window_events(
            limit=_TIMELINE_FETCH_LIMIT
        )
        linked_entities: list[str] = []
        if frame.entities:
            filter_entities = set(frame.entities)
            entity_by_event_id = {
                str(e["event_id"]): e.get("entity_identifier")
                for e in window_events
                if e.get("event_id")
            }
            for bundle in bundles:
                if len(linked_entities) >= _MAX_LINKED_ENTITIES:
                    break
                for finding in bundle.findings:
                    if len(linked_entities) >= _MAX_LINKED_ENTITIES:
                        break
                    # Structural predicate (B.2): a finding whose source events
                    # span >1 distinct entity is a cross-entity link candidate,
                    # regardless of its finding_type label — the fixture data
                    # happens to tag these "correlation", but that string is
                    # not a structural guarantee and shouldn't be load-bearing.
                    source_entities = {
                        entity_by_event_id.get(str(event_id))
                        for event_id in finding.get("source_event_ids") or []
                    }
                    source_entities.discard(None)
                    if len(source_entities) < 2:
                        continue  # single-entity finding — nothing to link
                    if not source_entities & filter_entities:
                        continue  # unrelated to the queried entity
                    for entity in sorted(source_entities - filter_entities):
                        if len(linked_entities) >= _MAX_LINKED_ENTITIES:
                            break
                        filter_entities.add(entity)
                        linked_entities.append(entity)
                        await emit_progress(
                            progress,
                            request_id,
                            stage="gather",
                            status="progress",
                            agent="context-gatherer",
                            agent_kind="deterministic",
                            summary=(
                                f"Linked identity {entity} followed via "
                                f"correlation finding {finding.get('finding_id', '')}."
                            ),
                            details={
                                "linked_entity": entity,
                                "via_finding": finding.get("finding_id", ""),
                            },
                        )
            window_events = [
                e for e in window_events
                if e.get("entity_identifier") in filter_entities
            ]
        if window_events:
            self._gatherer.register_events(registry, window_events)
            timeline_source.append(
                ContextBundle(scope_key="timeline-window", window_events=window_events)
            )
        timeline_entries = build_timeline(timeline_source)
        motifs = detect_motifs(timeline_entries, self.profile.temporal_motifs)
        timeline_payload = {
            "summary": timeline_summary(timeline_entries, motifs),
            "entries": timeline_entries,
            "motifs": motifs,
        }
        # Deterministic cyber analyzers over the same gathered events: an
        # attack-surface score and grounded CVE matches, both citing event ids.
        # CVEs feed the score (single source), so compute them first.
        cves = match_cves(timeline_source)
        exposure = score_exposure(timeline_source, cves=cves)
        if exposure.get("factors"):
            await emit_progress(
                progress,
                request_id,
                stage="gather",
                status="progress",
                agent="exposure-scorer",
                agent_kind="deterministic",
                summary=(
                    f"Attack-surface score {exposure['score']}/100 (grade "
                    f"{exposure['grade']}) from {len(exposure['factors'])} factor(s)."
                ),
                details={"score": exposure["score"], "grade": exposure["grade"]},
            )
        if cves:
            await emit_progress(
                progress,
                request_id,
                stage="gather",
                status="progress",
                agent="cve-correlator",
                agent_kind="deterministic",
                summary=f"Matched {len(cves)} known CVE(s) from service banners.",
                details={"cves": [c["cve_id"] for c in cves]},
            )
        for motif in motifs:
            await emit_progress(
                progress,
                request_id,
                stage="gather",
                status="progress",
                agent="context-gatherer",
                agent_kind="deterministic",
                summary=(
                    f"Motif detected: {' → '.join(motif['event_types'])} across "
                    f"{len(motif['streams'])} stream(s) in "
                    f"{format_span(motif['span_seconds'])}."
                ),
                details={
                    "motif": motif["name"],
                    "event_ids": motif["event_ids"],
                    "streams": motif["streams"],
                    "span_seconds": motif["span_seconds"],
                },
            )
        await emit_progress(
            progress,
            request_id,
            stage="gather",
            status="completed",
            agent="context-gatherer",
            agent_kind="deterministic",
            summary=(
                f"Gathered {sum(len(bundle.findings) for bundle in bundles)} finding(s) "
                f"and {sum(len(bundle.window_events) for bundle in bundles)} recent event(s)."
            ),
            details={
                "bundles": len(bundles),
                "findings": sum(len(bundle.findings) for bundle in bundles),
                "events": sum(len(bundle.window_events) for bundle in bundles),
                "registered_evidence": len(registry),
                "timeline_events": len(timeline_entries),
                "motifs": [motif["name"] for motif in motifs],
            },
            duration_ms=int((time.monotonic() - stage_started) * 1000),
        )

        state.bundles = bundles
        state.registry = registry
        state.timeline_entries = timeline_entries
        state.motifs = motifs
        state.timeline_payload = timeline_payload
        state.exposure = exposure
        state.cves = cves
        state.linked_entities = linked_entities
        state.gather_rounds = gather_rounds
        state.expansion_reason = expansion_reason
        state.reports = []
        state.reports_valid = False

    async def _stage_synthesize(
        self, state: RunState, progress: ProgressCallback | None
    ) -> None:
        frame, plan = state.frame, state.plan
        bundles, registry = state.bundles, state.registry
        request_id = state.request_id
        # Re-entry semantics: everything this stage owns is recomputed.
        state.conclusion = None
        state.degraded_reason = None
        state.citations_proposed = None
        state.citations_dropped = None
        state.unsupported_claims = None
        state.unverified_figures = None

        reports: list[AnalystReport] = list(state.reports)
        degraded_reason: str | None = None
        citations_proposed: int | None = None
        citations_dropped: int | None = None
        unsupported_claims: list[str] | None = None
        unverified_figures: list[str] | None = None
        if len(registry) == 0:
            await emit_progress(
                progress,
                request_id,
                stage="analyze",
                status="skipped",
                agent=f"{self.profile.name}-scoped-analysts",
                agent_kind="llm",
                summary="Skipped — no citable evidence was found for this scope.",
                details={"reason": "empty_registry"},
            )
            stage_started = time.monotonic()
            await emit_progress(
                progress,
                request_id,
                stage="synthesize",
                status="started",
                agent="deterministic-fallback-composer",
                agent_kind="deterministic",
                summary="Composing a grounded fallback: no evidence to reason over.",
            )
            conclusion = compose_fallback(frame, bundles, registry, self.profile, "no_evidence")
            degraded_reason = "no_evidence"
            await emit_progress(
                progress,
                request_id,
                stage="synthesize",
                status="completed",
                agent="deterministic-fallback-composer",
                agent_kind="deterministic",
                summary="Composed a deterministic, evidence-derived answer.",
                duration_ms=int((time.monotonic() - stage_started) * 1000),
            )
        elif llm_disabled():
            await emit_progress(
                progress,
                request_id,
                stage="analyze",
                status="skipped",
                agent=f"{self.profile.name}-scoped-analysts",
                agent_kind="llm",
                summary="Scoped analysts skipped because the LLM path is disabled.",
                details={"reason": "llm_disabled"},
            )
            stage_started = time.monotonic()
            await emit_progress(
                progress,
                request_id,
                stage="synthesize",
                status="started",
                agent="deterministic-fallback-composer",
                agent_kind="deterministic",
                summary="Composing a grounded fallback directly from gathered evidence.",
            )
            conclusion = compose_fallback(frame, bundles, registry, self.profile, "llm disabled")
            degraded_reason = "llm_disabled"
            await emit_progress(
                progress,
                request_id,
                stage="synthesize",
                status="completed",
                agent="deterministic-fallback-composer",
                agent_kind="deterministic",
                summary="Composed a deterministic, evidence-derived answer.",
                duration_ms=int((time.monotonic() - stage_started) * 1000),
            )
        else:
            if plan.mode == "FANOUT" and not (state.reports_valid and reports):
                stage_started = time.monotonic()
                await emit_progress(
                    progress,
                    request_id,
                    stage="analyze",
                    status="progress",
                    agent=f"{self.profile.name}-scoped-analysts",
                    agent_kind="llm",
                    summary=f"Dispatching {len(bundles)} scoped analysts in parallel.",
                    details={"scopes": [bundle.scope_key for bundle in bundles]},
                )
                reports = await run_analysts(
                    frame,
                    bundles,
                    self.profile,
                    progress=progress,
                    request_id=request_id,
                )
                state.llm_calls += len(bundles)
                await emit_progress(
                    progress,
                    request_id,
                    stage="analyze",
                    status="completed",
                    agent=f"{self.profile.name}-scoped-analysts",
                    agent_kind="llm",
                    summary=f"Collected {len(reports)} scoped analyst report(s).",
                    details={
                        "reports": len(reports),
                        "degraded_scopes": sum(r.status != "ok" for r in reports),
                    },
                    duration_ms=int((time.monotonic() - stage_started) * 1000),
                )
            elif plan.mode == "FANOUT":
                # Synthesize-targeted re-entry: the frame and bundles are
                # unchanged, so the previous round's analyst reports are still
                # valid — reuse them instead of re-fanning out.
                await emit_progress(
                    progress,
                    request_id,
                    stage="analyze",
                    status="skipped",
                    agent=f"{self.profile.name}-scoped-analysts",
                    agent_kind="llm",
                    summary=(
                        f"Reusing {len(reports)} scoped analyst report(s) from the "
                        "previous round (evidence unchanged)."
                    ),
                    details={"reason": "reused_reports", "reports": len(reports)},
                )
            elif not state.reports_valid:
                await emit_progress(
                    progress,
                    request_id,
                    stage="analyze",
                    status="skipped",
                    agent=f"{self.profile.name}-scoped-analysts",
                    agent_kind="llm",
                    summary="Scoped analysts are unnecessary for this simple plan.",
                    details={"mode": plan.mode},
                )
            state.reports = reports
            state.reports_valid = True

            stage_started = time.monotonic()
            synthesizer = f"{self.profile.name}-reasoning-synthesizer"
            await emit_progress(
                progress,
                request_id,
                stage="synthesize",
                status="started",
                agent=synthesizer,
                agent_kind="llm",
                summary="Synthesizing the gathered evidence into a grounded answer.",
                details={"analyst_reports": len(reports), "evidence_registry": len(registry)},
            )
            try:
                draft = await invoke_llm_json(
                    agent_name=synthesizer,
                    system_prompt=synthesizer_system_prompt(self.profile),
                    user_prompt=synthesis_user_prompt(
                        frame,
                        bundles,
                        reports,
                        registry,
                        timeline_text=self._analysis_text(state) or None,
                        guidance="\n".join(state.guidance_notes) or None,
                    ),
                    parse_fn=parse_draft_conclusion,
                )
                state.llm_calls += 1
                await emit_progress(
                    progress,
                    request_id,
                    stage="synthesize",
                    status="completed",
                    agent=synthesizer,
                    agent_kind="llm",
                    summary="Draft answer produced; handing citations to the verifier.",
                    details={"citations_proposed": len(draft.supporting_evidence)},
                    duration_ms=int((time.monotonic() - stage_started) * 1000),
                )

                stage_started = time.monotonic()
                # The anti-hallucination drop count is the demo's key trust
                # signal: how many model-proposed citations were NOT in the
                # evidence registry and got removed before display.
                citations_proposed = len(draft.supporting_evidence)
                citations_dropped = sum(
                    1 for ref in draft.supporting_evidence if registry.get(ref.id) is None
                )
                await emit_progress(
                    progress,
                    request_id,
                    stage="verify",
                    status="started",
                    agent="evidence-verifier",
                    agent_kind="deterministic",
                    summary="Checking every citation and enforcing confidence bounds.",
                )
                conclusion = verify(draft, registry, frame, self.profile)

                # Claims audit (finding 13): the citation check above only
                # guards supporting_evidence ids — this scans the answer
                # PROSE itself for entity ids / figures the evidence never
                # mentioned. Tier 1 (ids) clamps confidence; Tier 2 (numeric
                # figures) is report-only.
                unsupported_claims, unverified_figures = audit_claims(
                    conclusion.answer,
                    self.profile,
                    frame,
                    registry,
                    timeline_text=self._analysis_text(state),
                )
                if unsupported_claims:
                    conclusion.confidence_score = round(
                        min(conclusion.confidence_score, 0.6), 4
                    )

                # Deterministic contradiction detection (finding 8): flag —
                # never silently override — a prior working conclusion that
                # shares an entity but diverges sharply in severity.
                tension_with = self._detect_tension(conclusion, bundles)
                if tension_with:
                    conclusion.tension_with = tension_with
                    await emit_progress(
                        progress,
                        request_id,
                        stage="verify",
                        status="progress",
                        agent="evidence-verifier",
                        agent_kind="deterministic",
                        summary=(
                            f"Contradicts {len(tension_with)} earlier conclusion(s) on "
                            "severity — flagged for operator review."
                        ),
                        details={"tension_with": tension_with},
                    )

                await emit_progress(
                    progress,
                    request_id,
                    stage="verify",
                    status="completed",
                    agent="evidence-verifier",
                    agent_kind="deterministic",
                    summary=(
                        f"Verified {len(conclusion.supporting_evidence)} citation(s)"
                        + (
                            f", dropped {citations_dropped} hallucinated id(s)"
                            if citations_dropped
                            else ""
                        )
                        + f"; final confidence is {conclusion.confidence_score:.0%}."
                    ),
                    details={
                        "citations_proposed": citations_proposed,
                        "citations_verified": len(conclusion.supporting_evidence),
                        "citations_dropped": citations_dropped,
                        "confidence_score": conclusion.confidence_score,
                        **(
                            {"unsupported_claims": unsupported_claims}
                            if unsupported_claims
                            else {}
                        ),
                    },
                    duration_ms=int((time.monotonic() - stage_started) * 1000),
                )
            except Exception as exc:
                state.llm_calls += 1
                degraded_reason = type(exc).__name__
                raw_output = repr(getattr(exc, "raw_output", None))[:2000]
                logger.warning(
                    "Synthesis failed (%s: %s); composing fallback. Raw model output: %s",
                    degraded_reason, exc, raw_output,
                )
                await emit_progress(
                    progress,
                    request_id,
                    stage="synthesize",
                    status="failed",
                    agent=synthesizer,
                    agent_kind="llm",
                    summary="LLM synthesis failed validation; switching to grounded fallback.",
                    details={"reason": degraded_reason},
                    duration_ms=int((time.monotonic() - stage_started) * 1000),
                )
                conclusion = compose_fallback(
                    frame, bundles, registry, self.profile, degraded_reason
                )
                await emit_progress(
                    progress,
                    request_id,
                    stage="synthesize",
                    status="completed",
                    agent="deterministic-fallback-composer",
                    agent_kind="deterministic",
                    summary="Recovered with a deterministic, evidence-derived answer.",
                    details={"fallback_reason": degraded_reason},
                )

        if degraded_reason:
            await emit_progress(
                progress,
                request_id,
                stage="verify",
                status="completed",
                agent="evidence-verifier",
                agent_kind="deterministic",
                summary=(
                    f"Fallback answer contains {len(conclusion.supporting_evidence)} "
                    "registry-backed citation(s)."
                ),
                details={
                    "citations_verified": len(conclusion.supporting_evidence),
                    "confidence_score": conclusion.confidence_score,
                    "fallback": True,
                },
            )

        state.conclusion = conclusion
        state.degraded_reason = degraded_reason
        state.citations_proposed = citations_proposed
        state.citations_dropped = citations_dropped
        state.unsupported_claims = unsupported_claims
        state.unverified_figures = unverified_figures

    @staticmethod
    def _detect_tension(
        conclusion: Conclusion, bundles: list[ContextBundle]
    ) -> list[str]:
        """Deterministic contradiction signal (finding 8): a prior working
        conclusion sharing an entity but diverging by >= _TENSION_SEVERITY_GAP
        severity ranks from this one is flagged, unless it was already
        superseded (``revised_by`` set)."""
        own_severity = SEVERITY_ORDER.get(conclusion.severity_label, -1)
        own_entities = set(conclusion.entity_identifiers)
        seen: set[str] = set()
        tension: list[str] = []
        for bundle in bundles:
            for prior in bundle.prior_conclusions:
                conclusion_id = str(prior.get("conclusion_id") or "")
                if not conclusion_id or conclusion_id in seen:
                    continue
                seen.add(conclusion_id)
                if prior.get("revised_by"):
                    continue
                if not (set(prior.get("entity_identifiers") or []) & own_entities):
                    continue
                prior_severity = SEVERITY_ORDER.get(
                    normalize_severity(prior.get("severity_label")), -1
                )
                if own_severity < 0 or prior_severity < 0:
                    continue
                if abs(own_severity - prior_severity) >= _TENSION_SEVERITY_GAP:
                    tension.append(conclusion_id)
        return tension

    def _trace(self, state: RunState) -> dict[str, Any]:
        frame, plan, reports = state.frame, state.plan, state.reports
        trace: dict[str, Any] = {
            "plan": "FALLBACK" if state.degraded_reason else plan.mode,
            "plan_reason": plan.reason,
            "gather_rounds": state.gather_rounds,
            "scopes": [s.scope_key for s in plan.scopes],
            "extraction_method": frame.extraction_method,
            "llm_calls": state.llm_calls,
            "analysts": [
                {
                    "scope": r.scope_key,
                    "status": r.status,
                    "evidence_found": len(r.notable_evidence_ids),
                    "assessment": r.assessment,
                    "deviations": r.deviations_vs_baseline,
                }
                for r in reports
            ],
            "degraded_scopes": sum(r.status != "ok" for r in reports),
            "duration_ms": int((time.monotonic() - state.started) * 1000),
        }
        if state.llm_stats is not None:
            trace["llm_retries"] = state.llm_stats.total_retries
            trace["prompt_chars"] = state.llm_stats.total_prompt_chars
            trace["llm_call_stats"] = list(state.llm_stats.calls)
        if state.timeline_payload is not None:
            trace["timeline"] = state.timeline_payload
        if state.exposure and state.exposure.get("factors"):
            trace["exposure"] = state.exposure
        if state.cves:
            trace["cves"] = state.cves
        if state.citations_proposed is not None:
            trace["citations_proposed"] = state.citations_proposed
        if state.citations_dropped is not None:
            trace["citations_dropped"] = state.citations_dropped
        if state.linked_entities:
            trace["linked_entities"] = state.linked_entities
        if state.expansion_reason:
            trace["expansion_reason"] = state.expansion_reason
        if state.unsupported_claims:
            trace["unsupported_claims"] = state.unsupported_claims
        if state.unverified_figures:
            trace["unverified_figures"] = state.unverified_figures
        if state.degraded_reason:
            trace["degraded_reason"] = state.degraded_reason
        if state.checkpoint_outcome:
            trace["checkpoint"] = state.checkpoint_outcome
        if state.refine_rounds:
            trace["refine_rounds"] = state.refine_rounds
        if state.directives:
            trace["directives"] = [
                d.model_dump(mode="json", exclude_none=True) for d in state.directives
            ]
        return trace
