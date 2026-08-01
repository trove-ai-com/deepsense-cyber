"""FastAPI app factory for a profile-configured reasoning agent.

A domain solution instantiates its app in one line:

    app = create_reasoning_app(CYBER_PROFILE)

The lifespan mirrors src/api/monitoring.py's house pattern: storage clients
connect fail-soft, and the watch loop runs as a crash-logged background task
(DEEPSENSE_REASONING_WATCH=0 disables it). Engine/valkey handles live on
app.state so tests can wire fakes directly.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager, suppress
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from src.agents.base import agent as base_agent
from src.storage.valkey.client import ValkeyClient
from starlette.responses import StreamingResponse

from cyber_exposure.reasoning.harness import (
    CheckpointProceed,
    ReasoningEngine,
    RunState,
    fanout_capability,
)
from cyber_exposure.reasoning.memory import persist_conclusion
from cyber_exposure.reasoning.models import Conclusion, DomainProfile, FeedbackDirective
from cyber_exposure.reasoning.progress import CORE_REASONING_ROLES, ReasoningProgressEvent
from cyber_exposure.reasoning.store_guard import store_call
from cyber_exposure.reasoning.watch import WatchLoop

logger = logging.getLogger(__name__)

WATCH_ENV = "DEEPSENSE_REASONING_WATCH"
INTERACTIVE_MEMORY_ENV = "DEEPSENSE_REASONING_INTERACTIVE_MEMORY"
DEFAULT_MONITORING_URL = "http://monitoring-agent-svc.deepsense-core.svc.cluster.local:8081"
# Between synthesize start/complete the /reason/stream socket would otherwise
# go silent for up to the LLM timeout (240s on the OAuth backend); a ping
# keeps proxies/clients from treating the connection as dead.
_STREAM_HEARTBEAT_SECONDS = 10.0
# Post-hoc refine cache (spec011): completed runs' RunState carries, kept
# in-memory at demo scale. A pod restart drops them — a refine after restart
# falls back to asking fresh, matching the browser-local job history.
_RUN_CACHE_LIMIT = 16


async def _run_watch_loop(watch: WatchLoop) -> None:
    """Crash-logging wrapper (same rationale as _run_monitoring_agent in
    src/api/monitoring.py): a bare create_task would swallow exceptions."""
    try:
        await watch.start()
    except Exception:
        logger.exception("Watch loop crashed")


# ---------------------------------------------------------------------------
# Request / Response schemas (spec001 US3 contract keys + additive fields)
# ---------------------------------------------------------------------------


class ReasonRequest(BaseModel):
    question: str
    entity_id: str | None = None
    model: str | None = None
    effort: str | None = None
    # Only consulted when the server has neither ANTHROPIC_API_KEY nor a
    # local Claude CLI OAuth login (see /ready's requires_api_key) — a
    # per-request override, never persisted server-side.
    api_key: str | None = None
    # Interim-finding checkpoint: hold INDEFINITELY at the gather→synthesize
    # boundary for operator review — released only by approval
    # (/reason/proceed) or a correction (/reason/feedback), never by a timer.
    # Streaming runs only — /reason ignores it (nothing to review against).
    checkpoint: bool = False


class ProceedRequest(BaseModel):
    """Operator approval of a LIVE run's interim-finding checkpoint."""

    request_id: str


class FeedbackRequest(BaseModel):
    """One human course-correction (spec011) — mid-run via /reason/feedback
    or post-hoc via /reason/refine. The server forces source="human": only
    the engine itself may mint self_critique directives."""

    request_id: str
    directive: FeedbackDirective
    model: str | None = None
    effort: str | None = None
    api_key: str | None = None


class EvidenceItem(BaseModel):
    type: str
    id: str
    description: str


class RecommendedActionItem(BaseModel):
    action_type: str
    urgency: str = "medium"
    rationale: str = ""
    autonomy: str = "recommend_only"


class HypothesisItem(BaseModel):
    label: str = ""
    statement: str = ""
    support_ids: list[str] = Field(default_factory=list)
    contradicting_ids: list[str] = Field(default_factory=list)
    score: float = 0.5
    selected: bool = False


class ReasonResponse(BaseModel):
    answer: str
    headline: str = ""
    severity_label: str = ""
    summary_points: list[str] = Field(default_factory=list)
    confidence_score: float
    supporting_evidence: list[EvidenceItem] = Field(default_factory=list)
    entity_identifiers: list[str] = Field(default_factory=list)
    recommended_actions: list[RecommendedActionItem] = Field(default_factory=list)
    reasoning_narrative: str = ""
    hypotheses: list[HypothesisItem] = Field(default_factory=list)
    assessment_changers: list[str] = Field(default_factory=list)
    conclusion_id: str | None = None
    origin: str = "interactive"
    built_on_conclusion_ids: list[str] = Field(default_factory=list)
    revises_conclusion_ids: list[str] = Field(default_factory=list)
    tension_with: list[str] = Field(default_factory=list)
    grounded_in_confirmed: bool = False
    degraded: bool = False
    execution_trace: dict[str, Any] = Field(default_factory=dict)


class ConclusionsResponse(BaseModel):
    conclusions: list[dict[str, Any]] = Field(default_factory=list)
    watermark: str | None = None
    total: int = 0


def _reason_response(conclusion: Any) -> ReasonResponse:
    return ReasonResponse(
        answer=conclusion.answer,
        headline=conclusion.headline,
        severity_label=conclusion.severity_label,
        summary_points=list(conclusion.summary_points),
        confidence_score=conclusion.confidence_score,
        supporting_evidence=[
            EvidenceItem(type=e.type, id=e.id, description=e.description)
            for e in conclusion.supporting_evidence
        ],
        entity_identifiers=conclusion.entity_identifiers,
        recommended_actions=[
            RecommendedActionItem(**action.model_dump())
            for action in conclusion.recommended_actions
        ],
        reasoning_narrative=conclusion.reasoning_narrative,
        hypotheses=[
            HypothesisItem(**hypothesis.model_dump())
            for hypothesis in conclusion.hypotheses
        ],
        assessment_changers=list(conclusion.assessment_changers),
        conclusion_id=conclusion.conclusion_id,
        origin=conclusion.origin,
        built_on_conclusion_ids=list(conclusion.built_on_conclusion_ids),
        revises_conclusion_ids=list(conclusion.revises_conclusion_ids),
        tension_with=list(conclusion.tension_with),
        grounded_in_confirmed=conclusion.grounded_in_confirmed,
        degraded=conclusion.degraded,
        execution_trace=conclusion.execution_trace,
    )


def interactive_memory_enabled() -> bool:
    return os.getenv(INTERACTIVE_MEMORY_ENV, "1") != "0"


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


def create_reasoning_app(profile: DomainProfile) -> FastAPI:
    # Make watch-loop/engine INFO logs visible under uvicorn (which only
    # configures its own loggers). No-op when the root logger is already set up.
    logging.basicConfig(level=os.getenv("DEEPSENSE_LOG_LEVEL", "INFO"))

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        valkey_host = os.getenv("DOMAIN_VALKEY_HOST", os.getenv("VALKEY_HOST", "localhost"))
        valkey_port = int(os.getenv("DOMAIN_VALKEY_PORT", os.getenv("VALKEY_PORT", "6379")))
        monitoring_url = os.getenv("MONITORING_AGENT_URL", DEFAULT_MONITORING_URL)

        valkey = ValkeyClient(host=valkey_host, port=valkey_port)
        try:
            await valkey.connect()
        except Exception:
            # Gather reads are individually fail-soft, so an unreachable
            # Valkey degrades answers instead of crashing requests.
            logger.warning("Could not connect to Valkey on startup")

        app.state.valkey = valkey
        app.state.engine = ReasoningEngine(
            profile=profile, valkey=valkey, monitoring_url=monitoring_url
        )

        app.state.watch = None
        app.state.watch_task = None
        if os.getenv(WATCH_ENV, "1") != "0":
            app.state.watch = WatchLoop(app.state.engine, valkey)
            app.state.watch_task = asyncio.create_task(_run_watch_loop(app.state.watch))

        yield

        if app.state.watch:
            await app.state.watch.stop()
        if app.state.watch_task:
            app.state.watch_task.cancel()
            with suppress(asyncio.CancelledError):
                await app.state.watch_task
        with suppress(Exception):
            await valkey.close()

    app = FastAPI(
        title=f"DeepSense {profile.name.capitalize()} Reasoning Agent API",
        version="2.0.0",
        lifespan=lifespan,
    )
    # Feedback loop (spec011): inboxes for runs currently streaming, and the
    # post-hoc RunState cache /reason/refine re-enters. Assigned here rather
    # than in lifespan so tests that wire app.state directly get them too.
    app.state.live_runs = {}  # request_id -> asyncio.Queue[FeedbackDirective]
    app.state.run_cache = {}  # request_id -> RunState (insertion-ordered)

    def _prune_run_cache() -> None:
        cache: dict[str, RunState] = app.state.run_cache
        while len(cache) > _RUN_CACHE_LIMIT:
            cache.pop(next(iter(cache)))

    async def _persist_interactive(conclusion: Conclusion, question: str) -> None:
        """Compounding memory (§5.3): confident interactive answers persist as
        re-evaluable working conclusions. Degraded answers are skipped (only
        the interactive origin does this; watch keeps persisting confident
        degraded conclusions). persist_conclusion is fail-soft throughout."""
        conclusion.origin = "interactive"
        if not interactive_memory_enabled():
            return
        await persist_conclusion(
            app.state.valkey,
            profile,
            conclusion,
            origin="interactive",
            question=question,
            skip_degraded=True,
        )

    @app.post("/reason", response_model=ReasonResponse)
    async def reason(request: ReasonRequest) -> ReasonResponse:
        if not request.question.strip():
            raise HTTPException(status_code=422, detail="question must not be empty")
        try:
            with base_agent.use_api_key(request.api_key):
                conclusion = await app.state.engine.reason(
                    request.question,
                    entity_id=request.entity_id,
                    model=request.model,
                    effort=request.effort,
                )
        except base_agent.ApiKeyError as exc:
            # Distinct from the catch-all below: a rejected/missing key must
            # read as exactly that, not as a generic degraded answer.
            return ReasonResponse(
                answer=str(exc),
                confidence_score=0.0,
                degraded=True,
                execution_trace={"degraded_reason": "api_key_error"},
            )
        except Exception:
            # Integration-day insurance: an unhandled engine exception must
            # never surface as a raw 500 mid-demo — return a minimal, clearly
            # degraded answer instead.
            logger.exception("Reasoning engine crashed answering /reason")
            return ReasonResponse(
                answer=(
                    "The reasoning engine hit an unexpected error and could not "
                    "produce a grounded answer. Please try again."
                ),
                confidence_score=0.0,
                degraded=True,
                execution_trace={"degraded_reason": "engine_exception"},
            )
        try:
            await _persist_interactive(conclusion, request.question)
        except Exception:
            # persist_conclusion is fail-soft internally, but this endpoint's
            # own try/except above only covers engine.reason() — without this,
            # a bug in the persistence path would surface as a raw 500 on an
            # otherwise-successful answer (finding 5).
            logger.exception("Could not persist interactive conclusion for /reason")
        return _reason_response(conclusion)

    def _ndjson_stream(request_id: str, question: str, runner, api_key: str | None):
        """Shared NDJSON machinery for /reason/stream and /reason/refine:
        progress records, heartbeat pings, one final result/error record.
        `runner(on_progress)` performs the actual engine call."""

        async def records():
            queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

            async def on_progress(event: ReasoningProgressEvent) -> None:
                await queue.put(
                    {"type": "progress", "event": event.model_dump(mode="json")}
                )

            async def run() -> None:
                try:
                    conclusion = await runner(on_progress)
                    conclusion.execution_trace["request_id"] = request_id
                    # Persist BEFORE enqueueing the final record: a client
                    # disconnect cancels this task as soon as the consumer
                    # loop ends, and memory must not be lost to that race.
                    await _persist_interactive(conclusion, question)
                    response = _reason_response(conclusion)
                    await queue.put(
                        {
                            "type": "result",
                            "request_id": request_id,
                            "result": response.model_dump(mode="json"),
                        }
                    )
                except asyncio.CancelledError:
                    raise
                except base_agent.ApiKeyError as exc:
                    # Surfaces with the curated message (e.g. "rejected"),
                    # not swallowed into a fallback answer — an operator
                    # needs to know to fix the key, not that confidence dropped.
                    await queue.put(
                        {"type": "error", "request_id": request_id, "error": str(exc)}
                    )
                except Exception as exc:
                    logger.exception("Interactive reasoning stream failed")
                    await queue.put(
                        {
                            "type": "error",
                            "request_id": request_id,
                            "error": f"Reasoning failed: {type(exc).__name__}",
                        }
                    )

            # asyncio.create_task() copies the current contextvar snapshot at
            # creation time, so the override stays bound for every await
            # (including fan-out sub-tasks the engine schedules internally)
            # inside run() — it doesn't need to stay "with"-active afterward.
            with base_agent.use_api_key(api_key):
                task = asyncio.create_task(run())
            try:
                while True:
                    try:
                        record = await asyncio.wait_for(queue.get(), _STREAM_HEARTBEAT_SECONDS)
                    except asyncio.TimeoutError:
                        # The socket would otherwise sit silent for the whole
                        # synthesize call (up to 240s on the OAuth backend);
                        # a ping keeps it alive and lets a dead client be
                        # noticed instead of running the call for nobody. The
                        # client's consume() already ignores unknown types.
                        yield json.dumps({"type": "ping", "request_id": request_id}, default=str) + "\n"
                        continue
                    yield json.dumps(record, default=str) + "\n"
                    if record["type"] in {"result", "error"}:
                        break
            finally:
                if not task.done():
                    task.cancel()
                with suppress(asyncio.CancelledError):
                    await task

        return StreamingResponse(
            records(),
            media_type="application/x-ndjson",
            headers={
                "Cache-Control": "no-cache, no-transform",
                "X-Accel-Buffering": "no",
                "X-Reasoning-Request-ID": request_id,
            },
        )

    @app.post("/reason/stream")
    async def reason_stream(request: ReasonRequest) -> StreamingResponse:
        """Stream safe progress records followed by one final result as NDJSON.

        A POST stream keeps questions out of URLs and lets the browser abort the
        underlying reasoning task. Progress records summarize stage work; they
        never expose prompts, scratchpads, or raw model chain-of-thought.
        """
        if not request.question.strip():
            raise HTTPException(status_code=422, detail="question must not be empty")

        request_id = str(uuid4())
        # Registered BEFORE the run task starts so a correction typed the
        # moment the first progress event lands always has an inbox.
        inbox: asyncio.Queue = asyncio.Queue()
        app.state.live_runs[request_id] = inbox

        async def runner(on_progress):
            try:
                return await app.state.engine.reason(
                    request.question,
                    entity_id=request.entity_id,
                    progress=on_progress,
                    request_id=request_id,
                    model=request.model,
                    effort=request.effort,
                    feedback_inbox=inbox,
                    run_state=app.state.run_cache,
                    checkpoint=request.checkpoint,
                )
            finally:
                app.state.live_runs.pop(request_id, None)
                _prune_run_cache()

        return _ndjson_stream(request_id, request.question, runner, request.api_key)

    @app.post("/reason/feedback")
    async def reason_feedback(request: FeedbackRequest) -> dict[str, Any]:
        """Queue one human directive onto a LIVE run's inbox; the stage driver
        drains it at the next stage boundary. 404 when the run already
        finished (clients fall back to /reason/refine)."""
        inbox = app.state.live_runs.get(request.request_id)
        if inbox is None:
            raise HTTPException(
                status_code=404,
                detail=(
                    f"No live run with request id {request.request_id} — "
                    "the run may have finished; use /reason/refine instead."
                ),
            )
        directive = request.directive.model_copy(update={"source": "human"})
        await inbox.put(directive)
        return {"queued": True, "request_id": request.request_id}

    @app.post("/reason/proceed")
    async def reason_proceed(request: ProceedRequest) -> dict[str, Any]:
        """Operator approval of a LIVE run's interim-finding checkpoint —
        releases the review hold immediately (the approval is recorded as
        guidance for synthesis). Harmless if the run isn't holding: the stage
        router ignores non-directive inbox items. 404 once the run finished."""
        inbox = app.state.live_runs.get(request.request_id)
        if inbox is None:
            raise HTTPException(
                status_code=404,
                detail=(
                    f"No live run with request id {request.request_id} — "
                    "the run may have finished."
                ),
            )
        await inbox.put(CheckpointProceed())
        return {"queued": True, "request_id": request.request_id}

    @app.post("/reason/refine")
    async def reason_refine(request: FeedbackRequest) -> StreamingResponse:
        """Re-enter a FINISHED run at the directive's target stage and stream
        the re-run over the same NDJSON contract as /reason/stream. The new
        conclusion supersedes the prior one (revises_conclusion_ids)."""
        if request.request_id in app.state.live_runs:
            raise HTTPException(
                status_code=409,
                detail="That run is still in progress — use /reason/feedback.",
            )
        state: RunState | None = app.state.run_cache.get(request.request_id)
        if state is None:
            raise HTTPException(
                status_code=404,
                detail=(
                    f"No cached run with request id {request.request_id} — "
                    "the cache is in-memory and demo-scale; ask the question again."
                ),
            )
        if state.conclusion is None:
            raise HTTPException(
                status_code=409,
                detail="The original run never completed; ask the question again.",
            )
        directive = request.directive.model_copy(update={"source": "human"})
        # A refine turn is itself steerable: it gets a live inbox too.
        inbox: asyncio.Queue = asyncio.Queue()
        app.state.live_runs[request.request_id] = inbox

        async def runner(on_progress):
            try:
                return await app.state.engine.refine(
                    state,
                    directive,
                    progress=on_progress,
                    feedback_inbox=inbox,
                    model=request.model,
                    effort=request.effort,
                )
            finally:
                app.state.live_runs.pop(request.request_id, None)

        return _ndjson_stream(request.request_id, state.question, runner, request.api_key)

    @app.get("/conclusions", response_model=ConclusionsResponse)
    async def conclusions() -> ConclusionsResponse:
        valkey = app.state.valkey
        rows: list[dict[str, Any]] = []
        watermark: str | None = None
        try:
            rows = await store_call(valkey.query(profile.conclusion_pattern(), {}, limit=50), [])
            rows.sort(key=lambda r: str(r.get("created_at", "")), reverse=True)
            record = await store_call(valkey.read(profile.watermark_key()), None) or {}
            watermark = record.get("timestamp")
        except Exception:
            logger.warning("Could not read conclusions from the domain store")
        return ConclusionsResponse(conclusions=rows, watermark=watermark, total=len(rows))

    @app.get("/entities/{entity_id}/context")
    async def entity_context(entity_id: str) -> dict[str, Any]:
        gatherer = app.state.engine.gatherer
        domain_context = await gatherer.fetch_domain_context(entity_id)
        core_entity = await gatherer.fetch_core_entity(entity_id)
        baseline = await gatherer.fetch_baseline(entity_id)
        if not domain_context and not core_entity and not baseline:
            raise HTTPException(status_code=404, detail=f"No context for {entity_id}")
        return {
            "entity_id": entity_id,
            **domain_context,
            "core": {**core_entity, "baseline": baseline},
        }

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "profile": profile.name}

    @app.get("/ready")
    async def ready() -> dict[str, Any]:
        # Neither an env-configured key nor a local Claude CLI OAuth login —
        # the operator must supply a per-request key via ReasonRequest.api_key
        # or every /reason call will fail.
        requires_api_key = not os.getenv(base_agent.ANTHROPIC_API_KEY_ENV) and not base_agent.claude_oauth_available()
        return {
            "status": "ready",
            "profile": profile.name,
            "llm_backend": os.getenv("DEEPSENSE_LLM_BACKEND", "claude"),
            "watch_enabled": app.state.watch is not None,
            "core_agents": [role.model_dump() for role in CORE_REASONING_ROLES],
            "requires_api_key": requires_api_key,
            "fanout": {
                **fanout_capability(),
                "max_scopes": profile.fanout.max_scopes if profile.fanout.enabled else 0,
            },
        }

    @app.get("/agents")
    async def agents() -> dict[str, Any]:
        """Describe the stable operator-facing roles in the reasoning pipeline."""
        return {"agents": [role.model_dump() for role in CORE_REASONING_ROLES]}

    return app
