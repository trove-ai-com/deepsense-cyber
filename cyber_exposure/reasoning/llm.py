"""Reasoning-owned LLM call layer.

One place owns every LLM invocation the reasoning engine makes:

- structured retry (parse failure -> one simplified-prompt retry), mirroring
  ``invoke_agent_with_retry`` semantics without modifying the base agent;
- transient retry INSIDE each structured attempt around the raw ``invoke``,
  using a reasoning-owned transient predicate that extends the base
  ``is_transient_error`` with claude_agent_sdk / CLI failure markers (the base
  keywords are tuned for HTTP APIs and miss CLI process failures);
- a per-event-loop semaphore bounding concurrent LLM calls (fan-out safety);
- temperature passthrough (``DEEPSENSE_REASONING_TEMPERATURE``, default 0.0 —
  the CLI-OAuth backend has no temperature parameter, logged once at INFO);
- per-call stats (prompt chars, retries) collected into the execution trace.

``create_deepsense_agent`` is resolved via the base module attribute at call
time so the house monkeypatch (tests/reasoning_helpers.py) keeps working.
Auth errors fast-fail as ``ApiKeyError`` — never retried.
"""
from __future__ import annotations

import asyncio
import contextlib
import contextvars
import logging
import os
import time
import weakref
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

LLM_DISABLED_ENV = "DEEPSENSE_REASONING_LLM_DISABLED"
LLM_TIMEOUT_ENV = "DEEPSENSE_REASONING_TIMEOUT_SECONDS"
DEFAULT_LLM_TIMEOUT_SECONDS = 90.0

RETRY_ATTEMPTS_ENV = "DEEPSENSE_REASONING_RETRY_ATTEMPTS"
RETRY_BASE_DELAY_ENV = "DEEPSENSE_REASONING_RETRY_BASE_DELAY"
DEFAULT_RETRY_ATTEMPTS = 2
DEFAULT_RETRY_BASE_DELAY_SECONDS = 0.5

MAX_CONCURRENT_LLM_ENV = "DEEPSENSE_REASONING_MAX_CONCURRENT_LLM"
DEFAULT_MAX_CONCURRENT_LLM = 4

TEMPERATURE_ENV = "DEEPSENSE_REASONING_TEMPERATURE"
DEFAULT_TEMPERATURE = 0.0

# Extended thinking on the CLI-OAuth backend roughly doubles a structured
# call's output tokens (measured: the Beat-2 synthesize call spent ~half its
# 14.9k output tokens on a thinking block, pushing one call to ~220s — past
# the 240s demo ceiling). The reasoning contract wants deterministic JSON, so
# thinking is disabled by default; set the env to "1" to restore the
# backend's default (adaptive) thinking.
THINKING_ENV = "DEEPSENSE_REASONING_THINKING"

# Backoff sleeps this close to the outer wait_for deadline are pointless: the
# retried call could never finish, so abort and surface the transient error.
_DEADLINE_MARGIN_SECONDS = 2.0


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def llm_disabled() -> bool:
    return os.getenv(LLM_DISABLED_ENV, "0") == "1"


def llm_timeout_seconds() -> float:
    return _env_float(LLM_TIMEOUT_ENV, DEFAULT_LLM_TIMEOUT_SECONDS)


def retry_attempts() -> int:
    return max(1, _env_int(RETRY_ATTEMPTS_ENV, DEFAULT_RETRY_ATTEMPTS))


def retry_base_delay() -> float:
    return _env_float(RETRY_BASE_DELAY_ENV, DEFAULT_RETRY_BASE_DELAY_SECONDS)


def max_concurrent_llm() -> int:
    return max(1, _env_int(MAX_CONCURRENT_LLM_ENV, DEFAULT_MAX_CONCURRENT_LLM))


def reasoning_temperature() -> float:
    return _env_float(TEMPERATURE_ENV, DEFAULT_TEMPERATURE)


def reasoning_thinking_config() -> dict[str, str] | None:
    """None (backend default) when THINKING_ENV=1; otherwise disabled."""
    return None if os.getenv(THINKING_ENV, "0") == "1" else {"type": "disabled"}


# ---------------------------------------------------------------------------
# Per-run model/effort override (operator-selected, request-scoped)
# ---------------------------------------------------------------------------

# Whitelisted so a request body can never inject an arbitrary model string or
# escalate to an unsupported effort level — unknown values fall back to the
# engine's defaults (env var / DEFAULT_TEMPERATURE-style behaviour) instead.
ALLOWED_MODELS = {"claude-opus-4-8", "claude-sonnet-5", "claude-haiku-4-5", "claude-fable-5"}
ALLOWED_EFFORTS = {"low", "medium", "high", "max"}


@dataclass
class ReasoningRunConfig:
    model: str | None = None
    effort: str | None = None


_run_config_var: contextvars.ContextVar[ReasoningRunConfig | None] = contextvars.ContextVar(
    "reasoning_run_config", default=None
)


def set_run_config(cfg: ReasoningRunConfig) -> contextvars.Token:
    """Bind a per-run model/effort override for the duration of one pipeline
    run. Unknown model/effort values are dropped (fall back to defaults) so a
    malformed request body can't inject an arbitrary model string."""
    validated = ReasoningRunConfig(
        model=cfg.model if cfg.model in ALLOWED_MODELS else None,
        effort=cfg.effort if cfg.effort in ALLOWED_EFFORTS else None,
    )
    return _run_config_var.set(validated)


def reset_run_config(token: contextvars.Token) -> None:
    _run_config_var.reset(token)


def current_run_config() -> ReasoningRunConfig:
    return _run_config_var.get() or ReasoningRunConfig()


def effort_thinking_config(effort: str | None) -> dict[str, str]:
    """High/Max effort turns on adaptive thinking; Low/Medium (and no effort)
    keep the safe disabled default (see THINKING_ENV note above)."""
    if (effort or "").lower() in ("high", "max"):
        return {"type": "adaptive"}
    return {"type": "disabled"}


# ---------------------------------------------------------------------------
# Transient classification (base predicate + SDK/CLI markers)
# ---------------------------------------------------------------------------

_SDK_TRANSIENT_MARKERS = (
    "process exited", "exit code", "exited with code", "connection closed",
    "connection reset", "broken pipe", "epipe", "stream closed",
    "control request timeout", "cli connection",
)


def is_reasoning_transient_error(exc: BaseException) -> bool:
    """Base ``is_transient_error`` OR claude_agent_sdk/CLI failure markers.

    Auth rejections are never transient (retrying a bad key just burns time);
    a missing CLI binary is deterministic and also excluded.
    """
    import src.agents.base.agent as base_agent

    if isinstance(exc, base_agent.ApiKeyError) or base_agent.is_auth_error(exc):
        return False
    if base_agent.is_transient_error(exc):
        return True
    module = type(exc).__module__.lower()
    name = type(exc).__name__.lower()
    if "claude_agent_sdk" in module or "claude_code_sdk" in module:
        # CLI process/connection/JSON-stream failures are retry-worthy;
        # a missing binary is not.
        return "notfound" not in name
    return any(marker in str(exc).lower() for marker in _SDK_TRANSIENT_MARKERS)


# ---------------------------------------------------------------------------
# Per-call stats (token-discipline observability in the execution trace)
# ---------------------------------------------------------------------------


class LlmCallStats:
    """Accumulates one pipeline run's LLM call records."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def record_call(self, agent_name: str, prompt_chars: int) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "agent": agent_name,
            "prompt_chars": prompt_chars,
            "transient_retries": 0,
            "structured_retry": False,
        }
        self.calls.append(entry)
        return entry

    @property
    def total_retries(self) -> int:
        return sum(c["transient_retries"] + int(c["structured_retry"]) for c in self.calls)

    @property
    def total_prompt_chars(self) -> int:
        return sum(c["prompt_chars"] for c in self.calls)


_stats_var: contextvars.ContextVar[LlmCallStats | None] = contextvars.ContextVar(
    "reasoning_llm_stats", default=None
)


@contextlib.contextmanager
def collect_llm_stats():
    """Bind a fresh stats accumulator for the duration of one pipeline run.
    asyncio.gather children and asyncio.to_thread copy the context, so calls
    made anywhere inside the run land in the same accumulator."""
    stats = LlmCallStats()
    token = _stats_var.set(stats)
    try:
        yield stats
    finally:
        _stats_var.reset(token)


# ---------------------------------------------------------------------------
# Concurrency bound (one semaphore per running event loop)
# ---------------------------------------------------------------------------

_semaphores: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]" = (
    weakref.WeakKeyDictionary()
)


def _loop_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    semaphore = _semaphores.get(loop)
    if semaphore is None:
        semaphore = asyncio.Semaphore(max_concurrent_llm())
        _semaphores[loop] = semaphore
    return semaphore


# ---------------------------------------------------------------------------
# Invocation (blocking helper run via asyncio.to_thread, with timeout)
# ---------------------------------------------------------------------------

_temperature_notice_logged = False


def _log_oauth_temperature_notice() -> None:
    """The CLI-OAuth backend has no temperature parameter; say so once."""
    global _temperature_notice_logged
    if _temperature_notice_logged:
        return
    import src.agents.base.agent as base_agent

    backend = os.getenv(base_agent.LLM_BACKEND_ENV, "claude").lower()
    if backend == "claude" and not os.getenv(base_agent.ANTHROPIC_API_KEY_ENV):
        logger.info(
            "Temperature %.2f requested but the Claude CLI-OAuth backend has "
            "no temperature parameter; the setting applies on API backends only.",
            reasoning_temperature(),
        )
    _temperature_notice_logged = True


def _call_with_transient_retry(
    fn: Any,
    *,
    agent_name: str,
    deadline: float | None,
    call_stats: dict[str, Any],
) -> Any:
    """Bounded retries on reasoning-transient failures only (modeled on the
    base ``call_with_retry``, which cannot take a custom predicate without
    modifying the base agent). Deterministic failures propagate immediately."""
    attempts = retry_attempts()
    delay = retry_base_delay()
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except Exception as exc:
            if not is_reasoning_transient_error(exc) or attempt == attempts:
                raise
            wait = delay * (2 ** (attempt - 1))
            if deadline is not None and time.monotonic() + wait > deadline - _DEADLINE_MARGIN_SECONDS:
                logger.warning(
                    "Transient failure in %r but the LLM deadline is near; "
                    "aborting backoff: %s", agent_name, exc,
                )
                raise
            call_stats["transient_retries"] += 1
            logger.warning(
                "Transient LLM failure in %r (attempt %d/%d): %s — retrying in %.1fs",
                agent_name, attempt, attempts, exc, wait,
            )
            time.sleep(wait)
    raise AssertionError("unreachable")  # pragma: no cover


def _invoke_structured(
    agent_name: str,
    system_prompt: str,
    user_prompt: str,
    parse_fn: Any,
    deadline: float | None,
    call_stats: dict[str, Any],
) -> Any:
    """One structured call: transient-retried raw invoke + parse, then one
    simplified-prompt retry (same as the base FR-031 behaviour). Auth errors
    fast-fail as ApiKeyError."""
    import src.agents.base.agent as base_agent
    from langchain_core.messages import HumanMessage

    temperature = reasoning_temperature()
    _log_oauth_temperature_notice()

    def _raw_invoke(prompt: str) -> Any:
        # Fresh agent per attempt: on the CLI backend every invoke is its own
        # session, and a fresh graph avoids retrying into broken state.
        cfg = current_run_config()
        thinking = effort_thinking_config(cfg.effort) if cfg.effort else reasoning_thinking_config()
        agent = base_agent.create_deepsense_agent(
            agent_name,
            system_prompt=system_prompt,
            temperature=temperature,
            thinking=thinking,
            model_override=cfg.model,
            effort=cfg.effort,
        )
        result = agent.invoke(
            {"messages": [HumanMessage(content=prompt)]},
            config={"recursion_limit": 20},
        )
        messages = result.get("messages", [])
        if not messages:
            raise ValueError(f"Agent {agent_name!r} returned no messages")
        return messages[-1].content

    def _attempt(prompt: str) -> Any:
        raw = _call_with_transient_retry(
            lambda: _raw_invoke(prompt),
            agent_name=agent_name,
            deadline=deadline,
            call_stats=call_stats,
        )
        try:
            return parse_fn(raw)
        except Exception as exc:
            # Stash the raw model output on the exception so callers (e.g.
            # harness.py's synthesis failure handler) can log what the model
            # actually said, not just the exception type.
            exc.raw_output = raw
            raise

    try:
        return _attempt(user_prompt)
    except Exception as exc:
        base_agent.raise_if_api_key_error(exc)
        call_stats["structured_retry"] = True
        logger.warning(
            "Agent %r failed on first structured attempt (%s); retrying once "
            "with a simplified prompt (FR-031)",
            agent_name, exc,
        )
        error_summary = str(exc).strip()[:500]
        retry_prompt = (
            "IMPORTANT: Your previous reply was rejected: "
            f"{error_summary}. Fix that and respond with ONLY the JSON object "
            "described in your instructions above — no other text before or "
            "after it.\n\n" + user_prompt
        )
        return _attempt(retry_prompt)


async def invoke_llm_json(
    agent_name: str,
    system_prompt: str,
    user_prompt: str,
    parse_fn: Any,
) -> Any:
    """Run one structured LLM call off the event loop with a hard timeout.

    The concurrency semaphore is acquired BEFORE the timeout clock starts, so
    queueing behind other calls never eats into a call's own time budget."""
    stats = _stats_var.get()
    call_stats = (
        stats.record_call(agent_name, len(system_prompt) + len(user_prompt))
        if stats is not None
        else {"transient_retries": 0, "structured_retry": False}
    )
    timeout = llm_timeout_seconds()
    async with _loop_semaphore():
        deadline = time.monotonic() + timeout
        return await asyncio.wait_for(
            asyncio.to_thread(
                _invoke_structured,
                agent_name,
                system_prompt,
                user_prompt,
                parse_fn,
                deadline,
                call_stats,
            ),
            timeout=timeout,
        )
