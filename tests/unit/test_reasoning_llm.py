"""Unit tests for the reasoning-owned LLM call layer (cyber_exposure/reasoning/llm.py):
transient retry with the reasoning transient predicate, structured
simplified-prompt retry, ApiKeyError fast-fail, the per-loop concurrency
semaphore, temperature passthrough, and per-call stats."""
from __future__ import annotations

import asyncio
import threading
import time

import pytest
import src.agents.base.agent as base_agent

from cyber_exposure.reasoning import llm as reasoning_llm
from cyber_exposure.reasoning.llm import (
    ReasoningRunConfig,
    collect_llm_stats,
    current_run_config,
    effort_thinking_config,
    invoke_llm_json,
    is_reasoning_transient_error,
    reset_run_config,
    set_run_config,
)
from cyber_exposure.reasoning.synthesize import parse_analyst_report, parse_draft_conclusion
from tests.reasoning_helpers import (
    FlakyScriptedGraph,
    ScriptedGraph,
    install_scripted_llm,
    synthesizer_reply,
)

GOOD_REPLY = synthesizer_reply(
    "answer", 0.8, [{"type": "finding", "id": "f-1", "description": "d"}]
)


def _sdk_error(name: str, message: str = "boom") -> BaseException:
    """Fabricate an exception that looks like it came from claude_agent_sdk."""
    exc_type = type(name, (Exception,), {"__module__": "claude_agent_sdk._errors"})
    return exc_type(message)


@pytest.fixture(autouse=True)
def _fast_retries(monkeypatch):
    monkeypatch.setenv("DEEPSENSE_REASONING_RETRY_BASE_DELAY", "0")
    monkeypatch.delenv("DEEPSENSE_REASONING_RETRY_ATTEMPTS", raising=False)
    monkeypatch.delenv("DEEPSENSE_REASONING_TEMPERATURE", raising=False)
    monkeypatch.delenv("DEEPSENSE_REASONING_MAX_CONCURRENT_LLM", raising=False)


class TestTransientPredicate:
    def test_sdk_process_error_is_transient(self):
        assert is_reasoning_transient_error(_sdk_error("ProcessError")) is True

    def test_sdk_cli_not_found_is_deterministic(self):
        assert is_reasoning_transient_error(_sdk_error("CLINotFoundError")) is False

    def test_base_keywords_still_covered(self):
        assert is_reasoning_transient_error(Exception("connection reset by peer")) is True

    def test_marker_in_message(self):
        assert is_reasoning_transient_error(Exception("CLI process exited with code 1")) is True

    def test_parse_error_not_transient(self):
        assert is_reasoning_transient_error(ValueError("No parseable JSON object")) is False

    def test_api_key_error_not_transient(self):
        assert is_reasoning_transient_error(base_agent.ApiKeyError("rejected")) is False


class TestTransientRetry:
    @pytest.mark.asyncio
    async def test_flaky_call_retries_with_same_prompt(self, monkeypatch):
        graph = FlakyScriptedGraph(GOOD_REPLY, [_sdk_error("ProcessError")])
        install_scripted_llm(monkeypatch, {}, graphs={"synthesizer": graph})

        with collect_llm_stats() as stats:
            draft = await invoke_llm_json(
                "cyber-reasoning-synthesizer", "system", "the question", parse_draft_conclusion
            )

        assert draft.answer == "answer"
        assert len(graph.invocations) == 2
        # transient retry re-sends the SAME prompt (not the simplified one)
        prompts = [state["messages"][0].content for state in graph.invocations]
        assert prompts[0] == prompts[1] == "the question"
        assert stats.calls[0]["transient_retries"] == 1
        assert stats.calls[0]["structured_retry"] is False
        assert stats.total_retries == 1

    @pytest.mark.asyncio
    async def test_garbage_json_triggers_simplified_structured_retry(self, monkeypatch):
        graph = ScriptedGraph("garbage {not json")
        install_scripted_llm(monkeypatch, {}, graphs={"synthesizer": graph})

        with collect_llm_stats() as stats:
            with pytest.raises(Exception):
                await invoke_llm_json(
                    "cyber-reasoning-synthesizer", "system", "the question", parse_draft_conclusion
                )

        assert len(graph.invocations) == 2
        prompts = [state["messages"][0].content for state in graph.invocations]
        assert prompts[0] == "the question"
        assert prompts[1].startswith("IMPORTANT:")
        assert stats.calls[0]["structured_retry"] is True

    @pytest.mark.asyncio
    async def test_auth_error_fast_fails_single_invocation(self, monkeypatch):
        graph = FlakyScriptedGraph(
            GOOD_REPLY, [base_agent.ApiKeyError("key rejected"), base_agent.ApiKeyError("x")]
        )
        install_scripted_llm(monkeypatch, {}, graphs={"synthesizer": graph})

        with pytest.raises(base_agent.ApiKeyError):
            await invoke_llm_json(
                "cyber-reasoning-synthesizer", "system", "q", parse_draft_conclusion
            )
        assert len(graph.invocations) == 1

    @pytest.mark.asyncio
    async def test_transient_exhaustion_raises(self, monkeypatch):
        always_failing = FlakyScriptedGraph(
            GOOD_REPLY, [_sdk_error("ProcessError") for _ in range(10)]
        )
        install_scripted_llm(monkeypatch, {}, graphs={"synthesizer": always_failing})

        with pytest.raises(Exception):
            await invoke_llm_json(
                "cyber-reasoning-synthesizer", "system", "q", parse_draft_conclusion
            )
        # 2 transient attempts per structured attempt x 2 structured attempts
        assert len(always_failing.invocations) == 4

    def test_deadline_aborts_backoff(self, monkeypatch):
        """When the outer wait_for deadline is near, a transient failure must
        propagate immediately instead of sleeping into the deadline."""
        monkeypatch.setenv("DEEPSENSE_REASONING_RETRY_BASE_DELAY", "30")
        calls = {"n": 0}

        def _always_transient():
            calls["n"] += 1
            raise _sdk_error("ProcessError")

        started = time.monotonic()
        with pytest.raises(Exception):
            reasoning_llm._call_with_transient_retry(
                _always_transient,
                agent_name="probe",
                deadline=time.monotonic() + 1.0,
                call_stats={"transient_retries": 0, "structured_retry": False},
            )
        assert time.monotonic() - started < 5.0
        assert calls["n"] == 1  # no retry: backoff would cross the deadline


class TestSemaphore:
    @pytest.mark.asyncio
    async def test_concurrent_calls_bounded(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_MAX_CONCURRENT_LLM", "2")

        lock = threading.Lock()
        state = {"in_flight": 0, "max_in_flight": 0}

        class SlowGraph(ScriptedGraph):
            def invoke(self, state_dict, config=None):
                with lock:
                    state["in_flight"] += 1
                    state["max_in_flight"] = max(state["max_in_flight"], state["in_flight"])
                time.sleep(0.05)
                with lock:
                    state["in_flight"] -= 1
                return super().invoke(state_dict, config)

        def _factory(agent_name, tools=None, system_prompt=None, model_override=None,
                     temperature=None, **kwargs):
            return SlowGraph('{"assessment": "ok"}')

        monkeypatch.setattr("src.agents.base.agent.create_deepsense_agent", _factory)

        await asyncio.gather(
            *(
                invoke_llm_json(f"cyber-analyst-{i}", "s", "q", parse_analyst_report)
                for i in range(5)
            )
        )
        assert state["max_in_flight"] <= 2


class TestTemperature:
    @pytest.mark.asyncio
    async def test_default_temperature_zero_recorded(self, monkeypatch):
        graphs = install_scripted_llm(monkeypatch, {"synthesizer": GOOD_REPLY})
        await invoke_llm_json("cyber-reasoning-synthesizer", "s", "q", parse_draft_conclusion)
        assert all(g.temperature == 0.0 for g in graphs.values())

    @pytest.mark.asyncio
    async def test_env_temperature_passthrough(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_TEMPERATURE", "0.3")
        graphs = install_scripted_llm(monkeypatch, {"synthesizer": GOOD_REPLY})
        await invoke_llm_json("cyber-reasoning-synthesizer", "s", "q", parse_draft_conclusion)
        assert all(g.temperature == 0.3 for g in graphs.values())


class TestEffortThinkingConfig:
    @pytest.mark.parametrize("effort", ["low", "medium", None, "", "bogus"])
    def test_low_medium_and_unknown_disable_thinking(self, effort):
        assert effort_thinking_config(effort) == {"type": "disabled"}

    @pytest.mark.parametrize("effort", ["high", "max", "HIGH", "Max"])
    def test_high_and_max_enable_adaptive_thinking(self, effort):
        assert effort_thinking_config(effort) == {"type": "adaptive"}


class TestRunConfigWhitelisting:
    def test_known_model_and_effort_are_kept(self):
        token = set_run_config(ReasoningRunConfig(model="claude-opus-4-8", effort="high"))
        try:
            cfg = current_run_config()
            assert cfg.model == "claude-opus-4-8"
            assert cfg.effort == "high"
        finally:
            reset_run_config(token)

    def test_unknown_model_and_effort_are_dropped(self):
        token = set_run_config(ReasoningRunConfig(model="gpt-4o", effort="ludicrous"))
        try:
            cfg = current_run_config()
            assert cfg.model is None
            assert cfg.effort is None
        finally:
            reset_run_config(token)

    def test_no_config_bound_returns_defaults(self):
        assert current_run_config() == ReasoningRunConfig(model=None, effort=None)


class TestRunConfigThreadedIntoInvoke:
    @pytest.mark.asyncio
    async def test_model_and_effort_reach_create_deepsense_agent(self, monkeypatch):
        captured: dict = {}

        def _factory(agent_name, tools=None, system_prompt=None, model_override=None,
                     temperature=None, thinking=None, effort=None, **kwargs):
            captured["model_override"] = model_override
            captured["effort"] = effort
            captured["thinking"] = thinking
            return ScriptedGraph(GOOD_REPLY)

        monkeypatch.setattr("src.agents.base.agent.create_deepsense_agent", _factory)

        token = set_run_config(ReasoningRunConfig(model="claude-fable-5", effort="high"))
        try:
            await invoke_llm_json(
                "cyber-reasoning-synthesizer", "s", "q", parse_draft_conclusion
            )
        finally:
            reset_run_config(token)

        assert captured["model_override"] == "claude-fable-5"
        assert captured["effort"] == "high"
        assert captured["thinking"] == {"type": "adaptive"}

    @pytest.mark.asyncio
    async def test_no_run_config_falls_back_to_env_thinking(self, monkeypatch):
        captured: dict = {}

        def _factory(agent_name, tools=None, system_prompt=None, model_override=None,
                     temperature=None, thinking=None, effort=None, **kwargs):
            captured["model_override"] = model_override
            captured["effort"] = effort
            captured["thinking"] = thinking
            return ScriptedGraph(GOOD_REPLY)

        monkeypatch.setattr("src.agents.base.agent.create_deepsense_agent", _factory)

        await invoke_llm_json(
            "cyber-reasoning-synthesizer", "s", "q", parse_draft_conclusion
        )

        assert captured["model_override"] is None
        assert captured["effort"] is None
        assert captured["thinking"] == {"type": "disabled"}


class TestStats:
    @pytest.mark.asyncio
    async def test_prompt_chars_recorded_per_call(self, monkeypatch):
        install_scripted_llm(monkeypatch, {"synthesizer": GOOD_REPLY})
        with collect_llm_stats() as stats:
            await invoke_llm_json(
                "cyber-reasoning-synthesizer", "sys", "the user prompt", parse_draft_conclusion
            )
        assert stats.calls[0]["agent"] == "cyber-reasoning-synthesizer"
        assert stats.calls[0]["prompt_chars"] == len("sys") + len("the user prompt")
        assert stats.total_prompt_chars == stats.calls[0]["prompt_chars"]

    @pytest.mark.asyncio
    async def test_no_collector_is_safe(self, monkeypatch):
        install_scripted_llm(monkeypatch, {"synthesizer": GOOD_REPLY})
        draft = await invoke_llm_json(
            "cyber-reasoning-synthesizer", "s", "q", parse_draft_conclusion
        )
        assert draft.answer == "answer"
