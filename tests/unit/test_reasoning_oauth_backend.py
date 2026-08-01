"""The reasoning engine over the Claude-CLI OAuth backend (no API key).

When DEEPSENSE_LLM_BACKEND=claude and no ANTHROPIC_API_KEY is set,
create_deepsense_agent selects ClaudeAgentSDKRunner (the local `claude`
login). These tests drive the REAL runner selection + the real engine
pipeline over the house fake claude_agent_sdk (tests/fake_claude_sdk.py
pattern), pinning:

- the engine works keyless end-to-end through the OAuth runner,
- fan-out auto-degrades to single-pass on this backend (one CLI call),
- a misconfigured box (OAuth kill switch on, still no key) degrades to the
  grounded fallback instead of erroring.
"""
from __future__ import annotations

import httpx
import pytest
import src.agents.base.agent as base_agent

from cyber_exposure.reasoning.harness import ReasoningEngine, backend_supports_fanout
from cyber_exposure.reasoning.profiles import CYBER_PROFILE
from tests._fakes import FakeValkeyClient
from tests.fake_claude_sdk import install_fake_sdk
from tests.reasoning_helpers import synthesizer_reply

FINDING = {
    "finding_id": "f-oauth-1",
    "finding_type": "anomaly",
    "entity_identifier": "HOST-198.51.100.23",
    "confidence_score": 0.9,
    "severity": "critical",
    "reasoning_narrative": "Unauthenticated MongoDB exposed on port 27017 at 03:00.",
    "detected_at": "2026-07-18T02:01:32+00:00",
    "trigger_event_id": "e-oauth-1",
}


def _findings_client() -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"findings": [FINDING]})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.fixture
def oauth_env(monkeypatch):
    """Make backend selection resolve to the Claude-CLI OAuth runner."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("DEEPSENSE_CLAUDE_OAUTH", raising=False)
    monkeypatch.delenv("DEEPSENSE_REASONING_FANOUT", raising=False)
    monkeypatch.delenv("DEEPSENSE_REASONING_LLM_DISABLED", raising=False)
    monkeypatch.setenv("DEEPSENSE_LLM_BACKEND", "claude")
    # conftest's autouse hermeticity fixture forces this False; re-enable.
    monkeypatch.setattr(base_agent, "claude_oauth_available", lambda: True)
    return monkeypatch


class TestOAuthBackend:
    def test_backend_selection_is_the_oauth_runner(self, oauth_env):
        agent = base_agent.create_deepsense_agent("probe", system_prompt="p")
        assert isinstance(agent, base_agent.ClaudeAgentSDKRunner)

    def test_fanout_auto_disabled_on_oauth(self, oauth_env):
        assert backend_supports_fanout() is False

    @pytest.mark.asyncio
    async def test_engine_end_to_end_over_oauth_runner(self, oauth_env):
        capture: dict = {}
        install_fake_sdk(
            oauth_env,
            results=[
                synthesizer_reply(
                    "Critical unauthenticated database exposure with readable data.",
                    0.9,
                    [
                        {"type": "finding", "id": "f-oauth-1", "description": "critical"},
                        {"type": "finding", "id": "f-hallucinated", "description": "fake"},
                    ],
                )
            ],
            capture=capture,
        )
        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client()
        )
        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.23 last night?"
        )

        # the CLI runner actually served the call
        assert "Operator question" in capture["prompt"]
        assert "Reasoning Agent" in capture["options"].kwargs["system_prompt"]
        # extended thinking is disabled by default on the CLI path: it roughly
        # doubled a synthesize call's output tokens, blowing the demo timeout
        assert capture["options"].kwargs["thinking"] == {"type": "disabled"}
        # single-pass on this backend, verified + grounded as usual
        assert conclusion.execution_trace["plan"] == "SIMPLE"
        assert conclusion.execution_trace["llm_calls"] == 1
        # cited: the real finding; dropped: the hallucinated id
        assert {e.id for e in conclusion.supporting_evidence} == {"f-oauth-1"}
        assert conclusion.degraded is False

    @pytest.mark.asyncio
    async def test_thinking_env_restores_backend_default(self, oauth_env):
        """DEEPSENSE_REASONING_THINKING=1 leaves thinking to the CLI default."""
        oauth_env.setenv("DEEPSENSE_REASONING_THINKING", "1")
        capture: dict = {}
        install_fake_sdk(
            oauth_env,
            results=[
                synthesizer_reply(
                    "Answer.",
                    0.9,
                    [{"type": "finding", "id": "f-oauth-1", "description": "critical"}],
                )
            ],
            capture=capture,
        )
        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client()
        )
        await engine.reason("What happened with HOST-198.51.100.23 last night?")
        assert "thinking" not in capture["options"].kwargs

    @pytest.mark.asyncio
    async def test_kill_switch_without_key_degrades_to_grounded_fallback(self, oauth_env):
        """DEEPSENSE_CLAUDE_OAUTH=0 with no API key = misconfigured box: the
        engine must still answer (degraded, evidence-derived confidence)."""
        oauth_env.setenv("DEEPSENSE_CLAUDE_OAUTH", "0")
        oauth_env.setenv("DEEPSENSE_REASONING_LLM_EXTRACTION", "0")
        engine = ReasoningEngine(
            CYBER_PROFILE, FakeValkeyClient(), "http://mon", http_client=_findings_client()
        )
        conclusion = await engine.reason(
            "What happened with HOST-198.51.100.23 last night?"
        )
        assert conclusion.degraded is True
        assert conclusion.execution_trace["plan"] == "FALLBACK"
        assert {e.id for e in conclusion.supporting_evidence} == {"f-oauth-1", "e-oauth-1"}
        assert conclusion.confidence_score == pytest.approx(0.6 * 0.9, abs=1e-3)
