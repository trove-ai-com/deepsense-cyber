"""Shared helpers for reasoning-engine tests and the golden eval harness.

House pattern (tests/integration/test_dedup_e2e.py): the LLM graph factory is
monkeypatched to a scripted fake; storage is a fake (unit/eval) or a
testcontainer (integration); HTTP dependencies run in-process via
httpx.ASGITransport.
"""
from __future__ import annotations

import json
from typing import Any

import httpx

from cyber_exposure.simulation.scenario import ScenarioBuild
from tests._fakes import FakeValkeyClient


class ScriptedGraph:
    """Stands in for whatever create_deepsense_agent returns: invoke() replies
    with the scripted content for the matching agent, echoing the reference
    implementation's {"messages": [...]} state contract."""

    def __init__(self, reply: str) -> None:
        self.reply = reply
        self.invocations: list[dict[str, Any]] = []
        self.temperature: float | None = None

    def invoke(self, state: dict[str, Any], config: Any = None) -> dict[str, Any]:
        from langchain_core.messages import AIMessage

        self.invocations.append(state)
        return {"messages": [AIMessage(content=self.reply)]}


class FlakyScriptedGraph(ScriptedGraph):
    """Raises the given exceptions for the first N invoke() calls, then
    replies normally — for the reasoning LLM layer's transient-retry tests."""

    def __init__(self, reply: str, failures: list[BaseException]) -> None:
        super().__init__(reply)
        self.failures = list(failures)

    def invoke(self, state: dict[str, Any], config: Any = None) -> dict[str, Any]:
        self.invocations.append(state)
        if self.failures:
            raise self.failures.pop(0)
        from langchain_core.messages import AIMessage

        return {"messages": [AIMessage(content=self.reply)]}


def install_scripted_llm(
    monkeypatch,
    replies: dict[str, str],
    default: str | None = None,
    graphs: dict[str, ScriptedGraph] | None = None,
):
    """Monkeypatches create_deepsense_agent (at its definition site, which is
    also where the reasoning LLM layer resolves it) to return a ScriptedGraph
    per agent_name prefix. `replies` maps agent-name substrings to JSON
    replies; `default` answers anything unmatched; `graphs` maps agent-name
    substrings to pre-built graph instances (e.g. FlakyScriptedGraph), which
    take precedence and are returned on every matching construction."""
    created: dict[str, ScriptedGraph] = {}

    def _factory(agent_name: str, tools=None, system_prompt=None, model_override=None,
                 temperature=None, **kwargs):
        graph: ScriptedGraph | None = None
        for needle, prebuilt in (graphs or {}).items():
            if needle in agent_name:
                graph = prebuilt
                break
        if graph is None:
            for needle, reply in replies.items():
                if needle in agent_name:
                    graph = ScriptedGraph(reply)
                    break
        if graph is None:
            if default is None:
                raise AssertionError(f"No scripted reply for agent {agent_name!r}")
            graph = ScriptedGraph(default)
        graph.temperature = temperature
        created[agent_name] = graph
        return graph

    monkeypatch.setattr("src.agents.base.agent.create_deepsense_agent", _factory)
    return created


def synthesizer_reply(
    answer: str,
    confidence: float,
    evidence: list[dict[str, str]],
    actions: list[dict[str, str]] | None = None,
    hypotheses: list[dict[str, Any]] | None = None,
    assessment_changers: list[str] | None = None,
    revises_conclusion_ids: list[str] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "answer": answer,
        "confidence_score": confidence,
        "supporting_evidence": evidence,
        "recommended_actions": actions or [],
        "reasoning_narrative": "scripted",
    }
    if hypotheses is not None:
        payload["hypotheses"] = hypotheses
    if assessment_changers is not None:
        payload["assessment_changers"] = assessment_changers
    if revises_conclusion_ids is not None:
        payload["revises_conclusion_ids"] = revises_conclusion_ids
    return json.dumps(payload)


async def seed_into_fakes(
    build: ScenarioBuild,
    valkey: FakeValkeyClient | None = None,
    core_sim_client: httpx.AsyncClient | None = None,
) -> FakeValkeyClient:
    """Seeds a ScenarioBuild into a FakeValkeyClient (and, when a client is
    given, the core-sim app) through the real ScenarioSeeder code path."""
    from cyber_exposure.simulation.seeder import ScenarioSeeder

    valkey = valkey or FakeValkeyClient()
    seeder = ScenarioSeeder(
        valkey,
        core_sim_url="http://core-sim" if core_sim_client else None,
        http_client=core_sim_client,
    )
    await seeder.seed(build)
    return valkey


def core_sim_asgi_client() -> httpx.AsyncClient:
    """In-process client for the core simulator app (no lifespan: module
    globals are seeded via /_sim/load or directly)."""
    from cyber_exposure.simulation import core_sim_api

    transport = httpx.ASGITransport(app=core_sim_api.app)
    return httpx.AsyncClient(transport=transport, base_url="http://core-sim")


def scenario_evidence_ids(
    build: ScenarioBuild, prior_conclusions: list[dict[str, Any]] | None = None
) -> set[str]:
    """Every id the registry could legitimately contain for a seeded build
    (plus any seeded prior working conclusions)."""
    ids: set[str] = set()
    for finding in build.findings:
        ids.add(str(finding["finding_id"]))
        for event_id in finding.get("source_event_ids") or []:
            ids.add(str(event_id))
        if finding.get("trigger_event_id"):
            ids.add(str(finding["trigger_event_id"]))
    for event in build.events:
        ids.add(str(event["event_id"]))
    for pod in build.pod_results:
        ids.add(str(pod["event_id"]))
    for conclusion in prior_conclusions or []:
        ids.add(str(conclusion["conclusion_id"]))
    return ids


def resolve_refs(
    build: ScenarioBuild,
    refs: list[str],
    prior_conclusions: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Resolves 'finding:F3' / 'event:E1' / 'conclusion:C1' golden-case refs
    to concrete ids. Conclusion refs match the `ref` key of seeded
    prior_conclusions blocks."""
    conclusions_by_ref = {
        str(c.get("ref")): c for c in prior_conclusions or [] if c.get("ref")
    }
    resolved: list[str] = []
    for ref in refs:
        kind, _, name = ref.partition(":")
        if kind == "finding":
            resolved.append(str(build.findings_by_ref[name]["finding_id"]))
        elif kind == "event":
            resolved.append(str(build.events_by_ref[name]["event_id"]))
        elif kind == "conclusion":
            resolved.append(str(conclusions_by_ref[name]["conclusion_id"]))
        else:
            raise ValueError(f"Unknown golden ref {ref!r}")
    return resolved
