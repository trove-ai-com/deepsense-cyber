"""Golden Q&A eval harness — the reasoning engine's regression net.

Each golden file pairs a scenario fixture with question cases and expected
grounding properties. Two execution tiers:

- CI tier (always on): the LLM is scripted, so the assertions pin the
  HARNESS — extraction chain, plan shape, evidence verification (hallucinated
  ids dropped), confidence clamps, fallback floor. Any prompt/profile/pipeline
  change that breaks grounding fails here, deterministically, with no API key.
- Live tier (DEEPSENSE_EVAL_LIVE=1): the same cases run against the real
  backend as a pre-demo smoke; assertions relax to grounding invariants.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from cyber_exposure.reasoning.harness import ReasoningEngine
from cyber_exposure.reasoning.profiles import PROFILES
from cyber_exposure.simulation import core_sim_api
from cyber_exposure.simulation.scenario import build_scenario, load_scenario
from tests.reasoning_helpers import (
    core_sim_asgi_client,
    install_scripted_llm,
    resolve_refs,
    scenario_evidence_ids,
    seed_into_fakes,
    synthesizer_reply,
)

GOLDEN_DIR = Path(__file__).parent / "golden"
HALLUCINATED_ID = "00000000-dead-beef-0000-000000000000"

_SUITES = [
    (path, json.loads(path.read_text())) for path in sorted(GOLDEN_DIR.glob("*.json"))
]
_CASES = [
    pytest.param(suite, case, id=f"{path.stem}::{case['id']}")
    for path, suite in _SUITES
    for case in suite["cases"]
]


@pytest.fixture(autouse=True)
def _clean_core_sim():
    core_sim_api._findings.clear()
    yield
    core_sim_api._findings.clear()


def _scripted_hypotheses(build, scripted, prior) -> list[dict] | None:
    """Resolve support_refs/contradicting_refs in a golden case's hypotheses
    block to concrete ids (plus an optional hallucinated support id)."""
    if "hypotheses" not in scripted:
        return None
    resolved = []
    for hyp in scripted["hypotheses"]:
        support = resolve_refs(build, hyp.get("support_refs", []), prior)
        if hyp.get("inject_hallucinated_support"):
            support.append(HALLUCINATED_ID)
        resolved.append(
            {
                "label": hyp["label"],
                "statement": hyp.get("statement", ""),
                "support_ids": support,
                "contradicting_ids": resolve_refs(
                    build, hyp.get("contradicting_refs", []), prior
                ),
                "score": hyp.get("score", 0.5),
                "selected": hyp.get("selected", False),
            }
        )
    return resolved


async def _engine_for(suite, monkeypatch, case) -> tuple[ReasoningEngine, object, list]:
    build = build_scenario(load_scenario(suite["scenario_fixture"]), run_id="eval")
    core_client = core_sim_asgi_client()
    valkey = await seed_into_fakes(build, core_sim_client=core_client)
    profile = PROFILES[suite["profile"]]

    # Additive prior working conclusions (compounding-memory cases): seeded
    # straight into the domain conclusion namespace the gatherer reads.
    prior = case.get("prior_conclusions", [])
    for record in prior:
        stored = {k: v for k, v in record.items() if k != "ref"}
        await valkey.write(
            profile.conclusion_key(str(record["conclusion_id"])), stored
        )

    monkeypatch.setenv("DEEPSENSE_REASONING_FANOUT", "1" if case.get("fanout") else "0")
    if case.get("hypothesis_damper"):
        monkeypatch.setenv("DEEPSENSE_REASONING_HYPOTHESIS_DAMPER", "1")
    else:
        monkeypatch.delenv("DEEPSENSE_REASONING_HYPOTHESIS_DAMPER", raising=False)
    if case["mode"] == "llm_disabled":
        monkeypatch.setenv("DEEPSENSE_REASONING_LLM_DISABLED", "1")
    else:
        monkeypatch.delenv("DEEPSENSE_REASONING_LLM_DISABLED", raising=False)
        scripted = case["scripted"]
        evidence = [
            {"type": "finding", "id": evidence_id, "description": "scripted"}
            for evidence_id in resolve_refs(build, scripted["evidence_refs"], prior)
        ]
        if scripted.get("inject_hallucinated"):
            evidence.append(
                {"type": "finding", "id": HALLUCINATED_ID, "description": "hallucinated"}
            )
        extractor_entities = scripted.get("extractor_entities", [])
        install_scripted_llm(
            monkeypatch,
            {
                "entity-extractor": json.dumps({"entities": extractor_entities}),
                "analyst": json.dumps(
                    {
                        "assessment": "scripted scope assessment",
                        "notable_evidence_ids": [],
                        "deviations_vs_baseline": ["after-hours"],
                    }
                ),
                "synthesizer": synthesizer_reply(
                    scripted["answer"],
                    scripted["confidence"],
                    evidence,
                    hypotheses=_scripted_hypotheses(build, scripted, prior),
                    assessment_changers=scripted.get("assessment_changers"),
                    revises_conclusion_ids=(
                        resolve_refs(build, scripted["revises_refs"], prior)
                        if "revises_refs" in scripted
                        else None
                    ),
                ),
            },
        )

    engine = ReasoningEngine(profile, valkey, "http://core-sim", http_client=core_client)
    return engine, build, prior


@pytest.mark.asyncio
@pytest.mark.parametrize("suite,case", _CASES)
async def test_golden_case(monkeypatch, suite, case):
    engine, build, prior = await _engine_for(suite, monkeypatch, case)
    conclusion = await engine.reason(case["question"], entity_id=case.get("entity_id"))

    expect = case["expect"]
    cited = {e.id for e in conclusion.supporting_evidence}
    legit_ids = scenario_evidence_ids(build, prior)

    # grounding: everything cited exists in the seeded scenario
    assert cited <= legit_ids, f"ungrounded ids: {cited}"
    assert HALLUCINATED_ID not in cited

    for required in resolve_refs(build, expect["required_evidence_refs"], prior):
        assert required in cited, f"missing required evidence {required}"

    assert expect["confidence_min"] <= conclusion.confidence_score <= expect["confidence_max"]
    assert conclusion.degraded is expect["degraded"]
    for phrase in expect.get("must_mention", []):
        assert phrase.lower() in conclusion.answer.lower(), f"answer must mention {phrase!r}"
    if "plan" in expect:
        assert conclusion.execution_trace["plan"] == expect["plan"]
    if "extraction_method" in expect:
        assert conclusion.execution_trace["extraction_method"] == expect["extraction_method"]
    if "scopes" in expect:
        assert set(expect["scopes"]) <= set(conclusion.execution_trace.get("scopes", []))

    # cross-stream timeline + deterministic motifs (from the trace; keyless)
    timeline = conclusion.execution_trace.get("timeline", {})
    if "timeline_streams" in expect:
        streams = {entry["stream"] for entry in timeline.get("entries", [])}
        assert set(expect["timeline_streams"]) <= streams, f"timeline streams: {streams}"
    if "motifs" in expect:
        detected = {motif["name"] for motif in timeline.get("motifs", [])}
        assert set(expect["motifs"]) <= detected, f"motifs detected: {detected}"

    # competing hypotheses: verified, grounded, exactly one selected
    if case["mode"] == "scripted" and "hypotheses" in case["scripted"]:
        assert sum(h.selected for h in conclusion.hypotheses) == 1
        hypothesis_ids = {
            i for h in conclusion.hypotheses for i in h.support_ids + h.contradicting_ids
        }
        assert hypothesis_ids <= legit_ids
        assert HALLUCINATED_ID not in hypothesis_ids
    if "hypotheses_count" in expect:
        assert len(conclusion.hypotheses) == expect["hypotheses_count"]
    if "hypotheses_selected" in expect:
        selected = next(h for h in conclusion.hypotheses if h.selected)
        assert selected.label == expect["hypotheses_selected"]

    # compounding memory: prior working conclusions cited and superseded
    if "built_on_refs" in expect:
        assert conclusion.built_on_conclusion_ids == resolve_refs(
            build, expect["built_on_refs"], prior
        )
    if "revises_refs" in expect:
        assert conclusion.revises_conclusion_ids == resolve_refs(
            build, expect["revises_refs"], prior
        )


_LIVE = os.getenv("DEEPSENSE_EVAL_LIVE") == "1"
_LIVE_CASES = [p for p in _CASES if p.values[1]["mode"] == "scripted"]


@pytest.mark.skipif(not _LIVE, reason="live eval runs only with DEEPSENSE_EVAL_LIVE=1")
@pytest.mark.asyncio
@pytest.mark.parametrize("suite,case", _LIVE_CASES)
async def test_golden_case_live(monkeypatch, suite, case):
    """Pre-demo smoke against the real LLM backend: grounding invariants,
    plus an opt-in ``live_expect`` block for recall/mention checks. Labels
    and phrasing are free-form against a real backend, so this stays looser
    than the CI tier's exact-shape assertions (finding 15)."""
    build = build_scenario(load_scenario(suite["scenario_fixture"]), run_id="eval-live")
    core_client = core_sim_asgi_client()
    valkey = await seed_into_fakes(build, core_sim_client=core_client)

    profile = PROFILES[suite["profile"]]
    # Compounding-memory cases (Beat 5b) need their prior_conclusions seeded
    # here too, or resolve_refs(..., "conclusion:X", ...) below would KeyError
    # on an unseeded ref.
    prior = case.get("prior_conclusions", [])
    for record in prior:
        stored = {k: v for k, v in record.items() if k != "ref"}
        await valkey.write(profile.conclusion_key(str(record["conclusion_id"])), stored)

    engine = ReasoningEngine(profile, valkey, "http://core-sim", http_client=core_client)
    conclusion = await engine.reason(case["question"], entity_id=case.get("entity_id"))

    legit_ids = scenario_evidence_ids(build, prior)
    assert len(conclusion.answer) > 20
    assert 0.0 <= conclusion.confidence_score <= 1.0
    cited = {e.id for e in conclusion.supporting_evidence}
    assert cited <= legit_ids, f"ungrounded ids: {cited}"
    # competing-hypotheses contract against the real backend (the
    # prompt-tuning gate): 2-3 mutually exclusive frames, one selected,
    # every hypothesis id grounded in the scenario.
    assert 2 <= len(conclusion.hypotheses) <= 3, "expected 2-3 hypotheses"
    assert sum(h.selected for h in conclusion.hypotheses) == 1
    hypothesis_ids = {
        i for h in conclusion.hypotheses for i in h.support_ids + h.contradicting_ids
    }
    assert hypothesis_ids <= legit_ids

    live_expect = case.get("live_expect")
    if live_expect:
        if "required_evidence_refs" in live_expect:
            required = resolve_refs(build, live_expect["required_evidence_refs"], prior)
            missing = [r for r in required if r not in cited]
            assert not missing, f"live answer recall miss: {missing}"
        for phrase in live_expect.get("must_mention", []):
            assert phrase.lower() in conclusion.answer.lower(), f"live answer must mention {phrase!r}"
        if "hypotheses_selected_keyword" in live_expect:
            selected = next(h for h in conclusion.hypotheses if h.selected)
            keyword = live_expect["hypotheses_selected_keyword"].lower()
            haystack = f"{selected.label} {selected.statement}".lower()
            assert keyword in haystack, (
                f"selected hypothesis {selected.label!r} / {selected.statement!r} "
                f"does not mention {keyword!r}"
            )
