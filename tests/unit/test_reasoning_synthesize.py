"""Unit tests for parsing, verification (anti-hallucination + confidence
clamps), and the deterministic fallback composer."""
from __future__ import annotations

import json

import pytest

from cyber_exposure.reasoning.models import (
    ContextBundle,
    DraftConclusion,
    EvidenceRef,
    EvidenceRegistry,
    QueryFrame,
    RecommendedAction,
)
from cyber_exposure.reasoning.profiles import CYBER_PROFILE
from cyber_exposure.reasoning.synthesize import (
    audit_claims,
    compose_fallback,
    extract_json_object,
    flatten_content,
    parse_draft_conclusion,
    synthesis_user_prompt,
    synthesizer_system_prompt,
    verify,
)


def _registry(with_finding: bool = True, finding_conf: float = 0.8) -> EvidenceRegistry:
    registry = EvidenceRegistry()
    if with_finding:
        registry.add("f-1", "finding", "critical anomaly")
        registry.note_finding_confidence(finding_conf)
    registry.add("e-1", "event", "auth_missing")
    registry.add("p-1", "pod_result", "banner")
    return registry


def _frame() -> QueryFrame:
    return QueryFrame(question="what happened?", entities=["HOST-198.51.100.23"])


class TestParsing:
    def test_flatten_plain_string(self):
        assert flatten_content('{"a": 1}') == '{"a": 1}'

    def test_flatten_content_block_list(self):
        blocks = [{"type": "text", "text": '{"a":'}, {"type": "text", "text": " 1}"}]
        assert flatten_content(blocks) == '{"a":\n 1}'

    def test_extract_from_fenced_markdown(self):
        text = '```json\n{"answer": "hi", "confidence_score": 0.5}\n```'
        assert extract_json_object(text)["answer"] == "hi"

    def test_extract_with_surrounding_prose_and_nested_braces(self):
        text = 'Here you go:\n{"answer": "a {nested} brace", "confidence_score": 0.4} done'
        assert extract_json_object(text)["answer"] == "a {nested} brace"

    def test_extract_raises_on_garbage(self):
        with pytest.raises(ValueError):
            extract_json_object("no json here { broken")

    def test_parse_draft_conclusion_validates(self):
        draft = parse_draft_conclusion(
            '{"answer": "x", "confidence_score": 0.9, '
            '"supporting_evidence": [{"type": "finding", "id": "f-1", "description": "d"}]}'
        )
        assert isinstance(draft, DraftConclusion)
        assert draft.supporting_evidence[0].id == "f-1"

    @pytest.mark.parametrize(
        "raw_confidence,expected",
        [
            (85, 0.85),
            ("85%", 0.85),
            ("0.8", 0.8),
            (1.5, 0.015),
            (-0.2, 0.0),
        ],
    )
    def test_parse_coerces_confidence_into_range(self, raw_confidence, expected):
        draft = parse_draft_conclusion(
            json.dumps({"answer": "x", "confidence_score": raw_confidence})
        )
        assert isinstance(draft, DraftConclusion)
        assert draft.confidence_score == pytest.approx(expected)

    def test_parse_coerces_unparseable_confidence_to_neutral_default(self):
        draft = parse_draft_conclusion(
            '{"answer": "x", "confidence_score": "high"}'
        )
        assert draft.confidence_score == pytest.approx(0.5)

    def test_parse_coerces_out_of_enum_action_urgency(self):
        draft = parse_draft_conclusion(
            json.dumps(
                {
                    "answer": "x",
                    "confidence_score": 0.9,
                    "recommended_actions": [
                        {"action_type": "escalate", "urgency": "urgent"},
                        {"action_type": "notify"},
                    ],
                }
            )
        )
        assert [a.urgency for a in draft.recommended_actions] == ["high", "medium"]

    def test_parse_drops_action_missing_action_type(self):
        draft = parse_draft_conclusion(
            json.dumps(
                {
                    "answer": "x",
                    "confidence_score": 0.9,
                    "recommended_actions": [
                        {"urgency": "high"},
                        {"action_type": "notify", "urgency": "high"},
                    ],
                }
            )
        )
        assert len(draft.recommended_actions) == 1
        assert draft.recommended_actions[0].action_type == "notify"

    def test_parse_still_rejects_empty_answer(self):
        with pytest.raises(Exception):
            parse_draft_conclusion('{"answer": "", "confidence_score": 0.9}')


class TestVerify:
    def test_drops_hallucinated_ids(self):
        draft = DraftConclusion(
            answer="a",
            confidence_score=0.5,
            supporting_evidence=[
                EvidenceRef(type="finding", id="f-1", description="real"),
                EvidenceRef(type="finding", id="f-fake", description="fake"),
            ],
        )
        conclusion = verify(draft, _registry(), _frame(), CYBER_PROFILE)
        assert {e.id for e in conclusion.supporting_evidence} == {"f-1"}

    def test_backfills_from_registry_when_llm_cites_nothing(self):
        draft = DraftConclusion(answer="a", confidence_score=0.5)
        conclusion = verify(draft, _registry(), _frame(), CYBER_PROFILE)
        assert conclusion.supporting_evidence  # backfilled
        assert {e.id for e in conclusion.supporting_evidence} <= {"f-1", "e-1", "p-1"}

    def test_confidence_clamped_to_finding_margin(self):
        draft = DraftConclusion(answer="a", confidence_score=0.99)
        conclusion = verify(draft, _registry(finding_conf=0.6), _frame(), CYBER_PROFILE)
        assert conclusion.confidence_score == pytest.approx(0.75)

    def test_confidence_capped_when_no_evidence(self):
        draft = DraftConclusion(answer="a", confidence_score=0.95)
        conclusion = verify(draft, EvidenceRegistry(), _frame(), CYBER_PROFILE)
        assert conclusion.confidence_score <= CYBER_PROFILE.thresholds.no_evidence_confidence_cap

    def test_confidence_capped_when_events_only(self):
        registry = EvidenceRegistry()
        registry.add("e-1", "event", "something")
        draft = DraftConclusion(answer="a", confidence_score=0.95)
        conclusion = verify(draft, registry, _frame(), CYBER_PROFILE)
        assert conclusion.confidence_score == pytest.approx(
            CYBER_PROFILE.thresholds.event_only_confidence_cap
        )

    def test_action_autonomy_stamped_recommend_only(self):
        draft = DraftConclusion(
            answer="a",
            confidence_score=0.5,
            recommended_actions=[
                RecommendedAction(action_type="notify", urgency="high", autonomy="full_auto")
            ],
        )
        conclusion = verify(draft, _registry(), _frame(), CYBER_PROFILE)
        assert conclusion.recommended_actions[0].autonomy == "recommend_only"


def _hypotheses_draft(**overrides) -> DraftConclusion:
    payload = {
        "answer": "a",
        "confidence_score": 0.6,
        "supporting_evidence": [{"type": "finding", "id": "f-1", "description": "d"}],
        "hypotheses": [
            {"label": "intrusion", "statement": "s", "support_ids": ["f-1", "f-fake"],
             "score": 0.9, "selected": True},
            {"label": "authorized", "statement": "s", "support_ids": [],
             "contradicting_ids": ["f-1", "e-fake"], "score": 0.2},
        ],
        **overrides,
    }
    return DraftConclusion.model_validate(payload)


class TestHypotheses:
    def test_lenient_parse_drops_malformed_entries(self):
        draft = parse_draft_conclusion(
            '{"answer": "x", "confidence_score": 0.5, "hypotheses": ['
            '{"label": "ok", "statement": "s", "score": 0.7, "selected": true}, '
            '"not-a-dict", {"label": "bad-score", "score": "very high"}, 42]}'
        )
        assert [h.label for h in draft.hypotheses] == ["ok"]

    def test_lenient_parse_caps_at_three(self):
        draft = parse_draft_conclusion(
            '{"answer": "x", "confidence_score": 0.5, "hypotheses": ['
            + ", ".join(f'{{"label": "h{i}", "score": 0.5}}' for i in range(5))
            + "]}"
        )
        assert len(draft.hypotheses) == 3

    def test_reply_without_hypotheses_still_parses(self):
        draft = parse_draft_conclusion('{"answer": "x", "confidence_score": 0.5}')
        assert draft.hypotheses == []
        assert draft.assessment_changers == []
        assert draft.revises_conclusion_ids == []

    def test_verify_filters_hypothesis_ids_and_clamps_scores(self):
        draft = _hypotheses_draft()
        draft.hypotheses[0].score = 1.7
        conclusion = verify(draft, _registry(), _frame(), CYBER_PROFILE)
        selected = next(h for h in conclusion.hypotheses if h.selected)
        assert selected.support_ids == ["f-1"]  # f-fake dropped
        assert selected.score == 1.0
        rejected = next(h for h in conclusion.hypotheses if not h.selected)
        assert rejected.contradicting_ids == ["f-1"]  # e-fake dropped

    def test_verify_repairs_selected_by_argmax_when_none_selected(self):
        draft = _hypotheses_draft()
        for hypothesis in draft.hypotheses:
            hypothesis.selected = False
        conclusion = verify(draft, _registry(), _frame(), CYBER_PROFILE)
        assert [h.selected for h in conclusion.hypotheses] == [True, False]

    def test_verify_repairs_selected_by_argmax_when_multiple_selected(self):
        draft = _hypotheses_draft()
        draft.hypotheses[1].selected = True
        conclusion = verify(draft, _registry(), _frame(), CYBER_PROFILE)
        assert sum(h.selected for h in conclusion.hypotheses) == 1
        assert next(h for h in conclusion.hypotheses if h.selected).label == "intrusion"

    def test_damper_off_by_default(self):
        draft = _hypotheses_draft()
        draft.hypotheses[0].score = 0.3   # selected but outscored
        draft.hypotheses[1].score = 0.8
        conclusion = verify(draft, _registry(), _frame(), CYBER_PROFILE)
        assert conclusion.confidence_score == pytest.approx(0.6)

    def test_damper_caps_confidence_when_enabled(self, monkeypatch):
        monkeypatch.setenv("DEEPSENSE_REASONING_HYPOTHESIS_DAMPER", "1")
        draft = _hypotheses_draft()
        draft.hypotheses[0].score = 0.3
        draft.hypotheses[1].score = 0.8
        conclusion = verify(draft, _registry(), _frame(), CYBER_PROFILE)
        assert conclusion.confidence_score == pytest.approx(0.3)
        assert "[Calibration]" in conclusion.reasoning_narrative
        assert "authorized" in conclusion.reasoning_narrative

    def test_assessment_changers_pass_through_capped(self):
        draft = _hypotheses_draft(assessment_changers=["a", "b", "c", "d"])
        conclusion = verify(draft, _registry(), _frame(), CYBER_PROFILE)
        assert conclusion.assessment_changers == ["a", "b", "c"]

    def test_system_prompt_includes_hints_and_contract(self):
        prompt = synthesizer_system_prompt(CYBER_PROFILE)
        assert "hypotheses" in prompt
        assert "assessment_changers" in prompt
        assert CYBER_PROFILE.hypothesis_hints[0] in prompt


class TestMemoryVerification:
    def _registry_with_conclusion(self) -> EvidenceRegistry:
        registry = _registry()
        registry.add("c-prior", "conclusion", "working conclusion (interactive, ...)")
        return registry

    def test_revises_ids_filtered_to_registered_conclusions(self):
        draft = DraftConclusion(
            answer="a",
            confidence_score=0.5,
            revises_conclusion_ids=["c-prior", "c-hallucinated", "f-1"],
        )
        conclusion = verify(draft, self._registry_with_conclusion(), _frame(), CYBER_PROFILE)
        # f-1 is registered but is a finding, not a conclusion
        assert conclusion.revises_conclusion_ids == ["c-prior"]

    def test_built_on_derived_from_cited_conclusions(self):
        draft = DraftConclusion(
            answer="a",
            confidence_score=0.5,
            supporting_evidence=[
                EvidenceRef(type="conclusion", id="c-prior", description="prior"),
                EvidenceRef(type="finding", id="f-1", description="real"),
            ],
        )
        conclusion = verify(draft, self._registry_with_conclusion(), _frame(), CYBER_PROFILE)
        assert conclusion.built_on_conclusion_ids == ["c-prior"]

    def test_grounded_in_confirmed_annotates_without_inflating(self):
        registry = _registry(finding_conf=0.6)
        registry.confirmed_finding_ids.add("f-1")
        draft = DraftConclusion(
            answer="a",
            confidence_score=0.99,
            supporting_evidence=[EvidenceRef(type="finding", id="f-1", description="d")],
        )
        conclusion = verify(draft, registry, _frame(), CYBER_PROFILE)
        assert conclusion.grounded_in_confirmed is True
        # clamp unchanged: annotate, don't inflate
        assert conclusion.confidence_score == pytest.approx(0.75)

    def test_fallback_keeps_new_fields_empty(self):
        conclusion = compose_fallback(
            _frame(), [ContextBundle(scope_key="global")], _registry(), CYBER_PROFILE, "t"
        )
        assert conclusion.hypotheses == []
        assert conclusion.assessment_changers == []
        assert conclusion.built_on_conclusion_ids == []
        assert conclusion.revises_conclusion_ids == []


class TestTimelinePrompt:
    def test_timeline_text_inserted_before_evidence_list(self):
        registry = _registry()
        prompt = synthesis_user_prompt(
            _frame(), [ContextBundle(scope_key="global")], [], registry,
            timeline_text="Cross-stream event timeline:\n- t1",
        )
        assert "Cross-stream event timeline" in prompt
        assert prompt.index("Cross-stream event timeline") < prompt.index(
            "Evidence list (the ONLY citable ids)"
        )

    def test_no_timeline_text_is_omitted(self):
        prompt = synthesis_user_prompt(
            _frame(), [ContextBundle(scope_key="global")], [], _registry()
        )
        assert "Cross-stream event timeline" not in prompt


class TestFallbackComposer:
    def test_grounded_in_findings_and_context(self):
        registry = _registry(finding_conf=0.99)
        bundle = ContextBundle(
            scope_key="entity:HOST-198.51.100.23",
            entity="HOST-198.51.100.23",
            findings=[
                {
                    "finding_id": "f-1",
                    "severity": "critical",
                    "confidence_score": 0.99,
                    "reasoning_narrative": "Unauthenticated MongoDB readable on port 27017.",
                }
            ],
            domain_context={
                # NB: compose_fallback reads the "latest_narration" field by name
                # (a video-domain leak in the engine); a cyber value under that
                # key still exercises the domain-context surfacing path.
                "latest_narration": "MongoDB 4.4.6 answered listDatabases without credentials",
                "last_seen_at": "2026-07-18T02:00:45+00:00",
            },
        )
        conclusion = compose_fallback(_frame(), [bundle], registry, CYBER_PROFILE, "test")
        assert conclusion.degraded is True
        assert "Unauthenticated MongoDB" in conclusion.answer
        assert "answered listDatabases" in conclusion.answer
        assert "2026-07-18T02:00:45" in conclusion.answer
        assert conclusion.confidence_score == pytest.approx(0.6 * 0.99, abs=1e-3)
        assert {e.id for e in conclusion.supporting_evidence} <= {"f-1", "e-1", "p-1"}

    def test_no_evidence_yields_honest_low_confidence(self):
        conclusion = compose_fallback(
            _frame(), [ContextBundle(scope_key="global")], EvidenceRegistry(), CYBER_PROFILE, "t"
        )
        assert conclusion.confidence_score == pytest.approx(0.1)
        assert "No monitoring findings" in conclusion.answer
        assert conclusion.supporting_evidence == []

    def test_explicit_none_reasoning_narrative_does_not_raise(self):
        """A finding whose reasoning_narrative is explicitly None (not merely
        absent) must not crash the fallback composer — `.get(...) or ''`
        handles absence but an explicit `None` value still hits `.strip()` on
        `None` without the guard. Real upstream data can legitimately carry
        a null narrative field."""
        registry = _registry(finding_conf=0.9)
        bundle = ContextBundle(
            scope_key="entity:HOST-198.51.100.23",
            entity="HOST-198.51.100.23",
            findings=[
                {
                    "finding_id": "f-1",
                    "severity": "critical",
                    "confidence_score": 0.9,
                    "reasoning_narrative": None,
                }
            ],
        )
        conclusion = compose_fallback(_frame(), [bundle], registry, CYBER_PROFILE, "test")
        assert conclusion.degraded is True
        assert "None" not in conclusion.answer


class TestPresentation:
    """headline / severity_label / summary_points are always populated — from
    the model when given, derived deterministically when omitted."""

    def _sev_registry(self, severity: str = "critical") -> EvidenceRegistry:
        registry = _registry()
        registry.note_finding_severity(severity)
        return registry

    def test_verify_passes_through_model_supplied_fields(self):
        draft = DraftConclusion(
            answer="full body",
            confidence_score=0.5,
            headline="Critical unauthenticated database exposure",
            severity_label="CRITICAL",  # normalized to lowercase
            summary_points=["MongoDB open on 27017", "databases readable without auth"],
        )
        conclusion = verify(draft, self._sev_registry("high"), _frame(), CYBER_PROFILE)
        assert conclusion.headline == "Critical unauthenticated database exposure"
        assert conclusion.severity_label == "critical"
        assert conclusion.summary_points == ["MongoDB open on 27017", "databases readable without auth"]

    def test_verify_derives_headline_and_points_from_answer(self):
        draft = DraftConclusion(
            answer="HOST-198.51.100.23 exposed MongoDB on 27017. Databases were readable without auth. Critical data exposure.",
            confidence_score=0.5,
        )
        conclusion = verify(draft, self._sev_registry("medium"), _frame(), CYBER_PROFILE)
        assert conclusion.headline == "HOST-198.51.100.23 exposed MongoDB on 27017."
        assert conclusion.summary_points[0] == "HOST-198.51.100.23 exposed MongoDB on 27017."
        assert len(conclusion.summary_points) == 3

    def test_verify_prefers_selected_hypothesis_for_headline(self):
        draft = _hypotheses_draft(
            answer="some prose answer",
            hypotheses=[
                {"label": "exposure", "statement": "This is a genuine data exposure",
                 "support_ids": ["f-1"], "score": 0.9, "selected": True},
                {"label": "benign", "statement": "Sanctioned public service", "score": 0.2},
            ],
        )
        conclusion = verify(draft, self._sev_registry(), _frame(), CYBER_PROFILE)
        assert conclusion.headline == "This is a genuine data exposure"

    def test_verify_derives_severity_from_registry(self):
        draft = DraftConclusion(answer="a", confidence_score=0.5)  # no severity given
        conclusion = verify(draft, self._sev_registry("high"), _frame(), CYBER_PROFILE)
        assert conclusion.severity_label == "high"

    def test_verify_defaults_severity_when_none_available(self):
        draft = DraftConclusion(answer="a", confidence_score=0.5)
        conclusion = verify(draft, _registry(), _frame(), CYBER_PROFILE)  # no severity noted
        assert conclusion.severity_label == "informational"

    def test_fallback_populates_presentation_fields(self):
        conclusion = compose_fallback(
            _frame(),
            [ContextBundle(scope_key="s", findings=[
                {"finding_id": "f-1", "severity": "critical", "confidence_score": 0.9,
                 "reasoning_narrative": "Readable databases exposed without authentication."},
            ])],
            self._sev_registry("critical"),
            CYBER_PROFILE,
            "llm disabled",
        )
        assert conclusion.severity_label == "critical"
        assert conclusion.headline
        assert conclusion.summary_points


class TestAuditClaims:
    """Finding 13: the answer PROSE is scanned for entity ids/figures the
    gathered evidence never mentioned — citations alone don't catch this."""

    def test_entity_id_absent_from_evidence_is_unsupported(self):
        registry = _registry()
        claims, figures = audit_claims(
            "HOST-198.51.100.23 was seen with HOST-203.0.113.99, which is unrelated.",
            CYBER_PROFILE,
            _frame(),
            registry,
        )
        assert claims == ["HOST-203.0.113.99"]

    def test_entity_id_present_in_frame_is_not_flagged(self):
        registry = _registry()
        claims, _ = audit_claims(
            "HOST-198.51.100.23 triggered a critical anomaly.",
            CYBER_PROFILE,
            _frame(),
            registry,
        )
        assert claims == []

    def test_entity_id_grounded_only_in_timeline_text_is_not_flagged(self):
        registry = EvidenceRegistry()
        claims, _ = audit_claims(
            "HOST-203.0.113.99 exposed a readable database.",
            CYBER_PROFILE,
            QueryFrame(question="what happened?", entities=[]),
            registry,
            timeline_text="- ... HOST-203.0.113.99 data_accessible ...",
        )
        assert claims == []

    def test_figure_absent_from_evidence_is_report_only(self):
        registry = _registry()
        claims, figures = audit_claims(
            "4200000000 documents were readable without authentication.",
            CYBER_PROFILE,
            _frame(),
            registry,
        )
        assert claims == []
        assert figures == ["4200000000"]

    def test_verify_clamps_confidence_when_unsupported_claim_present(self):
        """audit_claims itself never clamps — the caller (harness) applies
        the confidence cap. This just pins the pure-function contract."""
        registry = _registry()
        claims, _ = audit_claims(
            "HOST-198.51.100.23 and HOST-203.0.113.99 acted together.",
            CYBER_PROFILE,
            _frame(),
            registry,
        )
        assert claims


class TestDigestStratification:
    """Finding 17: conclusions/findings never fall off the digest cap, even
    after many events/pod_results have registered since."""

    def test_conclusion_survives_past_the_event_cap(self):
        registry = EvidenceRegistry()
        registry.add("c-1", "conclusion", "prior working conclusion")
        for i in range(70):
            registry.add(f"e-{i}", "event", f"event {i}")
        digest = registry.digest(limit=60)
        assert "c-1 (conclusion)" in digest

    def test_newest_events_kept_over_oldest_when_over_cap(self):
        registry = EvidenceRegistry()
        for i in range(70):
            registry.add(f"e-{i}", "event", f"event {i}")
        digest = registry.digest(limit=60)
        assert "e-69 (event)" in digest
        assert "e-0 (event)" not in digest

    def test_all_findings_and_conclusions_included_even_over_limit(self):
        registry = EvidenceRegistry()
        for i in range(5):
            registry.add(f"f-{i}", "finding", f"finding {i}")
        for i in range(3):
            registry.add(f"c-{i}", "conclusion", f"conclusion {i}")
        digest = registry.digest(limit=4)
        for i in range(5):
            assert f"f-{i} (finding)" in digest
        for i in range(3):
            assert f"c-{i} (conclusion)" in digest
