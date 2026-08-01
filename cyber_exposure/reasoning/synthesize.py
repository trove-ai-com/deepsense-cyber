"""Synthesize + Verify stages, and the deterministic fallback composer.

Design rule carried over from the monitoring agent: deterministic data
assembly, LLM only for synthesis. The LLM sees deterministically gathered
context and must return one JSON object; parsing failures raise so
invoke_agent_with_retry performs its single structured retry. Verify then
enforces groundedness in code: evidence ids are filtered against the
EvidenceRegistry and confidence is clamped to what the evidence supports —
the model's self-reported confidence is never taken at face value.
"""
from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

# Re-exports for back-compat: the LLM call layer moved to reasoning.llm
# (transient retry, concurrency bound, temperature, per-call stats).
from cyber_exposure.reasoning.llm import (  # noqa: F401
    DEFAULT_LLM_TIMEOUT_SECONDS,
    LLM_DISABLED_ENV,
    LLM_TIMEOUT_ENV,
    invoke_llm_json,
    llm_disabled,
    llm_timeout_seconds,
)
from cyber_exposure.reasoning.models import (
    AnalystReport,
    Conclusion,
    ContextBundle,
    DomainProfile,
    DraftConclusion,
    EvidenceRef,
    EvidenceRegistry,
    Hypothesis,
    QueryFrame,
    normalize_severity,
)

logger = logging.getLogger(__name__)

HYPOTHESIS_DAMPER_ENV = "DEEPSENSE_REASONING_HYPOTHESIS_DAMPER"

_MAX_EVIDENCE_ITEMS = 8
_BACKFILL_FINDINGS = 3
_BACKFILL_EVENTS = 2


def hypothesis_damper_enabled() -> bool:
    return os.getenv(HYPOTHESIS_DAMPER_ENV, "0") == "1"


# ---------------------------------------------------------------------------
# Parsing (LLM reply -> DraftConclusion)
# ---------------------------------------------------------------------------


def flatten_content(raw: Any) -> str:
    """LangChain message content may be a plain string or a list of content
    blocks (ChatAnthropic); flatten both to text."""
    if isinstance(raw, str):
        return raw
    if isinstance(raw, list):
        parts: list[str] = []
        for block in raw:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict):
                parts.append(str(block.get("text", "")))
            else:
                parts.append(str(getattr(block, "text", "")))
        return "\n".join(p for p in parts if p)
    return str(raw)


def extract_json_object(text: str) -> dict[str, Any]:
    """Strip markdown fences and return the first balanced top-level JSON
    object in the text. Raises ValueError when none parses."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[-1]
        if cleaned.rstrip().endswith("```"):
            cleaned = cleaned.rstrip().rsplit("```", 1)[0]
    start = cleaned.find("{")
    while start != -1:
        depth = 0
        in_string = False
        escaped = False
        for i in range(start, len(cleaned)):
            ch = cleaned[i]
            if in_string:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_string = False
                continue
            if ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    candidate = cleaned[start : i + 1]
                    try:
                        parsed = json.loads(candidate)
                        if isinstance(parsed, dict):
                            return parsed
                    except json.JSONDecodeError:
                        break
        start = cleaned.find("{", start + 1)
    raise ValueError("No parseable JSON object in LLM reply")


def parse_draft_conclusion(raw: Any) -> DraftConclusion:
    """parse_fn for invoke_agent_with_retry — raises on unusable output."""
    payload = extract_json_object(flatten_content(raw))
    return DraftConclusion.model_validate(payload)


def parse_analyst_report(raw: Any) -> dict[str, Any]:
    return extract_json_object(flatten_content(raw))


# ---------------------------------------------------------------------------
# Prompt construction
# ---------------------------------------------------------------------------

_OUTPUT_CONTRACT = """
Respond with ONLY one JSON object (no prose before or after) with keys:
  headline             (string; ONE short sentence, <=120 chars, the verdict an
                        operator reads first — name the entities and what happened)
  severity_label       ("informational"|"low"|"medium"|"high"|"critical"; the
                        operational severity of your verdict)
  summary_points       (list of 2-4 short, scannable bullet strings; the key
                        facts behind the verdict, each one line, no ids required)
  answer               (string; the full grounded answer for the operator)
  confidence_score     (float 0.0-1.0; your calibrated confidence. Rubric:
                        0.85-1.0 only when multiple independent sources
                        corroborate; 0.6-0.84 for one strong source or partial
                        corroboration; 0.3-0.59 for weak/ambiguous evidence;
                        below 0.3 when the evidence barely supports any
                        conclusion. If nothing warrants attention, say so
                        plainly and score low — never inflate for effect.)
  supporting_evidence  (list of {"type": "finding"|"event"|"pod_result"|"conclusion",
                        "id": "<exact id from the evidence list>",
                        "description": "<why it supports the answer>"})
  recommended_actions  (list of {"action_type": string,
                        "urgency": "low"|"medium"|"high"|"critical",
                        "rationale": string}; empty list if none warranted)
  reasoning_narrative  (string; 3-6 short markdown bullet lines ("- ..."), each
                        one evidential step from the evidence toward the answer;
                        end with why the rejected hypotheses lose)
  hypotheses           (list of 2-3 MUTUALLY EXCLUSIVE candidate explanations:
                        {"label": "<short name>", "statement": "<the explanation>",
                        "support_ids": ["<ids from the evidence list>"],
                        "contradicting_ids": ["<ids that argue against it>"],
                        "score": <float 0.0-1.0>, "selected": <bool>}.
                        Exactly ONE hypothesis must have "selected": true, and
                        the answer must follow that selected hypothesis. Use
                        ONLY ids from the evidence list.)
  assessment_changers  (list of up to 3 concrete observations that would change
                        this assessment if found; empty list if none)
  revises_conclusion_ids (list of ids of prior working conclusions from the
                        evidence list that this answer supersedes or corrects;
                        empty list if none)
Cite ONLY ids that appear in the evidence list. Never invent ids.
"""


def synthesizer_system_prompt(profile: DomainProfile) -> str:
    hints = ""
    if profile.hypothesis_hints:
        hints = (
            "\n\nCandidate explanation frames worth weighing against each "
            "other (adapt to the actual evidence):\n"
            + "\n".join(f"- {hint}" for hint in profile.hypothesis_hints)
        )
    return (
        f"You are the {profile.name} domain Reasoning Agent for DeepSense. "
        "You produce grounded conclusions from monitoring findings, entity "
        "context, baselines, and recent events assembled for you.\n\n"
        f"{profile.instruction_set}{hints}\n\n{_OUTPUT_CONTRACT}"
    )


def analyst_system_prompt(profile: DomainProfile) -> str:
    return (
        f"You are a scoped analyst for the {profile.name} domain Reasoning "
        "Agent. Assess ONLY the slice of context you are given.\n"
        f"{profile.instruction_set}\n\n"
        "Respond with ONLY one JSON object with keys: assessment (string; "
        "2-4 short sentences or markdown bullet lines), "
        "notable_evidence_ids (list of exact ids from your context), "
        "deviations_vs_baseline (list of strings). Quote exact timestamps, "
        "magnitudes, and baseline values from your context verbatim — the "
        "synthesizer relies on your assessment for precise figures it cannot "
        "otherwise see. Never invent ids."
    )


# Findings carry several fields (proposed_action, action_outcome, evidence,
# signal_source, correlation_group_id, ...) the synthesizer never cites —
# prompt only the fields it actually reads (finding 18).
_FINDING_PROMPT_FIELDS = (
    "finding_id", "finding_type", "entity_identifier", "confidence_score",
    "severity", "reasoning_narrative", "detected_at", "confirmed",
    "source_event_ids", "trigger_event_id", "occurrence_count",
)


def _render_findings(findings: list[dict[str, Any]]) -> str:
    pruned = [
        {field: f[field] for field in _FINDING_PROMPT_FIELDS if field in f}
        for f in findings
    ]
    return json.dumps(pruned, default=str)


def _render_prior_conclusions(conclusions: list[dict[str, Any]]) -> str:
    """One compact line per prior conclusion (mirrors
    gather.ContextGatherer.register_conclusions) — the full record (raw
    hypotheses, execution_trace-adjacent fields, ...) is never needed here;
    only the working-conclusion summary the model reasons over (finding 0)."""
    lines: list[str] = []
    for c in conclusions:
        confidence = c.get("confidence_score")
        conf_text = f"{confidence:.2f}" if isinstance(confidence, (int, float)) else "?"
        lines.append(
            f"- {c.get('conclusion_id', '')} ({c.get('origin', 'watch')}, "
            f"{c.get('created_at', '?')}, conf {conf_text}): "
            f"{str(c.get('answer', ''))[:160]}"
        )
    return "\n".join(lines)


def _render_bundle(bundle: ContextBundle, *, skip_events: bool = False) -> str:
    parts: list[str] = []
    if bundle.entity:
        parts.append(f"Entity: {bundle.entity}")
    if bundle.stream:
        parts.append(f"Stream: {bundle.stream}")
    if bundle.findings:
        parts.append("Monitoring findings:\n" + _render_findings(bundle.findings))
    if bundle.core_entity:
        parts.append("Core entity record:\n" + json.dumps(bundle.core_entity, default=str))
    if bundle.baseline:
        parts.append("Behavioral baseline:\n" + json.dumps(bundle.baseline, default=str))
    if bundle.domain_context:
        parts.append(
            "Domain context (processing pod outputs):\n"
            + json.dumps(bundle.domain_context, default=str)
        )
    # Skipped when the caller is about to append the cross-stream timeline
    # text (SIMPLE-mode synthesis): that already lists every event compactly
    # and ids stay citable via the registry digest, so the raw dump here
    # would be pure duplication (finding 18).
    if bundle.window_events and not skip_events:
        parts.append("Recent window events:\n" + json.dumps(bundle.window_events, default=str))
    if bundle.prior_conclusions:
        parts.append(
            "Prior reasoning conclusions:\n" + _render_prior_conclusions(bundle.prior_conclusions)
        )
    return "\n\n".join(parts) if parts else "(no context found for this scope)"


def analyst_user_prompt(bundle: ContextBundle, frame: QueryFrame) -> str:
    return (
        f"Operator question: {frame.question}\n\n"
        f"Your scope: {bundle.scope_key}\n\n{_render_bundle(bundle)}"
    )


def _render_scope_extras(bundles: list[ContextBundle]) -> str:
    """FANOUT-only: analyst reports already summarize findings/events/
    deviations, but drop the raw baseline and narration values the
    synthesizer needs in order to quote exact figures (finding 14)."""
    lines: list[str] = []
    for bundle in bundles:
        extras: dict[str, Any] = {}
        if bundle.baseline:
            extras["baseline"] = bundle.baseline
        # Surface every domain-context summary field (latest_*) rather than a
        # single hardcoded one — the engine carries no domain literals, so this
        # works for any profile's pod families (video narration/reid, cyber
        # banner/tls/db_probe/cve, ...).
        for key, value in bundle.domain_context.items():
            if key.startswith("latest_") and value:
                extras[key] = value
        if extras:
            lines.append(f"- {bundle.scope_key}: {json.dumps(extras, default=str)}")
    if not lines:
        return ""
    return "Per-scope baseline/narration (quote exact values from here):\n" + "\n".join(lines)


def synthesis_user_prompt(
    frame: QueryFrame,
    bundles: list[ContextBundle],
    reports: list[AnalystReport],
    registry: EvidenceRegistry,
    timeline_text: str | None = None,
    guidance: str | None = None,
) -> str:
    parts = [f"Operator question: {frame.question}"]
    if reports:
        parts.append(
            "Scoped analyst reports:\n"
            + json.dumps([r.model_dump() for r in reports], default=str)
        )
        extras = _render_scope_extras(bundles)
        if extras:
            parts.append(extras)
    else:
        parts.extend(_render_bundle(b, skip_events=bool(timeline_text)) for b in bundles)
    if timeline_text:
        parts.append(timeline_text)
    if guidance:
        # Human steer from a FeedbackDirective (spec011): direction for the
        # answer, never a licence to cite beyond the evidence list below.
        parts.append(
            "Operator guidance for this answer (follow it, but still cite "
            "ONLY ids from the evidence list):\n" + guidance
        )
    parts.append("Evidence list (the ONLY citable ids):\n" + registry.digest())
    return "\n\n".join(parts)


# ---------------------------------------------------------------------------
# Presentation layer (UI-friendly headline / severity / bullets)
#
# The synthesizer is asked to produce these directly, but they are ALWAYS
# guaranteed here: whatever the model omits is derived deterministically from
# the verified answer + evidence, so weak backends and the LLM-off floor still
# render a clean, scannable answer.
# ---------------------------------------------------------------------------


def _sentences(text: str) -> list[str]:
    return [part.strip() for part in re.split(r"(?<=[.!?])\s+", text.strip()) if part.strip()]


def derive_headline(answer: str, hypotheses: list[Hypothesis]) -> str:
    selected = next(
        (h for h in hypotheses if h.selected and h.statement.strip()), None
    )
    if selected:
        return selected.statement.strip()[:200]
    parts = _sentences(answer)
    return (parts[0] if parts else answer.strip())[:200]


def derive_severity(explicit: str, registry: EvidenceRegistry) -> str:
    return normalize_severity(explicit) or registry.max_severity or "informational"


def derive_summary_points(
    explicit: list[str], answer: str, evidence: list[EvidenceRef]
) -> list[str]:
    if explicit:
        return [p for p in explicit if p][:5]
    points = _sentences(answer)[:4]
    if points:
        return points
    return [e.description for e in evidence[:3] if e.description]


# ---------------------------------------------------------------------------
# Claims audit (finding 13): the citation check only guards
# supporting_evidence ids — the free-text answer prose is unchecked. This
# scans the ANSWER TEXT itself for entity ids and numeric figures the
# gathered evidence never mentioned.
# ---------------------------------------------------------------------------


def audit_claims(
    answer: str,
    profile: DomainProfile,
    frame: QueryFrame,
    registry: EvidenceRegistry,
    timeline_text: str = "",
) -> tuple[list[str], list[str]]:
    """Tier 1 (enforcing, low false-positive risk — strict structured ids):
    an entity id named in the answer that never appears anywhere in the
    framed entities, the evidence registry, or the timeline text is an
    unsupported claim; the caller clamps confidence when this is non-empty.
    Tier 2 (report-only): numeric tokens absent from that same grounded text
    are recorded but never penalized — derived/rounded numbers legitimately
    differ from raw evidence values."""
    grounded_text = " ".join(
        [*frame.entities, *(item["description"] for item in registry.top(1000)), timeline_text]
    ).lower()

    unsupported_claims: list[str] = []
    seen_claims: set[str] = set()
    for pattern in profile.entity_patterns:
        for match in re.findall(pattern, answer):
            value = match if isinstance(match, str) else match[0]
            if not value or value in seen_claims:
                continue
            seen_claims.add(value)
            if value.lower() not in grounded_text:
                unsupported_claims.append(value)

    unverified_figures: list[str] = []
    seen_figures: set[str] = set()
    for match in re.findall(r"\b\d+(?:[.,]\d+)*\b", answer):
        if match in seen_figures or len(match) < 2:
            continue
        seen_figures.add(match)
        if match not in grounded_text:
            unverified_figures.append(match)

    return unsupported_claims, unverified_figures


# ---------------------------------------------------------------------------
# Verify (deterministic groundedness enforcement)
# ---------------------------------------------------------------------------


def _verify_hypotheses(
    draft: DraftConclusion, registry: EvidenceRegistry
) -> list[Hypothesis]:
    """Same anti-hallucination rule as citations: unknown ids drop, scores
    clamp, and 'exactly one selected' is repaired by argmax when violated."""
    hypotheses: list[Hypothesis] = []
    for hyp in draft.hypotheses:
        hypotheses.append(
            hyp.model_copy(
                update={
                    "support_ids": [str(i) for i in hyp.support_ids if str(i) in registry],
                    "contradicting_ids": [
                        str(i) for i in hyp.contradicting_ids if str(i) in registry
                    ],
                    "score": max(0.0, min(1.0, hyp.score)),
                }
            )
        )
    if hypotheses and sum(h.selected for h in hypotheses) != 1:
        top = max(range(len(hypotheses)), key=lambda i: hypotheses[i].score)
        hypotheses = [
            h.model_copy(update={"selected": i == top}) for i, h in enumerate(hypotheses)
        ]
    return hypotheses


def verify(
    draft: DraftConclusion,
    registry: EvidenceRegistry,
    frame: QueryFrame,
    profile: DomainProfile,
) -> Conclusion:
    verified: list[EvidenceRef] = []
    dropped = 0
    for ref in draft.supporting_evidence:
        item = registry.get(ref.id)
        if item is None:
            dropped += 1
            continue
        verified.append(
            EvidenceRef(
                type=item["type"],
                id=str(ref.id),
                description=ref.description or item["description"],
            )
        )
        if len(verified) >= _MAX_EVIDENCE_ITEMS:
            break
    if dropped:
        logger.warning("Dropped %d hallucinated evidence id(s)", dropped)

    if not verified and len(registry):
        backfill = registry.top(_BACKFILL_FINDINGS, types=("finding",)) + registry.top(
            _BACKFILL_EVENTS, types=("event", "pod_result")
        )
        verified = [
            EvidenceRef(type=i["type"], id=i["id"], description=i["description"])
            for i in backfill
        ]

    hypotheses = _verify_hypotheses(draft, registry)

    thresholds = profile.thresholds
    confidence = max(0.0, min(1.0, draft.confidence_score))
    if not len(registry):
        confidence = min(confidence, thresholds.no_evidence_confidence_cap)
    elif registry.max_finding_confidence > 0.0:
        confidence = min(
            confidence,
            registry.max_finding_confidence + thresholds.evidence_confidence_margin,
        )
    else:
        confidence = min(confidence, thresholds.event_only_confidence_cap)

    # Citation-survival penalty (finding 16): discount proportionally to how
    # many of the model's OWN proposed citations were hallucinated. Uses
    # `proposed` (not `verified`, which is capped at _MAX_EVIDENCE_ITEMS and
    # backfilled on a total miss) so a model that names 8 ids and gets 4
    # wrong is penalized the same regardless of the display cap.
    proposed = len(draft.supporting_evidence)
    if proposed > 0:
        confidence *= (proposed - dropped) / proposed

    # Deterministic damper (off by default): when the model kept its own
    # selection but scored a rejected hypothesis higher, cap confidence at
    # the selected hypothesis's own score.
    damper_note = ""
    if hypothesis_damper_enabled() and hypotheses:
        selected = next(h for h in hypotheses if h.selected)
        best_rejected = max((h.score for h in hypotheses if not h.selected), default=0.0)
        if best_rejected > selected.score:
            confidence = min(confidence, selected.score)
            damper_note = (
                f"[Calibration] Confidence capped at the selected hypothesis's own "
                f"score ({selected.score:.2f}) because a rejected hypothesis "
                f"('{next(h for h in hypotheses if not h.selected and h.score == best_rejected).label}') "
                f"scored higher ({best_rejected:.2f})."
            )

    # Prior working conclusions this answer supersedes: only registered
    # conclusion ids survive (anti-hallucination).
    revises = [
        str(i)
        for i in draft.revises_conclusion_ids
        if (item := registry.get(i)) is not None and item["type"] == "conclusion"
    ]
    built_on = [ref.id for ref in verified if ref.type == "conclusion"]
    grounded_in_confirmed = any(
        ref.id in registry.confirmed_finding_ids for ref in verified
    )

    for action in draft.recommended_actions:
        action.autonomy = profile.action_policy.autonomy

    reasoning_narrative = draft.reasoning_narrative
    if damper_note:
        reasoning_narrative = f"{reasoning_narrative}\n\n{damper_note}".strip()

    return Conclusion(
        answer=draft.answer,
        confidence_score=round(confidence, 4),
        supporting_evidence=verified,
        recommended_actions=draft.recommended_actions,
        reasoning_narrative=reasoning_narrative,
        hypotheses=hypotheses,
        assessment_changers=list(draft.assessment_changers),
        built_on_conclusion_ids=built_on,
        revises_conclusion_ids=revises,
        grounded_in_confirmed=grounded_in_confirmed,
        entity_identifiers=list(frame.entities),
        intent=frame.intent,
        degraded=False,
        headline=draft.headline or derive_headline(draft.answer, hypotheses),
        severity_label=derive_severity(draft.severity_label, registry),
        summary_points=derive_summary_points(
            list(draft.summary_points), draft.answer, verified
        ),
    )


# ---------------------------------------------------------------------------
# Deterministic fallback composer (the never-fails floor)
# ---------------------------------------------------------------------------


def compose_fallback(
    frame: QueryFrame,
    bundles: list[ContextBundle],
    registry: EvidenceRegistry,
    profile: DomainProfile,
    reason: str,
) -> Conclusion:
    """Grounded, template-composed answer used when the LLM is unavailable
    or failed both attempts. Cites only registry evidence; confidence derives
    from the evidence itself, never a constant."""
    findings = [f for b in bundles for f in b.findings]
    findings.sort(key=lambda f: f.get("confidence_score") or 0.0, reverse=True)

    sentences: list[str] = []
    entities = ", ".join(frame.entities) if frame.entities else "the requested scope"
    if findings:
        top = findings[0]
        sentences.append(
            f"Based on {len(findings)} monitoring finding(s) for {entities} "
            f"(max severity: {top.get('severity') or 'n/a'}): "
            f"{(top.get('reasoning_narrative') or '').strip()}"
        )
    else:
        sentences.append(f"No monitoring findings are available for {entities}.")

    for bundle in bundles:
        # First available domain-context summary (latest_*), profile-agnostic:
        # video narration, or a cyber banner/db-probe/tls/cve summary.
        latest = next(
            (v for k, v in bundle.domain_context.items() if k.startswith("latest_") and v),
            None,
        )
        if latest:
            sentences.append(f"Domain context: {latest}")
            break
    for bundle in bundles:
        last_seen = bundle.domain_context.get("last_seen_at") or bundle.core_entity.get(
            "last_seen_at"
        )
        if last_seen:
            sentences.append(f"Last seen: {last_seen}.")
            break

    thresholds = profile.thresholds
    if registry.max_finding_confidence > 0.0:
        confidence = thresholds.fallback_confidence_factor * registry.max_finding_confidence
    elif len(registry):
        confidence = thresholds.fallback_confidence_factor * 0.5
    else:
        confidence = 0.1

    evidence = [
        EvidenceRef(type=i["type"], id=i["id"], description=i["description"])
        for i in registry.top(_MAX_EVIDENCE_ITEMS)
    ]
    answer_text = " ".join(sentences)
    return Conclusion(
        answer=answer_text,
        confidence_score=round(min(confidence, 1.0), 4),
        supporting_evidence=evidence,
        recommended_actions=[],
        reasoning_narrative=f"Deterministic fallback composition ({reason}).",
        entity_identifiers=list(frame.entities),
        intent=frame.intent,
        degraded=True,
        headline=derive_headline(answer_text, []),
        severity_label=derive_severity("", registry),
        summary_points=derive_summary_points([], answer_text, evidence),
    )
