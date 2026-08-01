"""Data models for the domain-agnostic Reasoning Engine.

The engine itself contains no domain literals: everything domain-specific
(instruction set, entity-id patterns, standing questions, thresholds, action
policy) lives in a DomainProfile. The engine keys only on UnifiedEvent's
domain-agnostic fields (entity_identifier, event_type, source_id, timestamp,
confidence_score) and treats source_payload as opaque-but-quotable.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# ---------------------------------------------------------------------------
# Domain profile (configuration, not code)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WindowConfig:
    """Rolling-window shape for watch mode."""

    span_seconds: int = 3600
    interval_seconds: int = 15


@dataclass(frozen=True)
class Thresholds:
    """Confidence policy knobs (Verify stage + watch-mode escalation)."""

    # Final confidence may exceed the strongest finding by at most this margin.
    evidence_confidence_margin: float = 0.15
    # Hard cap when the evidence registry is empty (nothing citable was found).
    no_evidence_confidence_cap: float = 0.35
    # Cap when evidence exists but no monitoring finding contributed to it.
    event_only_confidence_cap: float = 0.7
    # Watch mode only persists conclusions at or above this confidence.
    min_conclusion_confidence: float = 0.5
    # Fallback composer derives confidence as this fraction of best evidence.
    fallback_confidence_factor: float = 0.6


@dataclass(frozen=True)
class ActionPolicy:
    """Graduated autonomy (white paper §6.3). M1 supports recommend_only:
    the engine emits structured recommendations; it never executes actions."""

    autonomy: Literal["recommend_only"] = "recommend_only"


@dataclass(frozen=True)
class FanoutConfig:
    """Adaptive sub-agent fan-out limits for the Analyze stage."""

    enabled: bool = True
    max_scopes: int = 5


@dataclass(frozen=True)
class MotifSpec:
    """One profile-declared temporal motif: an ordered event-type sequence
    (intervening events allowed) that must complete within max_span_seconds.
    Detected deterministically by timeline.detect_motifs — never by the LLM."""

    name: str
    event_types: list[str] = field(default_factory=list)
    max_span_seconds: int = 3600


@dataclass(frozen=True)
class DomainProfile:
    """Everything the engine needs to reason in a specific domain."""

    name: str
    instruction_set: str
    entity_patterns: list[str] = field(default_factory=list)
    standing_questions: list[str] = field(default_factory=list)
    # Keywords mapping question words onto stream (source_domain) names.
    stream_keywords: dict[str, list[str]] = field(default_factory=dict)
    window: WindowConfig = field(default_factory=WindowConfig)
    thresholds: Thresholds = field(default_factory=Thresholds)
    action_policy: ActionPolicy = field(default_factory=ActionPolicy)
    fanout: FanoutConfig = field(default_factory=FanoutConfig)
    # Deterministic sequence detection over the cross-stream timeline.
    temporal_motifs: list[MotifSpec] = field(default_factory=list)
    # Domain example frames for the competing-hypotheses contract (content
    # only — the mechanism lives in the engine).
    hypothesis_hints: list[str] = field(default_factory=list)

    def entity_key(self, entity_id: str) -> str:
        return f"domain:{self.name}:entity:{entity_id}"

    def window_key(self) -> str:
        return f"domain:{self.name}:window"

    def conclusion_key(self, conclusion_id: str) -> str:
        return f"domain:{self.name}:conclusion:{conclusion_id}"

    def conclusion_pattern(self) -> str:
        return f"domain:{self.name}:conclusion:*"

    def entity_pattern(self) -> str:
        return f"domain:{self.name}:entity:*"

    def watermark_key(self) -> str:
        return f"domain:{self.name}:reasoning:watermark"


# ---------------------------------------------------------------------------
# Pipeline stage models
# ---------------------------------------------------------------------------


class QueryFrame(BaseModel):
    """Frame stage output: what the question is about."""

    model_config = ConfigDict(frozen=True)

    question: str
    intent: Literal["qa", "surveillance"] = "qa"
    entities: list[str] = Field(default_factory=list)
    streams: list[str] = Field(default_factory=list)
    time_window_start: datetime | None = None
    time_window_end: datetime | None = None
    extraction_method: str = "none"


class FeedbackDirective(BaseModel):
    """One structured course-correction for a reasoning run — the analog of
    the ingestor's ValidationReport/RepairOp pair (spec011).

    ``target_stage`` is the re-run selector (like the ingestor's
    ``deterministic`` flag choosing re-validate vs full regen): the driver
    discards everything produced from that stage forward and recomputes it.
    Directives come from a human (mid-run chat or post-hoc refine) or from the
    bounded self-critique pass; both are narrated in the trace and UI.
    """

    model_config = ConfigDict(frozen=True)

    source: Literal["human", "self_critique"]
    target_stage: Literal["frame", "gather", "synthesize"]
    reason: str
    # Structured human corrections (all optional).
    set_entities: list[str] | None = None
    set_streams: list[str] | None = None
    set_intent: Literal["qa", "surveillance"] | None = None
    time_window_start: datetime | None = None
    time_window_end: datetime | None = None
    # Redirect evidence / fold in new info (e.g. a just-confirmed finding).
    add_finding_ids: list[str] = Field(default_factory=list)
    # Free-text steer, threaded into the synthesis prompt.
    guidance: str | None = None


class ScopedTask(BaseModel):
    """One unit of the fan-out plan (an analyst's assignment)."""

    model_config = ConfigDict(frozen=True)

    scope_key: str
    entity: str | None = None
    stream: str | None = None
    description: str = ""


class ExecutionPlan(BaseModel):
    """Plan stage output: how the pipeline will execute."""

    model_config = ConfigDict(frozen=True)

    mode: Literal["SIMPLE", "FANOUT", "FALLBACK"]
    scopes: list[ScopedTask] = Field(default_factory=list)
    reason: str = ""


class ContextBundle(BaseModel):
    """Gather stage output for one scope: everything an analyst may cite."""

    scope_key: str
    entity: str | None = None
    stream: str | None = None
    findings: list[dict[str, Any]] = Field(default_factory=list)
    core_entity: dict[str, Any] = Field(default_factory=dict)
    baseline: dict[str, Any] = Field(default_factory=dict)
    domain_context: dict[str, Any] = Field(default_factory=dict)
    window_events: list[dict[str, Any]] = Field(default_factory=list)
    prior_conclusions: list[dict[str, Any]] = Field(default_factory=list)


class EvidenceRegistry:
    """The universe of citable ids for one pipeline run. Verify drops any
    supporting_evidence id that is not registered here (anti-hallucination)."""

    def __init__(self) -> None:
        self._items: dict[str, dict[str, str]] = {}
        self.max_finding_confidence: float = 0.0
        # Highest finding severity seen (ordered vocabulary) — the presentation
        # layer derives the answer's severity chip from this when the model
        # omits one. "" until a finding with a recognized severity registers.
        self.max_severity: str = ""
        # Finding ids the operator explicitly confirmed (ground truth).
        # Verify uses this to annotate conclusions — never to inflate them.
        self.confirmed_finding_ids: set[str] = set()

    def add(self, evidence_id: str, evidence_type: str, description: str) -> None:
        if not evidence_id:
            return
        self._items.setdefault(
            str(evidence_id),
            {"type": evidence_type, "description": (description or "")[:300]},
        )

    def note_finding_confidence(self, confidence: float | None) -> None:
        if confidence is not None:
            self.max_finding_confidence = max(self.max_finding_confidence, float(confidence))

    def note_finding_severity(self, severity: Any) -> None:
        label = normalize_severity(severity)
        if label and (
            not self.max_severity
            or SEVERITY_ORDER[label] > SEVERITY_ORDER[self.max_severity]
        ):
            self.max_severity = label

    def __contains__(self, evidence_id: str) -> bool:
        return str(evidence_id) in self._items

    def __len__(self) -> int:
        return len(self._items)

    def get(self, evidence_id: str) -> dict[str, str] | None:
        return self._items.get(str(evidence_id))

    def top(self, n: int, types: tuple[str, ...] | None = None) -> list[dict[str, str]]:
        """First-registered wins: findings register before events/pod results,
        so the natural insertion order already ranks by evidentiary weight."""
        out: list[dict[str, str]] = []
        for evidence_id, item in self._items.items():
            if types and item["type"] not in types:
                continue
            out.append({"id": evidence_id, **item})
            if len(out) >= n:
                break
        return out

    def digest(self, limit: int = 60) -> str:
        """Compact 'id (type): description' listing for LLM prompts.

        Type-stratified (finding 17): every conclusion and finding id always
        survives regardless of registration order, backfilled with the
        newest events/pod_results up to the limit. A plain insertion-order
        head-cut let rehearsal re-runs (several Beat-4 ticks between demo
        passes) push a prior conclusion off the cap, silently emptying
        built_on_conclusion_ids on the next question.
        """
        priority: list[tuple[str, dict[str, str]]] = []
        rest: list[tuple[str, dict[str, str]]] = []
        for evidence_id, item in self._items.items():
            bucket = priority if item["type"] in ("conclusion", "finding") else rest
            bucket.append((evidence_id, item))
        remaining = max(0, limit - len(priority))
        kept = priority + rest[-remaining:] if remaining else priority
        lines = [
            f"- {evidence_id} ({item['type']}): {item['description']}"
            for evidence_id, item in kept
        ]
        return "\n".join(lines) if lines else "(no evidence available)"


class AnalystReport(BaseModel):
    """Analyze stage output for one scope."""

    scope_key: str
    assessment: str
    notable_evidence_ids: list[str] = Field(default_factory=list)
    deviations_vs_baseline: list[str] = Field(default_factory=list)
    status: Literal["ok", "degraded"] = "ok"


class EvidenceRef(BaseModel):
    """One supporting_evidence entry (spec001 US3 response contract)."""

    type: str = "unknown"
    id: str = ""
    description: str = ""


class RecommendedAction(BaseModel):
    """Structured action recommendation (white paper §6.2); never executed
    by the engine itself under the recommend_only policy."""

    action_type: str
    urgency: Literal["low", "medium", "high", "critical"] = "medium"
    rationale: str = ""
    autonomy: str = "recommend_only"


class Hypothesis(BaseModel):
    """One candidate explanation in the competing-hypotheses contract. Verify
    filters its ids against the registry and repairs the selected flag."""

    label: str = ""
    statement: str = ""
    support_ids: list[str] = Field(default_factory=list)
    contradicting_ids: list[str] = Field(default_factory=list)
    score: float = 0.5
    selected: bool = False


def _lenient_hypotheses(value: Any) -> list[Hypothesis]:
    """Malformed hypothesis entries drop silently — an imperfect hypotheses
    block must never fail the whole parse (protects the OAuth JSON path)."""
    if not isinstance(value, list):
        return []
    out: list[Hypothesis] = []
    for item in value:
        if isinstance(item, Hypothesis):
            out.append(item)
            continue
        if not isinstance(item, dict):
            continue
        try:
            out.append(Hypothesis.model_validate(item))
        except Exception:
            continue
    return out[:3]


def _lenient_str_list(value: Any, cap: int) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    out = [str(v).strip() for v in value if isinstance(v, (str, int, float))]
    return [v for v in out if v][:cap]


def _coerce_confidence(value: Any) -> float:
    """Coerce an LLM-supplied confidence into [0.0, 1.0] rather than failing
    the whole parse. Handles percentages (85, "85%"), numeric strings
    ("0.8"), and out-of-range values; anything unparseable defaults neutral."""
    if isinstance(value, bool):
        return 0.5
    number: float | None = None
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        text = value.strip().rstrip("%").strip()
        try:
            number = float(text)
        except ValueError:
            number = None
    if number is None:
        return 0.5
    if number > 1.0 and number <= 100:
        number = number / 100
    return max(0.0, min(1.0, number))


_VALID_URGENCY = {"low", "medium", "high", "critical"}
_URGENCY_ALIASES = {
    "urgent": "high",
    "severe": "critical",
    "critical": "critical",
    "emergency": "critical",
    "immediate": "critical",
    "moderate": "medium",
    "normal": "medium",
    "routine": "low",
    "minor": "low",
}


def _lenient_actions(value: Any) -> list[Any]:
    """Malformed recommended-action entries are coerced or dropped — never
    fail the whole parse (mirrors _lenient_hypotheses)."""
    if not isinstance(value, list):
        return []
    out: list[Any] = []
    for item in value:
        if isinstance(item, RecommendedAction):
            out.append(item)
            continue
        if not isinstance(item, dict):
            continue
        item = dict(item)
        urgency = str(item.get("urgency", "medium") or "medium").strip().lower()
        if urgency not in _VALID_URGENCY:
            urgency = _URGENCY_ALIASES.get(urgency, "medium")
        item["urgency"] = urgency
        if not item.get("action_type"):
            continue
        try:
            out.append(RecommendedAction.model_validate(item))
        except Exception:
            continue
    return out[:5]


# Ordered severity vocabulary shared by the presentation layer (headline chip)
# and the deterministic severity derivation in synthesize.verify/compose_fallback.
SEVERITY_LABELS = ("informational", "low", "medium", "high", "critical")
SEVERITY_ORDER = {label: rank for rank, label in enumerate(SEVERITY_LABELS)}


def normalize_severity(value: Any) -> str:
    """Coerce a model- or finding-supplied severity to the known vocabulary;
    returns "" when it maps to nothing recognizable (callers derive a default)."""
    text = str(value or "").strip().lower()
    return text if text in SEVERITY_ORDER else ""


class DraftConclusion(BaseModel):
    """What Synthesize must produce (pre-verification). parse errors raise,
    triggering the structured retry; the hypothesis/counterfactual blocks are
    lenient so their absence or malformation never fails the parse."""

    answer: str = Field(min_length=1)
    confidence_score: float = Field(ge=0.0, le=1.0)
    supporting_evidence: list[EvidenceRef] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    reasoning_narrative: str = ""
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    assessment_changers: list[str] = Field(default_factory=list)
    revises_conclusion_ids: list[str] = Field(default_factory=list)
    # UI presentation layer (§6.4): a one-line verdict, a severity chip, and
    # scannable bullets — all lenient so a model that omits them never fails the
    # parse; Verify derives any that are missing from the verified evidence.
    headline: str = ""
    severity_label: str = ""
    summary_points: list[str] = Field(default_factory=list)

    @field_validator("confidence_score", mode="before")
    @classmethod
    def _validate_confidence(cls, value: Any) -> float:
        return _coerce_confidence(value)

    @field_validator("recommended_actions", mode="before")
    @classmethod
    def _validate_actions(cls, value: Any) -> list[Any]:
        return _lenient_actions(value)

    @field_validator("hypotheses", mode="before")
    @classmethod
    def _validate_hypotheses(cls, value: Any) -> list[Hypothesis]:
        return _lenient_hypotheses(value)

    @field_validator("assessment_changers", mode="before")
    @classmethod
    def _validate_changers(cls, value: Any) -> list[str]:
        return _lenient_str_list(value, cap=3)

    @field_validator("revises_conclusion_ids", mode="before")
    @classmethod
    def _validate_revises(cls, value: Any) -> list[str]:
        return _lenient_str_list(value, cap=10)

    @field_validator("summary_points", mode="before")
    @classmethod
    def _validate_summary_points(cls, value: Any) -> list[str]:
        return _lenient_str_list(value, cap=5)

    @field_validator("headline", mode="before")
    @classmethod
    def _validate_headline(cls, value: Any) -> str:
        return str(value or "").strip()[:200]

    @field_validator("severity_label", mode="before")
    @classmethod
    def _validate_severity(cls, value: Any) -> str:
        return normalize_severity(value)


class Conclusion(BaseModel):
    """Final, verified pipeline output (both modes). Interactive mode maps it
    onto the /reason response; watch mode persists it with signature/window."""

    answer: str
    confidence_score: float = Field(ge=0.0, le=1.0)
    supporting_evidence: list[EvidenceRef] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    reasoning_narrative: str = ""
    entity_identifiers: list[str] = Field(default_factory=list)
    degraded: bool = False
    execution_trace: dict[str, Any] = Field(default_factory=dict)
    # UI presentation layer: verdict headline, severity chip, scannable bullets.
    # Always populated by Verify / the fallback composer (derived when absent).
    headline: str = ""
    severity_label: str = ""
    summary_points: list[str] = Field(default_factory=list)
    # Competing hypotheses + counterfactual (verified; empty on fallback)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    assessment_changers: list[str] = Field(default_factory=list)
    # Compounding memory (§5.3)
    origin: Literal["watch", "interactive"] = "watch"
    built_on_conclusion_ids: list[str] = Field(default_factory=list)
    revises_conclusion_ids: list[str] = Field(default_factory=list)
    grounded_in_confirmed: bool = False
    # Deterministic contradiction signal (finding 8): prior working
    # conclusion ids sharing an entity but diverging sharply in severity from
    # this one. A top-level field (not execution_trace) so it survives
    # persist_conclusion's execution_trace strip and stays visible to
    # ConclusionsFeed on later reads.
    tension_with: list[str] = Field(default_factory=list)
    # Watch-mode fields
    conclusion_id: str | None = None
    signature: str | None = None
    intent: Literal["qa", "surveillance"] = "qa"
    window_start: str | None = None
    window_end: str | None = None
    created_at: str | None = None
