"""Bounded self-critique (spec011 phase 4) — convergent by construction.

The ingestor's validator→repair loop converges because it re-runs toward an
objective oracle (coverage, parseable output, type match). A reasoning answer
has no such oracle: confidence is self-reported and already clamped by Verify,
so re-prompting the same model on the same evidence to "try harder" is the
non-convergent hallucination-repair loop that burned this project before
(jobs 3bc6c48d / 733f07cd). This critic therefore fires ONLY when there is
genuinely-new citable evidence to gather that has not yet been fetched — and
its directive re-enters the pipeline where the evidence changes (Frame→Gather
cascade), never re-running Synthesize alone toward a subjective metric.

Trigger implemented here: entity-linking (harness B.2) followed an identity
through a cross-entity correlation finding into the timeline, but that
identity was never gathered as a scope — its findings, baseline, and domain
context are unfetched, citable evidence. One re-entry folds it into the
frame; afterwards the identity IS scoped, so the trigger cannot re-fire
(convergence), independent of the MAX_REFINE_ROUNDS budget that also bounds it.

What this must never do: raise a subjective confidence, lower a cosmetic
citation-drop count, or fire on a degraded/fallback answer (the harness's
_route guards the latter; this module guards the rest by construction).
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from cyber_exposure.reasoning.models import DomainProfile, FeedbackDirective

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids a runtime cycle
    from cyber_exposure.reasoning.harness import RunState

# At most this many newly-linked identities fold into one critique directive —
# mirrors the harness's _MAX_LINKED_ENTITIES cap on the linking side.
_MAX_CRITIQUE_ENTITIES = 2


def critique_conclusion(
    state: "RunState", profile: DomainProfile
) -> FeedbackDirective | None:
    """Return a re-entry directive when unfetched citable evidence exists,
    else None. Deterministic: no LLM call is ever made to decide this."""
    conclusion = state.conclusion
    if conclusion is None or conclusion.degraded:
        return None
    if state.frame is None or state.plan is None:
        return None

    scoped = {scope.entity for scope in state.plan.scopes if scope.entity}
    framed = set(state.frame.entities)
    unscoped = [
        entity
        for entity in state.linked_entities
        if entity not in scoped and entity not in framed
    ][:_MAX_CRITIQUE_ENTITIES]
    if not unscoped:
        return None

    return FeedbackDirective(
        source="self_critique",
        target_stage="frame",
        set_entities=[*state.frame.entities, *unscoped],
        reason=(
            f"Linked identit{'y' if len(unscoped) == 1 else 'ies'} "
            f"{', '.join(unscoped)} appeared in the cross-stream timeline via "
            "correlation findings but were never gathered as scopes — their "
            "findings, baseline, and context are unfetched citable evidence."
        ),
    )
