"""Compounding memory with belief revision (white paper §5.3).

One persistence path serves both execution modes:

- watch mode keeps its evidence-based signature (dedup of unprompted
  conclusions on the same evidence is the point there);
- interactive mode adds a normalized-question hash to the signature, so a
  second, different question grounded in the same evidence still persists
  (the collision the evidence-only signature silently swallowed);
- persisted conclusions are re-read by Gather as re-evaluable "working
  conclusions"; when a later answer supersedes one (verified
  ``revises_conclusion_ids``), the superseded record is stamped
  ``revised_by`` — memory that changes its mind, not a cache.

All writes are fail-soft: a storage hiccup degrades memory, never an answer.
"""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from cyber_exposure.reasoning.models import Conclusion, DomainProfile
from cyber_exposure.reasoning.store_guard import store_call

logger = logging.getLogger(__name__)

# store_call's on_timeout value must be distinguishable from a genuine write
# result — ValkeyClient.write() itself always returns None on success, so
# passing None as on_timeout (as before) made a timed-out write indistinguishable
# from a successful one and the code below unconditionally logged "persisted"
# either way (finding 4). A private sentinel closes that gap.
_WRITE_TIMED_OUT = object()


def conclusion_signature(
    profile_name: str, entities: list[str], evidence_ids: list[str]
) -> str:
    """Watch-mode signature: entity set + evidence set (order-insensitive)."""
    basis = f"{profile_name}|{','.join(sorted(entities))}|{','.join(sorted(evidence_ids))}"
    return hashlib.sha1(basis.encode()).hexdigest()[:16]


def normalize_question(question: str) -> str:
    """Case/whitespace/trailing-punctuation-insensitive question form."""
    return " ".join(question.lower().split()).strip(" ?.!")


def interactive_signature(
    profile_name: str, question: str, entities: list[str], evidence_ids: list[str]
) -> str:
    """Interactive signature = watch basis + normalized question, so distinct
    questions over identical evidence persist as distinct conclusions."""
    basis = (
        f"{profile_name}|q:{normalize_question(question)}|"
        f"{','.join(sorted(entities))}|{','.join(sorted(evidence_ids))}"
    )
    return hashlib.sha1(basis.encode()).hexdigest()[:16]


async def signature_seen(valkey: Any, profile: DomainProfile, signature: str) -> bool:
    try:
        rows = await store_call(
            valkey.query(profile.conclusion_pattern(), {"signature": signature}, limit=1), []
        )
        return bool(rows)
    except Exception:
        logger.warning("Could not check conclusion signatures; assuming unseen")
        return False


async def _stamp_revisions(
    valkey: Any, profile: DomainProfile, conclusion: Conclusion
) -> None:
    """Best-effort read-modify-write: mark superseded conclusions Revised."""
    for revised_id in conclusion.revises_conclusion_ids:
        key = profile.conclusion_key(revised_id)
        try:
            record = await store_call(valkey.read(key), None)
            if not record:
                continue
            record["revised_by"] = conclusion.conclusion_id
            record["revised_at"] = conclusion.created_at
            await store_call(valkey.write(key, record), None)
        except Exception:
            logger.warning("Could not stamp revised_by on conclusion %s", revised_id)


async def persist_conclusion(
    valkey: Any,
    profile: DomainProfile,
    conclusion: Conclusion,
    *,
    origin: Literal["watch", "interactive"],
    question: str | None = None,
    window_start: str | None = None,
    window_end: str | None = None,
    skip_degraded: bool = False,
) -> Conclusion | None:
    """Gate, dedup, stamp, and persist one conclusion (fail-soft write).

    Returns the stamped conclusion when it passed the gates (even if the
    write itself failed — callers keep the watch loop's historic semantics),
    or None when it was below threshold, degraded-and-skipped, or duplicate.

    ``skip_degraded=True`` is for the interactive origin only: the watch loop
    deliberately persists confident degraded conclusions (the ``--llm off``
    demo beat depends on that), while interactive fallback answers would just
    pollute memory with template text.
    """
    if conclusion.confidence_score < profile.thresholds.min_conclusion_confidence:
        logger.info(
            "%s conclusion below threshold (%.2f < %.2f); not persisted",
            origin,
            conclusion.confidence_score,
            profile.thresholds.min_conclusion_confidence,
        )
        return None
    if skip_degraded and conclusion.degraded:
        logger.info("%s conclusion is degraded; not persisted", origin)
        return None

    evidence_ids = [ref.id for ref in conclusion.supporting_evidence]
    if origin == "interactive":
        signature = interactive_signature(
            profile.name, question or "", conclusion.entity_identifiers, evidence_ids
        )
    else:
        signature = conclusion_signature(
            profile.name, conclusion.entity_identifiers, evidence_ids
        )
    if await signature_seen(valkey, profile, signature):
        logger.info("Duplicate %s conclusion (signature=%s); skipped", origin, signature)
        return None

    conclusion.conclusion_id = str(uuid4())
    conclusion.signature = signature
    conclusion.origin = origin
    conclusion.window_start = window_start
    conclusion.window_end = window_end
    conclusion.created_at = datetime.now(tz=timezone.utc).isoformat()

    try:
        # execution_trace carries per-run diagnostics (llm_call_stats, raw
        # timeline entries, prompt_chars, ...) that balloon with every
        # scoped analyst and are never read back by Gather — persisting it
        # bloats every future prior_conclusions render for no benefit.
        write_result = await store_call(
            valkey.write(
                profile.conclusion_key(conclusion.conclusion_id),
                conclusion.model_dump(mode="json", exclude={"execution_trace"}),
            ),
            _WRITE_TIMED_OUT,
        )
        if write_result is _WRITE_TIMED_OUT:
            logger.warning(
                "%s conclusion write timed out (id=%s); memory degraded, not persisted",
                origin,
                conclusion.conclusion_id,
            )
        else:
            logger.info(
                "%s conclusion persisted (id=%s, confidence=%.2f)",
                origin,
                conclusion.conclusion_id,
                conclusion.confidence_score,
            )
    except Exception:
        logger.exception("Could not persist %s conclusion", origin)

    if conclusion.revises_conclusion_ids:
        await _stamp_revisions(valkey, profile, conclusion)
    return conclusion
