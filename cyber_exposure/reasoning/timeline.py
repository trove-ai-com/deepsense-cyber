"""Cross-stream timeline + temporal motif detection (pure, deterministic).

White paper §5.2: cross-stream correlation is pre-computed in code BEFORE the
model runs. The timeline unions window events across all gathered bundles,
orders them on parsed timestamps (mixed ISO shapes), and annotates inter-event
gaps and stream handoffs. Motifs are profile-declared ordered event-type
sequences (``DomainProfile.temporal_motifs``) detected by a deterministic
subsequence scan — the engine makes the detection claim, the LLM only gets
the named result (ids citable, verifiable like any other evidence).
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from cyber_exposure.reasoning.gather import parse_iso
from cyber_exposure.reasoning.models import ContextBundle, MotifSpec

DEFAULT_TIMELINE_CAP = 30


def build_timeline(
    bundles: list[ContextBundle], cap: int = DEFAULT_TIMELINE_CAP
) -> list[dict[str, Any]]:
    """Union window events across bundles into one ordered timeline.

    Dedupe by event_id; ascending sort on parsed timestamps; per-entry
    ``gap_seconds`` (vs the previous parseable-timestamp entry, entries with
    unparseable timestamps are excluded from gap math) and ``stream_change``.
    The cap is stratified — newest per stream first, then newest overall — so
    a busy stream cannot silently push another stream off the timeline.
    """
    events: dict[str, dict[str, Any]] = {}
    for bundle in bundles:
        for event in bundle.window_events:
            if not isinstance(event, dict):
                continue
            event_id = str(event.get("event_id", ""))
            if event_id and event_id not in events:
                events[event_id] = event

    parsed: list[tuple[dict[str, Any], datetime | None]] = [
        (event, parse_iso(event.get("timestamp"))) for event in events.values()
    ]
    parsed.sort(key=lambda pair: (pair[1] is None, pair[1] or datetime.min))

    if len(parsed) > cap:
        keep_ids: set[str] = set()
        newest_per_stream: dict[str, str] = {}
        for event, ts in parsed:  # ascending: the last write per stream wins
            newest_per_stream[str(event.get("source_domain") or "unknown")] = str(
                event.get("event_id", "")
            )
        keep_ids.update(newest_per_stream.values())
        for event, ts in reversed(parsed):  # newest overall fill the rest
            if len(keep_ids) >= cap:
                break
            keep_ids.add(str(event.get("event_id", "")))
        parsed = [(e, t) for e, t in parsed if str(e.get("event_id", "")) in keep_ids]

    entries: list[dict[str, Any]] = []
    previous_stream: str | None = None
    previous_ts: datetime | None = None
    for event, ts in parsed:
        stream = str(event.get("source_domain") or "unknown")
        gap_seconds: float | None = None
        if ts is not None and previous_ts is not None:
            gap_seconds = round((ts - previous_ts).total_seconds(), 1)
        entries.append(
            {
                "event_id": str(event.get("event_id", "")),
                "timestamp": str(event.get("timestamp", "")),
                "stream": stream,
                "event_type": str(event.get("event_type", "event")),
                "source_id": str(event.get("source_id", "")),
                "entity_identifier": str(event.get("entity_identifier", "")),
                "gap_seconds": gap_seconds,
                "stream_change": previous_stream is not None and stream != previous_stream,
            }
        )
        previous_stream = stream
        if ts is not None:
            previous_ts = ts
    return entries


def detect_motifs(
    entries: list[dict[str, Any]], specs: list[MotifSpec]
) -> list[dict[str, Any]]:
    """Ordered subsequence scan (intervening events allowed) per motif spec.

    Every occurrence of the first event type is tried as a start, so an old
    baseline event cannot mask a valid later match on the span constraint.
    Entries with unparseable timestamps never anchor a match.
    """
    matches: list[dict[str, Any]] = []
    timestamps = [parse_iso(entry.get("timestamp")) for entry in entries]
    for spec in specs:
        if not spec.event_types:
            continue
        match = _scan_motif(entries, timestamps, spec)
        if match:
            matches.append(match)
    return matches


def _scan_motif(
    entries: list[dict[str, Any]],
    timestamps: list[datetime | None],
    spec: MotifSpec,
) -> dict[str, Any] | None:
    for start in range(len(entries)):
        if entries[start]["event_type"] != spec.event_types[0]:
            continue
        if timestamps[start] is None:
            continue
        matched = [start]
        needle = 1
        for i in range(start + 1, len(entries)):
            if needle >= len(spec.event_types):
                break
            if entries[i]["event_type"] == spec.event_types[needle] and timestamps[i] is not None:
                matched.append(i)
                needle += 1
        if needle < len(spec.event_types):
            continue
        span = (timestamps[matched[-1]] - timestamps[matched[0]]).total_seconds()
        if span < 0 or span > spec.max_span_seconds:
            continue
        streams = []
        for i in matched:
            if entries[i]["stream"] not in streams:
                streams.append(entries[i]["stream"])
        return {
            "name": spec.name,
            "event_types": list(spec.event_types),
            "event_ids": [entries[i]["event_id"] for i in matched],
            "streams": streams,
            "span_seconds": round(span, 1),
        }
    return None


def format_span(seconds: float) -> str:
    if seconds >= 3600:
        return f"{seconds / 3600:.1f}h"
    if seconds >= 60:
        return f"{round(seconds / 60)}m"
    return f"{round(seconds)}s"


def timeline_summary(
    entries: list[dict[str, Any]], motifs: list[dict[str, Any]] | None = None
) -> str:
    if not entries:
        return "No window events available for a cross-stream timeline."
    streams = {entry["stream"] for entry in entries}
    first = parse_iso(entries[0]["timestamp"])
    last = parse_iso(entries[-1]["timestamp"])
    span = ""
    if first is not None and last is not None and last >= first:
        span = f" spanning {format_span((last - first).total_seconds())}"
    handoffs = sum(1 for entry in entries if entry["stream_change"])
    text = (
        f"{len(entries)} event(s) across {len(streams)} stream(s){span}; "
        f"{handoffs} stream handoff(s)"
    )
    if motifs:
        text += "; motifs detected: " + ", ".join(m["name"] for m in motifs)
    return text + "."


def render_timeline(
    entries: list[dict[str, Any]], motifs: list[dict[str, Any]] | None = None
) -> str:
    """Compact text block for the synthesis prompt (ids citable)."""
    if not entries:
        return ""
    lines = ["Cross-stream event timeline (deterministically ordered; ids citable):"]
    for entry in entries:
        gap = ""
        if entry["gap_seconds"] is not None:
            gap = f" (+{format_span(entry['gap_seconds'])})"
        handoff = " [stream change]" if entry["stream_change"] else ""
        lines.append(
            f"- {entry['timestamp']} [{entry['stream']}] {entry['event_type']} "
            f"id={entry['event_id']}{gap}{handoff}"
        )
    if motifs:
        lines.append(
            "Deterministically detected temporal motifs (verified sequences, "
            "not model guesses):"
        )
        for motif in motifs:
            lines.append(
                f"- {motif['name']}: {' -> '.join(motif['event_types'])} across "
                f"{len(motif['streams'])} stream(s) in {format_span(motif['span_seconds'])} "
                f"(events: {', '.join(motif['event_ids'])})"
            )
    return "\n".join(lines)
