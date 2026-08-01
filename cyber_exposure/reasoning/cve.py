"""Deterministic product+version -> known-CVE correlation (pure, no LLM).

Cyber-domain novelty with no analog in the video engine. Like ``timeline.py`` and
``exposure.py``, the match is made in CODE before the model runs and every match
cites the ``event_id`` of the service banner it was derived from — so the agent
NEVER invents a CVE id. The bundled ``CVE_TABLE`` is a curated stand-in for a real
NVD feed (same "simulated upstream" philosophy as the rest of the demo); the
matching logic is what a live feed would plug into unchanged.

A match is independent of whether the scenario pre-labelled a ``cve_matched``
event: this scans the raw ``service_fingerprinted`` banners (product + version)
and derives the vulnerability itself.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

# product (lower-case) -> list of affected ranges. `max_exclusive` is the first
# FIXED version: a banner strictly below it is vulnerable. Curated demo subset.
CVE_TABLE: dict[str, list[dict[str, Any]]] = {
    "openssh": [
        {"max_exclusive": (7, 7), "cve": "CVE-2018-15473", "severity": "medium",
         "summary": "OpenSSH username enumeration via malformed authentication requests"},
        {"max_exclusive": (9, 4), "cve": "CVE-2023-38408", "severity": "critical",
         "summary": "OpenSSH ssh-agent remote code execution via forwarded agent"},
    ],
    "nginx": [
        {"max_exclusive": (1, 21, 0), "cve": "CVE-2021-23017", "severity": "high",
         "summary": "nginx DNS resolver off-by-one heap write"},
    ],
    "mongodb": [
        {"max_exclusive": (4, 4, 15), "cve": "CVE-2021-20329", "severity": "medium",
         "summary": "MongoDB improper BSON validation allows type-bypass injection"},
    ],
    "redis": [
        {"max_exclusive": (6, 2, 7), "cve": "CVE-2022-0543", "severity": "critical",
         "summary": "Redis Lua sandbox escape enabling remote code execution"},
    ],
}


def _parse_version(raw: Any) -> tuple[int, ...] | None:
    """Best-effort numeric version tuple from a banner string (e.g. '7.4p1' -> (7,4))."""
    if raw is None:
        return None
    nums = re.findall(r"\d+", str(raw))
    if not nums:
        return None
    return tuple(int(n) for n in nums[:3])


def _vulnerable(version: tuple[int, ...], max_exclusive: tuple[int, ...]) -> bool:
    # Compare on the shorter shared length so (7,4) < (7,7) works regardless of
    # patch-level presence.
    n = min(len(version), len(max_exclusive))
    return version[:n] < max_exclusive[:n]


def _events(bundles: Iterable[Any]) -> list[dict[str, Any]]:
    events: dict[str, dict[str, Any]] = {}
    for bundle in bundles:
        for event in getattr(bundle, "window_events", []) or []:
            if isinstance(event, dict) and event.get("event_id"):
                events[str(event["event_id"])] = event
    return list(events.values())


def match_cves(bundles: Iterable[Any]) -> list[dict[str, Any]]:
    """Return grounded CVE matches for the host's fingerprinted services.

    Each match: ``{cve_id, product, version, severity, summary, event_id}``.
    Deduped by (cve_id, product, version). Scans ``service_fingerprinted`` events
    (and any event carrying a product+version in its payload).
    """
    matches: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for event in _events(bundles):
        payload = event.get("source_payload") or {}
        product = str(payload.get("product") or "").strip()
        version_raw = payload.get("version")
        if not product or version_raw is None:
            continue
        ranges = CVE_TABLE.get(product.lower())
        if not ranges:
            continue
        version = _parse_version(version_raw)
        if version is None:
            continue
        for spec in ranges:
            if not _vulnerable(version, spec["max_exclusive"]):
                continue
            key = (spec["cve"], product.lower(), str(version_raw))
            if key in seen:
                continue
            seen.add(key)
            matches.append({
                "cve_id": spec["cve"],
                "product": product,
                "version": str(version_raw),
                "severity": spec["severity"],
                "summary": spec["summary"],
                "event_id": str(event.get("event_id", "")),
            })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    matches.sort(key=lambda m: order.get(m["severity"], 4))
    return matches


def render_cves(matches: list[dict[str, Any]] | None) -> str:
    """Compact, id-citable block for the synthesis prompt."""
    if not matches:
        return ""
    lines = [
        "Deterministically matched CVEs (derived in code from service banners; "
        "cite these ids, never invent others):"
    ]
    for m in matches:
        lines.append(
            f"- [{m['severity']}] {m['cve_id']} — {m['product']} {m['version']}: "
            f"{m['summary']} (id={m['event_id']})"
        )
    return "\n".join(lines)
