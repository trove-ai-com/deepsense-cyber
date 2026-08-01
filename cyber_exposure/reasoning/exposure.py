"""Deterministic attack-surface scoring (pure, no LLM) — cyber-domain novelty.

Mirrors the design contract of ``timeline.py``: the ENGINE makes the scoring
claim in code, before any model runs, and every contributing factor cites a
concrete ``event_id`` so the score is auditable evidence, not a black-box number
or a model guess. The synthesizer receives the rendered breakdown; the frontend
renders the factor list and grade.

The same ``score_exposure`` is the single source of truth for both a ``/reason``
run (over one host's gathered events) and the fleet inventory endpoint (over each
host's latest scan), so a host's grade never differs between the two views.
"""
from __future__ import annotations

from typing import Any, Iterable

from cyber_exposure.reasoning.cve import match_cves

# Ports whose unsolicited internet exposure is itself a risk signal (databases,
# admin, and remote-access services that should rarely face the public internet).
SENSITIVE_PORTS = {
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    3306: "MySQL",
    5432: "PostgreSQL",
    5601: "Kibana",
    23: "Telnet",
    3389: "RDP",
}

# Per-CVE-severity weight, reused for cve_matched factors.
_CVE_SEVERITY_WEIGHT = {"critical": 25, "high": 18, "medium": 10, "low": 5}

_GRADES = [  # (min_score_inclusive, grade) — higher score is worse
    (70, "F"),
    (45, "D"),
    (25, "C"),
    (10, "B"),
    (0, "A"),
]


def _events(bundles: Iterable[Any]) -> list[dict[str, Any]]:
    events: dict[str, dict[str, Any]] = {}
    for bundle in bundles:
        for event in getattr(bundle, "window_events", []) or []:
            if isinstance(event, dict) and event.get("event_id"):
                events[str(event["event_id"])] = event
    return list(events.values())


def _grade(score: int) -> str:
    for threshold, grade in _GRADES:
        if score >= threshold:
            return grade
    return "A"


def score_exposure(
    bundles: Iterable[Any], cves: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Score a single host's attack surface from its gathered scan events.

    Returns ``{score (0-100, higher=worse), grade, factors[]}`` where each factor
    is ``{label, category, severity, weight, event_id, detail}`` and cites the
    event that evidences it. Deduped by (category, port) so re-observations of the
    same exposure across sweeps don't inflate the score.

    CVE factors come from :func:`cve.match_cves` (the engine's own banner→CVE
    correlation) — the single CVE source, so the score, the CVE panel, and the
    synthesis prompt never disagree. Pass a precomputed ``cves`` to avoid
    recomputing when the caller already has them.
    """
    bundles = list(bundles)
    if cves is None:
        cves = match_cves(bundles)
    factors: list[dict[str, Any]] = []
    seen: set[tuple[str, Any]] = set()

    def add(category: str, port: Any, label: str, severity: str, weight: int,
            event: dict[str, Any], detail: str) -> None:
        key = (category, port)
        if key in seen:
            return
        seen.add(key)
        factors.append({
            "label": label,
            "category": category,
            "severity": severity,
            "weight": weight,
            "event_id": str(event.get("event_id", "")),
            "detail": detail,
        })

    for event in _events(bundles):
        etype = event.get("event_type")
        payload = event.get("source_payload") or {}
        port = payload.get("port")
        product = payload.get("product") or ""

        if etype == "data_accessible" and payload.get("docs_readable"):
            dbs = payload.get("databases") or []
            detail = (f"databases {', '.join(dbs)} readable without auth"
                      if dbs else "documents readable without authentication")
            add("sensitive_data_exposed", port,
                f"Readable data on port {port}", "critical", 40, event, detail)
        elif etype == "auth_missing" and payload.get("auth_enabled") is False:
            add("unauthenticated_service", port,
                f"{product or 'Service'} on port {port} requires no authentication",
                "high", 30, event, "access control disabled on an internet-facing service")
        elif etype == "port_opened" and port in SENSITIVE_PORTS:
            add("new_sensitive_port", port,
                f"Newly-exposed {SENSITIVE_PORTS[port]} port {port}", "medium", 15,
                event, "sensitive port not present in the host's prior scan baseline")
        elif etype == "cert_invalid":
            reason = payload.get("reason") or ("self-signed" if payload.get("self_signed") else "invalid")
            add("weak_tls", port,
                f"Invalid TLS certificate on port {port}", "medium", 10, event,
                f"certificate {reason}")
        elif etype == "version_outdated":
            add("outdated_software", (port, product),
                f"Outdated {product} {payload.get('version','')}".strip(), "low", 8,
                event, f"latest is {payload.get('latest','a newer release')}")

    # CVE factors from the engine's own banner→CVE correlation (single source).
    for m in cves:
        sev = str(m.get("severity") or "medium").lower()
        add(f"cve:{m['cve_id']}", m.get("event_id"),
            f"{m['product']} {m['version']} matches {m['cve_id']}",
            sev, _CVE_SEVERITY_WEIGHT.get(sev, 10),
            {"event_id": m.get("event_id", "")}, m.get("summary", "known vulnerability"))

    score = min(100, sum(f["weight"] for f in factors))
    # Most-severe factors first for display.
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    factors.sort(key=lambda f: (order.get(f["severity"], 4), -f["weight"]))
    return {"score": score, "grade": _grade(score), "factors": factors}


def render_exposure(exposure: dict[str, Any] | None) -> str:
    """Compact, id-citable block for the synthesis prompt."""
    if not exposure or not exposure.get("factors"):
        return ""
    lines = [
        f"Deterministic attack-surface score (computed in code, not a model guess): "
        f"{exposure['score']}/100 — grade {exposure['grade']}. Contributing factors "
        f"(each cites a verifiable event id):"
    ]
    for f in exposure["factors"]:
        lines.append(
            f"- [{f['severity']}] {f['label']} — {f['detail']} "
            f"(id={f['event_id']}, +{f['weight']})"
        )
    return "\n".join(lines)
