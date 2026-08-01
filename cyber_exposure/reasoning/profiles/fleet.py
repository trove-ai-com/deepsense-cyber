"""Fleet profile — org/ASN-scoped attack-surface reasoning (the scale aside).

Same engine and same scan streams as the ``cyber`` profile, but the reasoning
entity is an organization or autonomous system (``ASN-<n>`` / ``ORG-<slug>``)
rather than a single host. It answers campaign-scale questions: "how many hosts
across this ASN expose the same unauthenticated database signature?" Kept off
the critical demo path (runs on :8091, like the video repo's network aside) to
prove the engine retargets to a different entity granularity with config only.
"""
from __future__ import annotations

from cyber_exposure.reasoning.models import (
    DomainProfile,
    FanoutConfig,
    MotifSpec,
    Thresholds,
    WindowConfig,
)

_INSTRUCTIONS = """
You reason about an organization's or ASN's internet attack surface across many
scanned hosts. The entity is the org/ASN; individual hosts are the population.

Domain guidance:
- The signal is a shared exposure signature spanning multiple hosts: the same
  risky service, the same unauthenticated database, or the same outdated build
  appearing across the fleet suggests a systemic misconfiguration or campaign,
  not an isolated host.
- Prefer conclusions that quantify the fleet: how many hosts share the signature,
  which is the most severe, and whether the exposure is spreading versus shrinking
  against the prior sweep.
"""

FLEET_PROFILE = DomainProfile(
    name="fleet",
    instruction_set=_INSTRUCTIONS.strip(),
    entity_patterns=[
        r"\b(ASN-\d+)\b",
        r"\b(ORG-[A-Za-z0-9-]+)\b",
    ],
    standing_questions=[
        "Review the newly observed scan events across the fleet. Is a risky "
        "exposure signature (unauthenticated database, known-CVE build, invalid "
        "certificate) shared across multiple hosts in one org or ASN? If nothing "
        "warrants attention, say so plainly with low confidence.",
    ],
    stream_keywords={
        "service": ["service", "port", "banner", "product", "version"],
        "tls": ["tls", "ssl", "certificate", "cert"],
        "http": ["http", "header", "server", "status"],
        "database": ["database", "db", "mongodb", "redis", "mysql", "exposed", "auth"],
        "dns": ["dns", "hostname", "domain"],
    },
    window=WindowConfig(span_seconds=3600, interval_seconds=15),
    thresholds=Thresholds(),
    fanout=FanoutConfig(enabled=True, max_scopes=5),
    temporal_motifs=[
        MotifSpec(
            name="fleet-exposure-spread",
            event_types=["host_exposed", "host_exposed", "host_exposed"],
            max_span_seconds=7200,
        ),
    ],
    hypothesis_hints=[
        "systemic misconfiguration across the org's hosts",
        "sanctioned fleet-wide public service (CDN edge, API gateway)",
        "scan-coverage artifact (newly-scanned hosts, not newly-exposed)",
    ],
)
