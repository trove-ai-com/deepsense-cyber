"""Cyber attack-surface profile — internet host-scanning domain.

Same engine as every other DeepSense domain; only this configuration file
differs. The engine reasons over a host's scan *streams* (service banners, TLS
certificates, HTTP responses, database probes) the same way the video profile
reasons over camera/badge streams — the signal is how a host's exposure
*changed against its own prior scan baseline*, correlated across streams.

Entities are internet-facing hosts, canonicalized as ``HOST-<ip>`` (raw IPs
seen inside payloads — destinations, resolvers — stay opaque and are never
treated as entities, which keeps the Tier-1 claims audit clean).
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
You reason about internet host-scanning telemetry (Shodan/Censys-style): open
ports, service banners (product + version), TLS certificates, HTTP responses,
and database probe results, correlated per host across successive scan sweeps.

Domain guidance:
- A host's baseline is the set of ports/services it exposed on prior sweeps. The
  strongest signal is a DEVIATION: a newly-opened port, a database that dropped
  authentication, a service that appeared, or a certificate that went invalid.
- An unauthenticated database reachable from the internet (MongoDB, Redis,
  Elasticsearch, MySQL) with data readable is a critical exposure — the exposed
  service plus the "no auth" plus "data accessible" together form the chain.
- Outdated software with a known CVE, and expired or self-signed TLS certs, are
  independent weaknesses that compound a host's overall attack surface.
- A single open port is weak evidence; the same port opening against a host that
  never exposed it, minutes before data becomes readable, is a clear signal.
- Prefer conclusions that name the affected host, the specific exposed service,
  the deviation from its scan baseline, and the earliest sweep in the chain.
- Not every internet-facing service is a compromise: staging endpoints, CDNs,
  honeypots, and deliberately-public APIs exist. Weigh sanctioned exposure
  against genuine risk before escalating.
"""

CYBER_PROFILE = DomainProfile(
    name="cyber",
    instruction_set=_INSTRUCTIONS.strip(),
    # Canonical entity id is HOST-<ipv4> (optionally :port). Deliberately NOT a
    # bare-IPv4 pattern: audit_claims re-scans answer prose and would flag every
    # payload dst/resolver IP as an unsupported entity claim.
    entity_patterns=[
        r"\b(HOST-(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?)\b",
    ],
    standing_questions=[
        "Review the newly observed scan events. Did any host newly expose a "
        "risky service, drop authentication on a database, present an invalid or "
        "expired certificate, or start running software with a known CVE when "
        "compared with its prior scan baseline? If nothing warrants attention, "
        "say so plainly with low confidence.",
    ],
    # Keys are the source_domain values carried on scan events; >=2 matched in a
    # question splits fan-out into one analyst per stream.
    stream_keywords={
        "service": ["service", "port", "banner", "product", "version", "open"],
        "tls": ["tls", "ssl", "certificate", "cert", "cipher", "handshake"],
        "http": ["http", "header", "headers", "server", "status", "web"],
        "database": ["database", "db", "mongodb", "mongo", "redis", "mysql",
                     "elasticsearch", "auth", "unauthenticated", "exposed", "data"],
        "dns": ["dns", "hostname", "reverse", "resolve", "domain"],
    },
    window=WindowConfig(span_seconds=3600, interval_seconds=15),
    thresholds=Thresholds(),
    fanout=FanoutConfig(enabled=True, max_scopes=5),
    temporal_motifs=[
        # The flagship "exposed database" chain: a port opens, the service is
        # fingerprinted, it turns out to require no auth, and data is readable.
        MotifSpec(
            name="exposed-db-chain",
            event_types=[
                "port_opened",
                "service_fingerprinted",
                "auth_missing",
                "data_accessible",
            ],
            max_span_seconds=7200,
        ),
        # Outdated software matched to a known vulnerability.
        MotifSpec(
            name="outdated-service-cve",
            event_types=["service_fingerprinted", "version_outdated", "cve_matched"],
            max_span_seconds=7200,
        ),
        # Weak transport security: a TLS observation that resolves to an
        # invalid/expired/self-signed certificate.
        MotifSpec(
            name="weak-tls",
            event_types=["tls_observed", "cert_invalid"],
            max_span_seconds=7200,
        ),
    ],
    hypothesis_hints=[
        "genuine misconfiguration exposing sensitive services to the internet",
        "sanctioned internet-facing service (staging, CDN, honeypot, public API)",
        "scanner or banner-fingerprint artifact (false-positive telemetry)",
    ],
)
