"""Simulated fleet inventory: the scanned-host table the UI's Fleet view renders.

This stands in for the raw scan-data table (the Shodan/Censys-style rows) until
the real processing agent lands. Each host's exposure score/grade is computed by
the SAME ``reasoning.exposure.score_exposure`` the reasoning agent uses, by
converting the host's declared ``signals`` into synthetic scan events — so a
host's grade in the fleet table always matches what a ``/reason`` run would say.
"""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from cyber_exposure.reasoning.cve import match_cves
from cyber_exposure.reasoning.exposure import score_exposure

# A signal -> the synthetic scan events it implies (event_type + payload), so one
# scoring path (exposure.py + cve.py) covers both the fleet table and /reason.
_SIGNAL_EVENTS: dict[str, list[dict[str, Any]]] = {
    "unauth_mongodb": [
        {"event_type": "port_opened", "source_payload": {"port": 27017}},
        {"event_type": "service_fingerprinted", "source_payload": {"port": 27017, "product": "MongoDB", "version": "4.4.6"}},
        {"event_type": "auth_missing", "source_payload": {"port": 27017, "product": "MongoDB", "auth_enabled": False}},
        {"event_type": "data_accessible", "source_payload": {"port": 27017, "docs_readable": True, "databases": ["users", "payments"]}},
    ],
    "unauth_mongodb_noread": [
        {"event_type": "port_opened", "source_payload": {"port": 27017}},
        {"event_type": "auth_missing", "source_payload": {"port": 27017, "product": "MongoDB", "auth_enabled": False}},
    ],
    "exposed_redis": [
        {"event_type": "port_opened", "source_payload": {"port": 6379}},
        {"event_type": "service_fingerprinted", "source_payload": {"port": 6379, "product": "Redis", "version": "6.0.9"}},
        {"event_type": "auth_missing", "source_payload": {"port": 6379, "product": "Redis", "auth_enabled": False}},
    ],
    "outdated_openssh": [
        {"event_type": "service_fingerprinted", "source_payload": {"port": 22, "product": "OpenSSH", "version": "7.4"}},
        {"event_type": "version_outdated", "source_payload": {"port": 22, "product": "OpenSSH", "version": "7.4", "latest": "9.9"}},
    ],
    "outdated_nginx": [
        {"event_type": "service_fingerprinted", "source_payload": {"port": 443, "product": "nginx", "version": "1.20.0"}},
        {"event_type": "version_outdated", "source_payload": {"port": 443, "product": "nginx", "version": "1.20.0", "latest": "1.27"}},
    ],
    "expired_tls": [
        {"event_type": "tls_observed", "source_payload": {"port": 443, "cert_valid": False}},
        {"event_type": "cert_invalid", "source_payload": {"port": 443, "reason": "expired"}},
    ],
}

# The scanned fleet (mirrors the raw scan-data table). `signals` drive the score.
_FLEET: list[dict[str, Any]] = [
    {"ip": "198.51.100.23", "port": 27017, "country": "US", "city": "Ashburn", "org": "Acme Cloud", "asn": "AS14061", "product": "MongoDB", "version": "4.4.6", "signals": ["unauth_mongodb", "outdated_openssh", "expired_tls"]},
    {"ip": "43.15.95.183", "port": 27017, "country": "CA", "city": "Vancouver", "org": "Moore-Kemp", "asn": "AS1770", "product": "Caddy", "version": "2.7.0", "signals": []},
    {"ip": "107.59.83.119", "port": 27017, "country": "NL", "city": "Amsterdam", "org": "Hensley Group", "asn": "AS5233", "product": "OpenSSH", "version": "8.4", "signals": ["unauth_mongodb_noread"]},
    {"ip": "42.253.50.239", "port": 27017, "country": "KR", "city": "Seoul", "org": "Moss, Smith and Ruiz", "asn": "AS28047", "product": "Paramiko", "version": "3.1.0", "signals": []},
    {"ip": "54.165.161.190", "port": 27017, "country": "NL", "city": "Amsterdam", "org": "Avery LLC", "asn": "AS55691", "product": "OpenSSH", "version": "8.4", "signals": ["outdated_openssh"]},
    {"ip": "55.72.72.101", "port": 27017, "country": "DE", "city": "Munich", "org": "Aguirre, Malone and Hobbs", "asn": "AS38095", "product": "nginx", "version": "1.22.1", "signals": []},
    {"ip": "91.204.11.7", "port": 6379, "country": "DE", "city": "Frankfurt", "org": "Bauer Systeme", "asn": "AS3320", "product": "Redis", "version": "6.0.9", "signals": ["exposed_redis"]},
    {"ip": "203.0.113.44", "port": 443, "country": "SG", "city": "Singapore", "org": "Novabank", "asn": "AS9299", "product": "nginx", "version": "1.20.0", "signals": ["outdated_nginx", "expired_tls"]},
    {"ip": "185.220.101.5", "port": 27017, "country": "RO", "city": "Bucharest", "org": "DataHaus SRL", "asn": "AS9009", "product": "MongoDB", "version": "4.4.6", "signals": ["unauth_mongodb"]},
    {"ip": "159.65.20.88", "port": 22, "country": "US", "city": "Santa Clara", "org": "DigitalOcean", "asn": "AS14061", "product": "OpenSSH", "version": "7.4", "signals": ["outdated_openssh"]},
    {"ip": "13.229.44.17", "port": 443, "country": "SG", "city": "Singapore", "org": "AWS", "asn": "AS16509", "product": "Caddy", "version": "2.7.0", "signals": []},
]


def _host_events(row: dict[str, Any]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    # The primary banner as a fingerprint event so a clean host still scores 0.
    events.append({
        "event_id": f"{row['ip']}:banner",
        "event_type": "service_fingerprinted",
        "source_payload": {"port": row["port"], "product": row["product"], "version": row["version"]},
    })
    for i, signal in enumerate(row.get("signals", [])):
        for j, ev in enumerate(_SIGNAL_EVENTS.get(signal, [])):
            events.append({**ev, "event_id": f"{row['ip']}:{signal}:{i}:{j}"})
    return events


def _host_row(row: dict[str, Any]) -> dict[str, Any]:
    events = _host_events(row)
    bundle = SimpleNamespace(window_events=events)
    cves = match_cves([bundle])
    exposure = score_exposure([bundle], cves=cves)
    top = exposure["factors"][0]["label"] if exposure["factors"] else "no exposure detected"
    services = sorted({
        str(e["source_payload"].get("port"))
        for e in events if e["source_payload"].get("port") is not None
    })
    return {
        "entity_id": f"HOST-{row['ip']}",
        "ip": row["ip"],
        "port": row["port"],
        "country": row.get("country"),
        "city": row.get("city"),
        "org": row.get("org"),
        "asn": row.get("asn"),
        "product": row.get("product"),
        "version": row.get("version"),
        "exposure_score": exposure["score"],
        "exposure_grade": exposure["grade"],
        "top_factor": top,
        "services": services,
    }


def fleet_inventory() -> list[dict[str, Any]]:
    """The scanned-host inventory, each row scored via exposure.py, worst first."""
    rows = [_host_row(r) for r in _FLEET]
    rows.sort(key=lambda r: r["exposure_score"], reverse=True)
    return rows
