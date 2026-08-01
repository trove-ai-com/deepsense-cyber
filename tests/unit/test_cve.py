"""Unit tests for deterministic product+version -> known-CVE correlation (cve.py).

The match is derived in CODE from raw service banners before the model runs, and
every match cites the event_id of the banner it came from — so the agent never
invents a CVE id. These pin the flagship host's three grounded CVEs, the
version-parse edge cases, the fixed-version boundary, and dedup.
"""
from __future__ import annotations

from cyber_exposure.reasoning.cve import _parse_version, match_cves, render_cves
from cyber_exposure.reasoning.models import ContextBundle
from cyber_exposure.simulation.scenario import build_scenario, load_scenario

FIXTURE = "tests/fixtures/scenarios/cyber_exposure_v1.json"


def _bundle(events):
    return ContextBundle(scope_key="global", window_events=events)


def _flagship():
    build = build_scenario(load_scenario(FIXTURE), run_id="cve-test")
    return build, _bundle(list(build.window.values()))


class TestFlagshipMatches:
    def test_finds_exactly_the_three_expected_cves(self):
        _, bundle = _flagship()
        by_id = {m["cve_id"]: m for m in match_cves([bundle])}
        assert set(by_id) == {"CVE-2023-38408", "CVE-2018-15473", "CVE-2021-20329"}
        assert by_id["CVE-2023-38408"]["severity"] == "critical"
        assert by_id["CVE-2023-38408"]["product"] == "OpenSSH"
        assert by_id["CVE-2023-38408"]["version"] == "7.4"
        assert by_id["CVE-2018-15473"]["severity"] == "medium"
        assert by_id["CVE-2018-15473"]["product"] == "OpenSSH"
        assert by_id["CVE-2021-20329"]["severity"] == "medium"
        assert by_id["CVE-2021-20329"]["product"] == "MongoDB"
        assert by_id["CVE-2021-20329"]["version"] == "4.4.6"

    def test_critical_sorts_first(self):
        _, bundle = _flagship()
        assert match_cves([bundle])[0]["cve_id"] == "CVE-2023-38408"

    def test_each_match_cites_its_banner_event_id(self):
        build, bundle = _flagship()
        by_id = {m["cve_id"]: m for m in match_cves([bundle])}
        # OpenSSH CVEs derive from the OpenSSH service_fingerprinted banner (X5)
        assert by_id["CVE-2023-38408"]["event_id"] == build.events_by_ref["X5"]["event_id"]
        assert by_id["CVE-2018-15473"]["event_id"] == build.events_by_ref["X5"]["event_id"]
        # MongoDB CVE derives from the MongoDB banner (X2)
        assert by_id["CVE-2021-20329"]["event_id"] == build.events_by_ref["X2"]["event_id"]


class TestVersionParsing:
    def test_edge_cases(self):
        # A patch-suffixed banner still parses to a usable numeric tuple. The
        # engine keeps the trailing patch digit ("7.4p1" -> (7, 4, 1)); the
        # fixed-version compare below is what makes it match correctly anyway.
        assert _parse_version("7.4p1") == (7, 4, 1)
        assert _parse_version("7.4") == (7, 4)
        assert _parse_version("1.21.0") == (1, 21, 0)
        assert _parse_version(None) is None
        assert _parse_version("none") is None  # no digits at all

    def test_patch_suffixed_banner_still_matches_cve(self):
        # OpenSSH 7.4p1 must still match the <7.7 CVE: (7,4,1) < (7,7) via the
        # shared-length comparison, patch level notwithstanding.
        events = [{
            "event_id": "e-ssh",
            "event_type": "service_fingerprinted",
            "source_payload": {"port": 22, "product": "OpenSSH", "version": "7.4p1"},
        }]
        ids = {m["cve_id"] for m in match_cves([_bundle(events)])}
        assert "CVE-2018-15473" in ids
        assert "CVE-2023-38408" in ids


class TestBoundariesAndDedup:
    def test_fixed_version_is_not_vulnerable(self):
        # max_exclusive is the FIRST fixed version: nginx 1.21.0 is patched.
        events = [{
            "event_id": "n-1",
            "event_type": "service_fingerprinted",
            "source_payload": {"port": 80, "product": "nginx", "version": "1.21.0"},
        }]
        assert match_cves([_bundle(events)]) == []

    def test_clean_host_yields_no_cves(self):
        events = [{
            "event_id": "c-1",
            "event_type": "service_fingerprinted",
            "source_payload": {"port": 443, "product": "Caddy", "version": "2.7.0"},
        }]
        assert match_cves([_bundle(events)]) == []

    def test_same_product_version_across_events_dedups(self):
        events = [
            {"event_id": "d-1", "event_type": "service_fingerprinted",
             "source_payload": {"port": 22, "product": "OpenSSH", "version": "7.4"}},
            {"event_id": "d-2", "event_type": "cve_matched",
             "source_payload": {"port": 22, "product": "OpenSSH", "version": "7.4"}},
        ]
        matches = match_cves([_bundle(events)])
        # two OpenSSH ranges, deduped by (cve, product, version) -> exactly 2
        assert len(matches) == 2
        assert {m["cve_id"] for m in matches} == {"CVE-2023-38408", "CVE-2018-15473"}


class TestRender:
    def test_render_cites_ids_and_is_blank_when_empty(self):
        build, bundle = _flagship()
        matches = match_cves([bundle])
        text = render_cves(matches)
        assert "CVE-2023-38408" in text
        assert build.events_by_ref["X5"]["event_id"] in text
        assert render_cves([]) == ""
        assert render_cves(None) == ""
