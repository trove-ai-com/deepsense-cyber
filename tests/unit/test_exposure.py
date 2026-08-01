"""Unit tests for deterministic attack-surface scoring (exposure.py).

The score is made in CODE before any model runs, and every contributing factor
must cite a concrete event_id so the grade is auditable evidence, not a
black-box number. These pin the flagship host's grade (F/100) and the clean
host's floor (A/0), and that the critical data-exposure factor is grounded in
the real data_accessible event.
"""
from __future__ import annotations

from cyber_exposure.reasoning.exposure import render_exposure, score_exposure
from cyber_exposure.reasoning.models import ContextBundle
from cyber_exposure.simulation.scenario import build_scenario, load_scenario

FIXTURE = "tests/fixtures/scenarios/cyber_exposure_v1.json"


def _flagship_bundle():
    build = build_scenario(load_scenario(FIXTURE), run_id="exposure-test")
    bundle = ContextBundle(scope_key="global", window_events=list(build.window.values()))
    return build, bundle


class TestFlagshipScore:
    def test_score_is_100_grade_f(self):
        _, bundle = _flagship_bundle()
        exposure = score_exposure([bundle])
        assert exposure["score"] == 100
        assert exposure["grade"] == "F"

    def test_every_factor_cites_a_real_event_id(self):
        build, bundle = _flagship_bundle()
        exposure = score_exposure([bundle])
        real_event_ids = {e["event_id"] for e in build.events}
        assert exposure["factors"]
        for factor in exposure["factors"]:
            assert factor["event_id"] in real_event_ids, factor

    def test_critical_data_exposure_factor_grounded_in_data_accessible(self):
        build, bundle = _flagship_bundle()
        exposure = score_exposure([bundle])
        critical = [f for f in exposure["factors"] if f["category"] == "sensitive_data_exposed"]
        # Deduped by (category, port): X4 and R1 are both data_accessible on
        # 27017, so exactly one factor survives.
        assert len(critical) == 1
        assert critical[0]["severity"] == "critical"
        assert critical[0]["event_id"] == build.events_by_ref["X4"]["event_id"]

    def test_unauthenticated_and_new_port_factors_grounded(self):
        build, bundle = _flagship_bundle()
        factors = {f["category"]: f for f in score_exposure([bundle])["factors"]}
        assert factors["unauthenticated_service"]["severity"] == "high"
        assert factors["unauthenticated_service"]["event_id"] == build.events_by_ref["X3"]["event_id"]
        assert factors["new_sensitive_port"]["event_id"] == build.events_by_ref["X1"]["event_id"]

    def test_factors_sorted_most_severe_first(self):
        _, bundle = _flagship_bundle()
        exposure = score_exposure([bundle])
        assert exposure["factors"][0]["severity"] == "critical"

    def test_cve_factors_fold_in_from_banner_correlation(self):
        _, bundle = _flagship_bundle()
        exposure = score_exposure([bundle])
        cve_factors = {f["category"] for f in exposure["factors"] if f["category"].startswith("cve:")}
        assert cve_factors == {
            "cve:CVE-2023-38408",
            "cve:CVE-2018-15473",
            "cve:CVE-2021-20329",
        }


class TestCleanHost:
    def _clean_bundle(self):
        events = [
            {"event_id": "c-1", "event_type": "service_fingerprinted",
             "source_payload": {"port": 443, "product": "Caddy", "version": "2.7.0"}},
            {"event_id": "c-2", "event_type": "tls_observed",
             "source_payload": {"port": 443, "cert_valid": True}},
            {"event_id": "c-3", "event_type": "http_observed",
             "source_payload": {"port": 443, "status": 200, "server": "Caddy"}},
        ]
        return ContextBundle(scope_key="global", window_events=events)

    def test_benign_banners_score_zero_grade_a(self):
        exposure = score_exposure([self._clean_bundle()])
        assert exposure["score"] == 0
        assert exposure["grade"] == "A"
        assert exposure["factors"] == []


class TestRender:
    def test_render_cites_score_grade_and_event_ids(self):
        build, bundle = _flagship_bundle()
        exposure = score_exposure([bundle])
        text = render_exposure(exposure)
        assert "100/100" in text
        assert "grade F" in text
        assert build.events_by_ref["X4"]["event_id"] in text

    def test_render_empty_is_blank(self):
        assert render_exposure(None) == ""
        assert render_exposure({"score": 0, "grade": "A", "factors": []}) == ""
