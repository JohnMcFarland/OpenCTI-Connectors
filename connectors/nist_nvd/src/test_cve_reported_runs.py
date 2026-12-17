"""Tests for the NIST NVD connector's schedule, work items and state (no network, no OpenCTI).

Input: a fake helper and a fake NVD client. Process: runs and loops. Output: pytest results.
"""

import os
import sys
from datetime import datetime, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cve_reported_runs as m  # noqa: E402

ITEM = {"cve": {"id": "CVE-2026-0001", "descriptions": [{"lang": "en", "value": "Bug."}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8,
                                                                               "baseSeverity": "CRITICAL"}}]},
                "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True,
                                                             "criteria": "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"}]}]}]}}


class Work:
    def __init__(self):
        self.opened, self.closed = [], []

    def initiate_work(self, cid, name):
        self.opened.append(name)
        return f"w{len(self.opened)}"

    def to_processed(self, wid, msg, in_error=False):
        self.closed.append((wid, msg, in_error))


class Helper:
    def __init__(self, state=None):
        self.state, self.sent, self.logs = state, [], []
        self.connect_id = "c"
        self.api = type("Api", (), {"work": Work(), "identity": None, "marking_definition": None})()

    def get_state(self):
        return self.state

    def set_state(self, s):
        self.state = dict(s)

    def send_stix2_bundle(self, b, work_id=None):
        self.sent.append(work_id)

    def log_info(self, msg):
        self.logs.append(("info", msg))

    def log_error(self, msg):
        self.logs.append(("error", msg))


@pytest.fixture
def conn(monkeypatch):
    monkeypatch.setattr(m.CVEReportedRunsConnector, "_get_author_identity_stix_id", lambda self, n: None)
    monkeypatch.setattr(m.CVEReportedRunsConnector, "_resolve_marking_definition_stix_id", lambda self, a, b: None)
    monkeypatch.delenv("CVE_INTERVAL", raising=False)
    h = Helper({"last_successful_ts": int(datetime(2026, 12, 14, 18, 44, tzinfo=timezone.utc).timestamp())})
    c = m.CVEReportedRunsConnector(h)
    c.pages = [[ITEM]]
    c.client.fetch_cves_last_modified_paged = lambda start, end, results_per_page: (
        (p, 0, len(p)) for p in c.pages)
    return c


def test_default_interval_is_four_hours_and_floor_is_two(conn, monkeypatch):
    assert conn.interval_hours == 4.0
    monkeypatch.setenv("CVE_INTERVAL", "1")
    assert m.CVEReportedRunsConnector(conn.helper).interval_hours == 2.0
    monkeypatch.setenv("CVE_INTERVAL", "x")
    assert m.CVEReportedRunsConnector(conn.helper).interval_hours == 4.0


def test_run_opens_and_closes_a_work_item_and_advances_state(conn):
    before = conn.helper.state["last_successful_ts"]
    conn.process({})
    w = conn.helper.api.work
    assert w.opened[0].startswith("NIST NVD 2026-12-14T18:44:00Z -> ")
    assert w.closed == [("w1", "Run complete. Total: vulns=1, software=1, rels=1. State advanced.", False)]
    assert conn.helper.sent == ["w1"]
    assert conn.helper.state["last_successful_ts"] > before


def test_failed_run_closes_work_in_error_and_keeps_state(conn):
    before = dict(conn.helper.state)

    def boom(**_k):
        raise RuntimeError("NVD down")
        yield
    conn.client.fetch_cves_last_modified_paged = boom
    with pytest.raises(RuntimeError):
        conn.process({})
    wid, msg, err = conn.helper.api.work.closed[-1]
    assert err and "NVD down" in msg
    assert conn.helper.state == before


def test_loop_runs_then_sleeps_interval_and_survives_errors(conn):
    slept = []
    calls = {"n": 0}

    def flaky(data):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("first run fails")
    conn.process = flaky

    def sleep(s):
        slept.append(s)
        if len(slept) == 2:
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        conn.start(sleep=sleep)
    assert calls["n"] == 2 and slept == [4 * 3600, 4 * 3600]
    assert any("Run failed; retrying in 4 hours" in msg for lvl, msg in conn.helper.logs if lvl == "error")


def test_start_no_longer_waits_on_the_queue(conn):
    conn.helper.listen = lambda **_k: pytest.fail("listen() must not be used")
    conn.process = lambda data: None
    conn.start(sleep=lambda s: None, forever=False)


def test_empty_window_still_advances_state(conn):
    conn.pages = [[]]
    conn.process({})
    assert conn.helper.api.work.closed[-1][1].startswith("Run complete. Total: vulns=0")


def test_report_id_is_deterministic_and_name_is_ascii(conn):
    s = datetime(2026, 12, 14, 18, 44, tzinfo=timezone.utc)
    e = datetime(2026, 12, 17, 20, 0, tzinfo=timezone.utc)
    a = conn._build_report(s, e, 0, 1, [m.deterministic_vuln_stix_id("CVE-2026-0001")])
    b = conn._build_report(s, e, 0, 1, [m.deterministic_vuln_stix_id("CVE-2026-0001")])
    assert a.id == b.id and a.id.startswith("report--")
    assert a.name.startswith("NVD CVEs - 2026-12-14 18:44Z to 2026-12-17 20:00Z") and a.name.isascii()


def _metric(vec, score, sev=None):
    d = {"vectorString": vec, "baseScore": score}
    if sev:
        d["baseSeverity"] = sev
    return [{"type": "Primary", "cvssData": d}]


def test_cvss_versions_go_to_their_own_fields():
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    only_v4 = m.extract_cvss_custom_properties({"metrics": {"cvssMetricV40": _metric(v4, 9.3, "CRITICAL")}})
    assert "x_opencti_cvss_vector_string" not in only_v4
    assert only_v4["x_opencti_cvss_v4_vector_string"] == v4 and only_v4["x_opencti_cvss_v4_base_score"] == 9.3
    only_v2 = m.extract_cvss_custom_properties({"metrics": {"cvssMetricV2": _metric("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5)}})
    assert "x_opencti_cvss_vector_string" not in only_v2
    assert only_v2["x_opencti_cvss_v2_vector_string"].startswith("AV:N") and only_v2["x_opencti_cvss_v2_base_score"] == 7.5
    v3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    both = m.extract_cvss_custom_properties({"metrics": {"cvssMetricV31": _metric(v3, 9.8, "CRITICAL"),
                                                         "cvssMetricV40": _metric(v4, 9.3, "CRITICAL")}})
    assert both["x_opencti_cvss_vector_string"] == v3 and both["x_opencti_cvss_base_score"] == 9.8
    assert both["x_opencti_cvss_v4_vector_string"] == v4
    assert m.extract_cvss_custom_properties({"metrics": {}}) == {}


def test_bad_v3_vector_is_left_out_not_sent():
    got = m.extract_cvss_custom_properties({"metrics": {"cvssMetricV31": _metric("garbage", 5.0, "MEDIUM")}})
    assert "x_opencti_cvss_vector_string" not in got and got["x_opencti_cvss_base_score"] == 5.0


V4_ONLY = {"cve": {"id": "CVE-2026-0002", "descriptions": [{"lang": "en", "value": "Bug 2."}],
                   "metrics": {"cvssMetricV40": _metric("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                                                        9.3, "CRITICAL")}}}


def test_refill_runs_once_sends_only_lost_cves_and_keeps_window(conn, monkeypatch):
    monkeypatch.setenv("CVE_REFILL_FROM", "2021-01-01")
    c = m.CVEReportedRunsConnector(conn.helper)
    seen = []
    c.client.fetch_cves_last_modified_paged = lambda start, end, results_per_page: (
        seen.append((start, end)) or [([ITEM, V4_ONLY], 0, 2)])
    before = conn.helper.state["last_successful_ts"]
    c.process({})
    w = conn.helper.api.work
    assert w.opened[0].startswith("NIST NVD refill 2021-01-01T00:00:00Z -> 2026-12-14T18:44:00Z")
    assert w.closed[0][1] == ("Refill Run complete. Total: vulns=%d, software=0, rels=0. Window unchanged."
                              % (len(seen) - 1))   # the last fetch is the normal run
    assert all(e <= datetime(2026, 12, 14, 18, 44, tzinfo=timezone.utc) for _s, e in seen[:-1])
    assert w.opened[1].startswith("NIST NVD 2026-12-14T18:44:00Z -> ")
    assert conn.helper.state["refill_done"] == "2021-01-01"
    assert conn.helper.state["last_successful_ts"] > before
    c.process({})
    assert not any("refill" in n for n in w.opened[2:])


def test_refill_failure_does_not_block_the_normal_run(conn, monkeypatch):
    monkeypatch.setenv("CVE_REFILL_FROM", "2021-01-01")
    c = m.CVEReportedRunsConnector(conn.helper)
    calls = {"n": 0}

    def fetch(start, end, results_per_page):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("NVD 503")
        return iter([([ITEM], 0, 1)])
    c.client.fetch_cves_last_modified_paged = fetch
    c.process({})
    w = conn.helper.api.work
    assert w.closed[0][2] is True and "Refill failed" in w.closed[0][1]
    assert w.closed[1][2] is False
    assert "refill_done" not in conn.helper.state


def test_bad_refill_date_is_ignored(conn, monkeypatch):
    monkeypatch.setenv("CVE_REFILL_FROM", "last year")
    c = m.CVEReportedRunsConnector(conn.helper)
    c.client.fetch_cves_last_modified_paged = conn.client.fetch_cves_last_modified_paged
    c.process({})
    assert len(conn.helper.api.work.opened) == 1


def test_needs_refill():
    assert m.needs_refill(V4_ONLY) and not m.needs_refill(ITEM)
    assert not m.needs_refill({"cve": {"metrics": {}}})
