"""Tests for the phishunt.io connector (no network, no OpenCTI).

Input: synthetic feed entries. Process: parse, build, send to a fake helper. Output: pytest results.
"""

import json
import os
import sys
from datetime import datetime, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import main  # noqa: E402

FEED = [
    {"url": "https://bank-login.example.net/a", "company": "bank", "verdict": "high",
     "first_seen": "2026-12-01T00:00:00+00:00", "malicious_google": True},
    {"url": "https://bank-login.example.net/b", "company": "bank", "verdict": "low"},
    {"url": "https://docs.google.com/forms/x", "company": "google"},
    {"url": "http://192.0.2.7/login", "verdict": "new-word"},
    {"url": "https://bücher.example/"},
    {"url": "https://bank-login.example.net/a"}, {"url": "ftp://x.example"}, {"url": "https://[bad"},
    {"url": None}, "junk",
]
NOW = datetime(2026, 12, 11, 15, tzinfo=timezone.utc)


class FakeWork:
    """Records work calls."""

    def __init__(self):
        self.done = []

    def initiate_work(self, *_a):
        return "w"

    def to_processed(self, _id, msg, in_error=False):
        self.done.append((msg, in_error))


class FakeObservables:
    """Answers value lookups from a fixed list."""

    def __init__(self):
        self.rows, self.asked = [], []

    def list(self, filters, **_k):
        wanted = filters["filters"][0]["values"]
        self.asked += wanted
        return [r for r in self.rows if r["observable_value"] in wanted]


class FakeHelper:
    """Records sent bundles; can fail on demand."""

    def __init__(self):
        self.sent, self.fail, self.connect_id = [], False, "c"
        self.api = type("Api", (), {"work": FakeWork(), "stix_cyber_observable": FakeObservables()})()

    def send_stix2_bundle(self, text, **_k):
        if self.fail:
            raise RuntimeError("queue down")
        self.sent.append(json.loads(text))

    def log_info(self, _m):
        pass


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHUNT_STATE_FILE", str(tmp_path / "sent.json"))
    c = main.PhishuntConnector(dry_run=True)
    c.helper = FakeHelper()
    c.sites = main.parse_feed(FEED)
    monkeypatch.setattr(c, "fetch", lambda: c.sites)
    return c


def test_parse_keeps_valid_unique_entries():
    sites = main.parse_feed(FEED)
    assert [s["host"] for s in sites] == ["bank-login.example.net"] * 2 + [
        "docs.google.com", "192.0.2.7", "xn--bcher-kva.example"]
    assert [s["score"] for s in sites] == [80, 40, 50, 50, 50]
    assert "Imitated brand: bank." in sites[0]["note"] and "Google Safe Browsing" in sites[0]["note"]
    assert sites[3]["host_type"] == "ipv4-addr"


def test_not_a_list_is_an_error():
    with pytest.raises(ValueError):
        main.parse_feed({"error": "rate limited"})


def test_bundle_links_and_shared_host_left_out():
    b, = main.build_bundles(main.parse_feed(FEED), "2026-12-11", {"docs.google.com"})
    by = {}
    for o in b["objects"]:
        by.setdefault(o["type"], []).append(o)
    assert len(by["url"]) == 5 and len(by["relationship"]) == 4
    assert "docs.google.com" not in [d["value"] for d in by["domain-name"]]
    host = [d for d in by["domain-name"] if d["value"] == "bank-login.example.net"][0]
    assert host["x_opencti_score"] == 80
    ids = {o["id"] for o in b["objects"]}
    assert all(r["source_ref"] in ids and r["target_ref"] in ids for r in by["relationship"])
    report, = by["report"]
    assert report["report_types"] == ["observable-feed"]
    assert set(report["object_refs"]) == ids - {report["id"], by["identity"][0]["id"]}
    assert "indicator" not in by


def test_chunks_share_one_report_id_and_host_score():
    bundles = main.build_bundles(main.parse_feed(FEED), "2026-12-11", chunk=1)
    assert len(bundles) == 5
    assert len({o["id"] for b in bundles for o in b["objects"] if o["type"] == "report"}) == 1
    assert {o["x_opencti_score"] for b in bundles for o in b["objects"]
            if o.get("value") == "bank-login.example.net"} == {80}


def test_standard_sco_id():
    assert main.sco_id("url", "https://a.example/") == main.sco_id("url", "https://a.example/")
    assert main.sco_id("url", "x")[:5] == "url--"


def test_sends_once_per_day_then_again_next_day(conn):
    assert conn.process(NOW) == 5
    assert conn.process(NOW) == 0
    conn.sites = conn.sites + [{**conn.sites[0], "url": "https://new.example.org", "host": "new.example.org"}]
    assert conn.process(NOW) == 1
    assert conn.process(NOW.replace(day=12)) == 6


def test_failed_send_is_retried(conn):
    conn.helper.fail = True
    with pytest.raises(RuntimeError):
        conn.process(NOW)
    assert conn.helper.api.work.done[-1][1] is True
    conn.helper.fail = False
    assert conn.process(NOW) == 5


def test_cap_holds_across_polls(conn):
    conn.max_sites = 2
    assert conn.process(NOW) == 2
    assert conn.process(NOW) == 0


def test_blank_shared_hosts_uses_the_built_in_list(conn):
    assert "docs.google.com" in conn.shared_hosts


def test_other_sources_observables_are_not_lowered_or_taken_over(conn):
    conn.helper.api.stix_cyber_observable.rows = [
        {"observable_value": "192.0.2.7", "x_opencti_score": 80, "createdBy": None},
        {"observable_value": "bank-login.example.net", "x_opencti_score": 40, "createdBy": {"name": "Other"}},
        {"observable_value": "docs.google.com", "x_opencti_score": 95, "createdBy": {"name": main.NAME}}]
    conn.process(NOW)
    objs = {o.get("value"): o for b in conn.helper.sent for o in b["objects"]}
    assert objs["192.0.2.7"]["x_opencti_score"] == 80
    assert objs["bank-login.example.net"]["x_opencti_score"] == 80
    for value in ("192.0.2.7", "bank-login.example.net"):
        assert "created_by_ref" not in objs[value] and "x_opencti_description" not in objs[value]
    assert objs["http://192.0.2.7/login"]["created_by_ref"]
    assert "https://bank-login.example.net/b" in conn.helper.api.stix_cyber_observable.asked


def test_lookup_failure_sends_nothing(conn, monkeypatch):
    def boom(**_k):
        raise RuntimeError("api down")
    monkeypatch.setattr(conn.helper.api.stix_cyber_observable, "list", boom)
    with pytest.raises(RuntimeError):
        conn.process(NOW)
    assert conn.helper.sent == []
    assert conn.load_sent("2026-12-11") == set()
