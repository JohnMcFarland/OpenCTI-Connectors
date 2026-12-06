"""Offline tests for the American Immigration Council connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the REST window per post type, the 429 retry, the
promotion filter, the body cleaning, the skip reasons and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import (
    AmericanImmigrationCouncilConnector,
    _clean_body,
    _description,
    _parse_types,
    _published_iso,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.americanimmigrationcouncil.org"
PARA = "<p>" + " ".join(["The detention center held asylum seekers for months."] * 8) + "</p>"


def entry(eid, ptype="blog", age_days=1, title="Detention &amp; due process", slug=None, body=PARA):
    """Input: entry fields. Output: a REST entry dict shaped like the listing response."""
    when = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S")
    section = {"blog": "blog", "report": "fact-sheet", "posts": "press-release"}[ptype]
    return {"id": eid, "type": ptype, "date_gmt": when, "modified_gmt": when,
            "link": f"{BASE}/{section}/{slug or f'item-{eid}'}/",
            "title": {"rendered": title},
            "excerpt": {"rendered": "<p>Short excerpt &amp; more.</p>"},
            "content": {"rendered": body + "<script>track()</script>"},
            "yoast_head_json": {"description": "SEO description."}}


class FakeResp:
    def __init__(self, status, data=None, total=None):
        self.status_code, self._data = status, data
        self.headers = {"X-WP-Total": str(total)} if total is not None else {}

    def json(self):
        return self._data


@pytest.fixture
def conn(monkeypatch):
    """Input: monkeypatch. Output: a dry-run connector with sleeps removed."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    return AmericanImmigrationCouncilConnector(dry_run=True)


# ---------------------------------------------------------------- helpers

def test_helpers():
    """Input: none. Process: types, dates, description, body cleaning. Output: asserts."""
    assert _parse_types("blog, Report ,blog,bad type") == ["blog", "report"]
    assert _parse_types("") == ["blog", "report", "posts"]
    assert _published_iso({"date_gmt": "2026-12-01T16:45:20"}) == "2026-12-01T16:45:20+00:00"
    assert _published_iso({"date_gmt": "1970-01-01T00:00:00"}) is None
    assert _published_iso({}) is None
    assert _description(entry(1)) == "Short excerpt & more."
    assert _description({"excerpt": {"rendered": ""}, "yoast_head_json": {"description": "SEO."}}) == "SEO."
    html, text = _clean_body(PARA + "<script>x()</script><iframe src='v'></iframe>")
    assert "script" not in html and "iframe" not in html and text.startswith("The detention center")
    assert _clean_body("") == ("", "")


def test_promotion_rule(conn):
    """Input: a connector. Process: titles and slugs against the promo rule. Output: asserts."""
    assert conn.is_promotion(entry(1, "report", title="2026 Mid-Year Impact Snapshot"))
    assert conn.is_promotion(entry(2, "report", title="2025 End-of-Year Impact Report"))
    assert conn.is_promotion(entry(3, title="Celebrate with us", slug="annual-gala-2026"))
    assert conn.is_promotion(entry(4, title="Join us for a webinar on TPS"))
    assert not conn.is_promotion(entry(5, title="ICE Has $91 Billion Left for Mass Deportation"))
    assert not conn.is_promotion(entry(6, "report", title="Mass Deportation: Analyzing the Impact"))
    conn.promo_re = None
    assert not conn.is_promotion(entry(1, "report", title="2026 Mid-Year Impact Snapshot"))


def test_bad_promo_regex_refuses_to_start(monkeypatch):
    """Input: an invalid regex. Process: setup. Output: RuntimeError."""
    monkeypatch.setenv("AMERICAN_IMMIGRATION_COUNCIL_PROMO_EXCLUDE", "(unclosed")
    with pytest.raises(RuntimeError):
        AmericanImmigrationCouncilConnector(dry_run=True)


def test_skip_reasons_and_build_article(conn):
    """Input: a connector. Process: skip_reason and build_article. Output: asserts."""
    assert conn.skip_reason(entry(1)) is None
    assert conn.skip_reason(entry(2, title="2026 Impact Snapshot")) == "publisher promotion"
    assert conn.skip_reason(entry(3, age_days=30)).startswith("stale")
    assert conn.skip_reason(dict(entry(4), link="")) == "no url"
    a = conn.build_article(entry(7))
    assert a["url"] == f"{BASE}/blog/item-7/" and a["title"] == "Detention & due process"
    assert a["summary"] == "Short excerpt & more." and "track()" not in a["html"]
    assert a["text"].startswith("The detention center") and a["published"].endswith("+00:00")


# ---------------------------------------------------------------- REST window

def test_fetch_merges_types_oldest_first(conn, monkeypatch):
    """Input: three post types. Process: fetch_items. Output: merged, deduped, oldest first."""
    calls = []
    data = {"blog": [entry(1, age_days=2), entry(2, age_days=1)],
            "report": [entry(3, "report", age_days=3)],
            "posts": [entry(4, "posts", age_days=4), dict(entry(2, age_days=1))]}

    def fake_get(url, params=None, timeout=None):
        calls.append((url, dict(params or {})))
        return FakeResp(200, data[url.rsplit("/", 1)[-1]])

    monkeypatch.setattr(conn.session, "get", fake_get)
    items = conn.fetch_items(now=NOW)
    assert [i["id"] for i in items] == [4, 3, 1, 2]
    first = calls[0][1]
    assert first["orderby"] == "date" and first["order"] == "asc" and "after" in first
    assert "content" in first["_fields"].split(",")
    assert conn.describe_cycle(items) == "7-day window: blog 2, report 1, posts 2"


def test_fetch_retries_429_then_skips_type(conn, monkeypatch):
    """Input: one type always 429, one 429 then 200. Process: fetch_items. Output: asserts."""
    tries = {"blog": 0, "report": 0}

    def fake_get(url, params=None, timeout=None):
        ptype = url.rsplit("/", 1)[-1]
        tries[ptype] += 1
        if ptype == "report" or tries[ptype] == 1:
            return FakeResp(429)
        return FakeResp(200, [entry(1)])

    conn.post_types = ["blog", "report"]
    monkeypatch.setattr(conn.session, "get", fake_get)
    items = conn.fetch_items(now=NOW)
    assert [i["id"] for i in items] == [1]
    assert tries == {"blog": 2, "report": 3}
    assert conn.describe_cycle(items) == "7-day window: blog 1; failed: report"


def test_fetch_all_types_failing_is_none(conn, monkeypatch):
    """Input: every request fails. Process: fetch_items. Output: None."""
    monkeypatch.setattr(conn.session, "get", lambda *a, **k: FakeResp(503))
    assert conn.fetch_items(now=NOW) is None


# ---------------------------------------------------------------- end to end

def test_one_item_end_to_end(conn, monkeypatch):
    """Input: FakeHelper and three entries. Process: process(). Output: one Report written."""
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    conn.helper = FakeHelper()
    conn.author_id, conn.marking_id = "author-1", "tlp-clear"
    attach = []
    items = [entry(1), entry(2, age_days=30), entry(3, "report", title="2026 Impact Snapshot")]
    with patch.object(conn, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = conn.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = conn.helper.created[0]
    assert rep["stix_id"] == report_id(f"{BASE}/blog/item-1/")
    assert rep["name"] == "Detention & due process" and rep["description"] == "Short excerpt & more."
    assert render.call_args.args[0].startswith("<p>The detention center")
    assert attach[0][2] == "aic-item-1.pdf"
