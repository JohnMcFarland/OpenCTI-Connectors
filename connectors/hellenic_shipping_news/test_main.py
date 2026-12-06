"""Offline tests for the Hellenic Shipping News connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the REST window, the title exclusion, the description and
one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import (
    HellenicShippingNewsConnector,
    _build_description,
    _original_source,
    _published_iso,
    _strip_urls,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import MAX_DESCRIPTION_CHARS, report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BODY = "<p>" + " ".join(["Tanker rates rose on the Gulf route."] * 12) + "</p><p>Source: Platts</p>"


def post(pid, title="Tanker rates rise", body=BODY, age_days=1, excerpt="<p>Rates rose. See https://x.example/y</p>"):
    """Input: id and fields. Output: a REST post dict shaped like the WordPress API."""
    when = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S")
    return {"id": pid, "date_gmt": when, "modified_gmt": when,
            "link": f"https://www.hellenicshippingnews.com/post-{pid}/",
            "title": {"rendered": title}, "excerpt": {"rendered": excerpt},
            "content": {"rendered": body}, "categories": [103]}


class FakeResp:
    def __init__(self, status, data=None, total=None):
        self.status_code, self._data = status, data
        self.headers = {"X-WP-Total": str(total)} if total is not None else {}

    def json(self):
        return self._data


# ---------------------------------------------------------------- helpers

def test_strip_urls_and_description():
    assert _strip_urls("See https://a.b/c and www.d.e/f now") == "See and now"
    assert _build_description("Rates rose. See https://x.example/y", "Platts") == "Original source: Platts. Rates rose. See"
    assert _build_description("x" * 5000, None) == "x" * MAX_DESCRIPTION_CHARS


def test_original_source():
    assert _original_source("... body text. Source: Platts") == "Platts"
    assert _original_source("... body text. Source: Reuters.") == "Reuters"
    assert _original_source("Source: Platts appears early, then more text follows here.") is None
    assert _original_source("") is None
    assert _original_source("text. Source: By Tuhin Roy, ENGINE, https://www.engine.online/news/") == "By Tuhin Roy, ENGINE"
    assert _original_source("text. Source: Tradeviews ( https://tradeviews.net/a-b/ )") == "Tradeviews"
    assert _original_source("text. Source: Maritime Pilots Association (IMPA)") == "Maritime Pilots Association (IMPA)"


def test_published_iso_placeholder_is_none():
    assert _published_iso({"date_gmt": "-0001-11-30T00:00:00", "modified_gmt": ""}) is None
    assert _published_iso({"date_gmt": "2026-12-01T08:00:00"}) == "2026-12-01T08:00:00+00:00"


# ---------------------------------------------------------------- REST window

def test_fetch_reads_the_window_oldest_first_across_pages(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = HellenicShippingNewsConnector(dry_run=True)
    c.per_page = 2
    calls = []

    def fake_get(url, params=None, timeout=None):
        calls.append(dict(params))
        return FakeResp(200, {1: [post(1), post(2)], 2: [post(3)]}[params["page"]])

    c.session.get = fake_get
    now = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)
    items = c.fetch_items(now=now)
    assert [p["id"] for p in items] == [1, 2, 3]
    assert [p["page"] for p in calls] == [1, 2]
    assert calls[0]["after"] == "2026-11-28T12:00:00" and calls[0]["order"] == "asc"
    assert calls[0]["orderby"] == "date"


def test_fetch_failure_first_page_is_none_later_page_keeps_read(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = HellenicShippingNewsConnector(dry_run=True)
    c.per_page = 1
    c.session.get = lambda url, params=None, timeout=None: FakeResp(503)
    assert c.fetch_items() is None
    c.session.get = lambda url, params=None, timeout=None: (
        FakeResp(200, [post(1)]) if params["page"] == 1 else FakeResp(503))
    assert [p["id"] for p in c.fetch_items()] == [1]


def test_past_last_page_400_is_empty(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = HellenicShippingNewsConnector(dry_run=True)
    c.per_page = 1
    c.session.get = lambda url, params=None, timeout=None: (
        FakeResp(200, [post(1)]) if params["page"] == 1 else FakeResp(400))
    assert [p["id"] for p in c.fetch_items()] == [1]


# ---------------------------------------------------------------- one run

@pytest.fixture
def conn(monkeypatch):
    from microservices.test_report_connector import FakeHelper, FakeQueue
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = HellenicShippingNewsConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    c.queue = FakeQueue()
    return c


def test_run_writes_new_post_skips_excluded_and_stale(conn):
    attach = []
    items = [post(1), post(2, title="Baltic Dry Index rises"), post(3, age_days=30)]
    with patch.object(conn, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = conn.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = conn.helper.created[0]
    assert rep["stix_id"] == report_id("https://www.hellenicshippingnews.com/post-1/")
    assert rep["description"] == "Original source: Platts. Rates rose. See"
    assert rep["report_types"] == ["open-source-reporting"] and rep["update"] is False
    assert render.call_args.args[0] == BODY
    assert attach[0][2] == "hellenic-post-1.pdf" and attach[0][4] == "tlp-clear"
    assert conn.queue.added == [rep["stix_id"]]


def test_bad_title_regex_refuses_to_start(monkeypatch):
    monkeypatch.setenv("HSN_TITLE_EXCLUDE", "([unclosed")
    with pytest.raises(RuntimeError):
        HellenicShippingNewsConnector(dry_run=True)
