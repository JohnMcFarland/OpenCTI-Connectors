"""Offline tests for the Pew Research Center connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the topic sub-tree, the REST window, the report-chapter and
promotion filters, the 403/429 retry, the skip reasons and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import (
    PewResearchCenterConnector,
    _clean_body,
    _parse_types,
    in_topic,
    report_pdf_url,
    topic_tree,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.pewresearch.org"
PARA = "<p>" + " ".join(["Most adults say they have heard of raids in their area."] * 8) + "</p>"

CATEGORIES = [
    {"id": 27, "slug": "immigration-migration", "parent": 0},
    {"id": 130, "slug": "immigration-issues", "parent": 27},
    {"id": 379, "slug": "unauthorized-immigration", "parent": 130},
    {"id": 385, "slug": "immigration-enforcement", "parent": 379},
    {"id": 25, "slug": "politics-policy", "parent": 0},
    {"id": 417, "slug": "partisanship-issues", "parent": 25},
    {"id": 900, "slug": "loop-a", "parent": 901},
    {"id": 901, "slug": "loop-b", "parent": 900},
]


def listing(eid, cats=(385,), age_days=1, ptype="short-read", parent=0, title="Latinos &amp; ICE activity"):
    """Input: entry fields. Output: a listing dict shaped like the REST _fields pass."""
    when = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S")
    section = "short-reads" if ptype == "short-read" else "politics"
    return {"id": eid, "type": ptype, "date_gmt": when, "modified_gmt": when,
            "link": f"{BASE}/{section}/2026/11/23/item-{eid}/",
            "title": {"rendered": title}, "categories": list(cats), "post_parent": parent}


def full(eid, **kw):
    """Input: id and listing fields. Output: a full entry dict."""
    e = listing(eid, **kw)
    e["content"] = {"rendered": PARA + "<script>chart()</script><figure>Chart title</figure>"}
    e["excerpt"] = {"rendered": "<p>Nearly three-quarters &amp; rising.</p>"}
    e["report_materials"] = [{"type": "topline", "url": f"{BASE}/topline.pdf"},
                             {"type": "report", "url": f"{BASE}/report.pdf"}]
    return e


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
    return PewResearchCenterConnector(dry_run=True)


# ---------------------------------------------------------------- helpers

def test_topic_tree_and_scope():
    """Input: none. Process: sub-tree resolution and matching. Output: asserts."""
    tree = topic_tree(CATEGORIES, "immigration-migration")
    assert tree == {27, 130, 379, 385}
    assert topic_tree(CATEGORIES, "missing") == set()
    assert in_topic(listing(1, cats=(80, 385)), tree)
    assert not in_topic(listing(2, cats=(417, 25)), tree)
    assert not in_topic({"categories": None}, tree)


def test_helpers():
    """Input: none. Process: types, body cleaning, report PDF. Output: asserts."""
    assert _parse_types("posts, short-read,posts") == ["posts", "short-read"]
    assert _parse_types("") == ["posts", "short-read", "fact-sheet", "feature", "decoded"]
    html, text = _clean_body(PARA + "<script>x()</script>")
    assert "script" not in html and text.startswith("Most adults")
    assert report_pdf_url(full(1)) == f"{BASE}/report.pdf"
    assert report_pdf_url(listing(1)) is None


def test_promotion_rule(conn):
    """Input: a connector. Process: titles against the promo rule. Output: asserts."""
    assert conn.is_promotion(listing(1, title="Join us for a livestream on immigration data"))
    assert conn.is_promotion(listing(2, title="Quiz: How much do you know about immigration?"))
    assert not conn.is_promotion(listing(3, title="Refugee admissions are dropping sharply"))
    conn.promo_re = None
    assert not conn.is_promotion(listing(2, title="Quiz: How much do you know about immigration?"))


def test_bad_promo_regex_refuses_to_start(monkeypatch):
    """Input: an invalid regex. Process: setup. Output: RuntimeError."""
    monkeypatch.setenv("PEW_RESEARCH_CENTER_PROMO_EXCLUDE", "(unclosed")
    with pytest.raises(RuntimeError):
        PewResearchCenterConnector(dry_run=True)


def test_skip_reasons_and_build_article(conn):
    """Input: a connector. Process: skip_reason and build_article. Output: asserts."""
    assert conn.skip_reason(full(1)) is None
    assert conn.skip_reason(listing(2, parent=1)) == "report chapter"
    assert conn.skip_reason(listing(3, title="Pew webinar on migration")) == "publisher promotion"
    assert conn.skip_reason(dict(listing(4), error="full entry fetch failed")) == "full entry fetch failed"
    assert conn.skip_reason(full(5, age_days=30)).startswith("stale")
    a = conn.build_article(full(7))
    assert a["title"] == "Latinos & ICE activity" and a["summary"] == "Nearly three-quarters & rising."
    assert "chart()" not in a["html"] and a["text"].startswith("Most adults")
    assert a["extra_refs"] == [("Pew Research Center", f"{BASE}/report.pdf", "Report PDF on pewresearch.org")]


# ---------------------------------------------------------------- REST window

def fake_api(listings, fail=(), throttle_once=()):
    """Input: {type: [entries]}, types that fail, types throttled once. Output: get() and calls."""
    calls, throttled = [], set()

    def get(url, params=None, timeout=None):
        calls.append((url, dict(params or {})))
        path = url.split("/wp/v2/", 1)[1]
        if path == "categories":
            return FakeResp(200, CATEGORIES)
        if "/" in path:
            ptype, eid = path.rsplit("/", 1)
            if eid == "13":
                return FakeResp(500)
            return FakeResp(200, full(int(eid), ptype="short-read" if ptype == "short-read" else "post"))
        if path in fail:
            return FakeResp(503)
        if path in throttle_once and path not in throttled:
            throttled.add(path)
            return FakeResp(403)
        return FakeResp(200, listings.get(path, []))

    return get, calls


def test_fetch_keeps_topic_and_refetches_top_level(conn, monkeypatch):
    """Input: fake API. Process: fetch_items. Output: in-topic entries; chapters not re-fetched."""
    listings = {"posts": [listing(10, ptype="post", age_days=3), listing(11, ptype="post", parent=10),
                          listing(12, ptype="post", cats=(417,))],
                "short-read": [listing(13, age_days=2), listing(14, age_days=1),
                               listing(15, title="Quiz: test yourself")]}
    get, calls = fake_api(listings, throttle_once=("short-read",))
    monkeypatch.setattr(conn.session, "get", get)
    items = conn.fetch_items(now=NOW)
    assert [i["id"] for i in items] == [10, 13, 11, 14, 15]          # oldest first
    by_id = {i["id"]: i for i in items}
    assert "content" in by_id[10] and "content" not in by_id[11]      # chapter: not re-fetched
    assert by_id[13]["error"] == "full entry fetch failed"
    assert "content" not in by_id[15]                                   # promotion: not re-fetched
    assert 12 not in by_id                                              # out of topic
    fetched = [u for u, _p in calls if u.rsplit("/", 1)[-1].isdigit()]
    assert fetched == [f"{BASE}/wp-json/wp/v2/posts/10", f"{BASE}/wp-json/wp/v2/short-read/13",
                       f"{BASE}/wp-json/wp/v2/short-read/14"]
    first = next(p for u, p in calls if u.endswith("/posts"))
    assert first["orderby"] == "date" and first["order"] == "asc" and "after" in first
    assert conn.describe_cycle(items) == "6 entries in the 7-day window, 5 in topic 'immigration-migration' (4 categories)"


def test_fetch_failures(conn, monkeypatch):
    """Input: failing listings or categories. Process: fetch_items. Output: None or partial."""
    get, _calls = fake_api({}, fail=("posts",))
    monkeypatch.setattr(conn.session, "get", get)
    assert conn.fetch_items(now=NOW) is None                            # first type failed
    get, _calls = fake_api({"posts": [listing(10, ptype="post")]}, fail=("short-read",))
    monkeypatch.setattr(conn.session, "get", get)
    assert [i["id"] for i in conn.fetch_items(now=NOW)] == [10]         # later type failed
    monkeypatch.setattr(conn.session, "get", lambda *a, **k: FakeResp(503))
    assert conn.fetch_topic() == {27, 130, 379, 385}                    # cached tree reused
    conn.topic_cache = None
    assert conn.fetch_items(now=NOW) is None


# ---------------------------------------------------------------- end to end

def test_one_item_end_to_end(conn, monkeypatch):
    """Input: FakeHelper and three entries. Process: process(). Output: one Report written."""
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    conn.helper = FakeHelper()
    conn.author_id, conn.marking_id = "author-1", "tlp-clear"
    attach = []
    items = [full(1), listing(2, parent=1), full(3, age_days=30)]
    with patch.object(conn, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = conn.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = conn.helper.created[0]
    assert rep["stix_id"] == report_id(f"{BASE}/short-reads/2026/11/23/item-1/")
    assert rep["name"] == "Latinos & ICE activity"
    assert len(rep["externalReferences"]) == 2
    assert render.call_args.args[0].startswith("<p>Most adults")
    assert attach[0][2] == "pew-item-1.pdf"
