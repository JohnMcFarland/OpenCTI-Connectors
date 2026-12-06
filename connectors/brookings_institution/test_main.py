"""Offline tests for the Brookings Institution connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the topic scope, the podcast and video filters, the ACF body, the
description, the REST window and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import main  # sets sys.path for microservices
from main import (
    BrookingsInstitutionConnector,
    _build_description,
    _extract_content,
    _in_topics,
    _is_podcast,
    _is_video,
    _parse_topic_ids,
    _published_iso,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
PARA = "<p>" + " ".join(["Washington weighed its options in the region."] * 10) + "</p>"


def listing(aid, topics=(45, 69), age_days=1, classes=("article-type-commentary",), link=None):
    """Input: id and fields. Output: a listing dict shaped like the REST _fields pass."""
    when = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S")
    return {"id": aid, "date_gmt": when, "modified_gmt": when,
            "link": link or f"https://www.brookings.edu/articles/article-{aid}/",
            "title": {"rendered": "Allies &amp; rivals"},
            "class_list": ["article", "type-article", *classes],
            "acf": {"details": {"article_parent_type": "28434"},
                    "helper_taxonomies": {"topics": list(topics), "primary_topic": "69"}}}


def full(aid, blocks=None, **kw):
    """Input: id, page_layout blocks and listing fields. Output: a full article dict."""
    art = listing(aid, **kw)
    art["acf"]["page_layout"] = blocks if blocks is not None else [
        {"acf_fc_layout": "layout_wysiwyg", "component_wysiwyg": {"content": PARA}},
        {"acf_fc_layout": "layout_image", "component_image": {"id": 5}},
        {"acf_fc_layout": "layout_wysiwyg", "component_wysiwyg": {"content": "<p>Second part.</p>"}},
        {"acf_fc_layout": "layout_authors"},
    ]
    art["yoast_head_json"] = {"description": "Ten pressing issues &amp; options."}
    return art


class FakeResp:
    def __init__(self, status, data=None, total=None):
        self.status_code, self._data = status, data
        self.headers = {"X-WP-Total": str(total)} if total is not None else {}

    def json(self):
        return self._data


# ---------------------------------------------------------------- helpers

def test_topic_scope_reads_acf_taxonomies():
    """Input: none. Process: topic ids setting and matching. Output: asserts."""
    fp = _parse_topic_ids("69")
    assert _parse_topic_ids("") == set() and _parse_topic_ids(" 69, 45 ,x") == {69, 45}
    assert _in_topics(listing(1), fp)
    assert not _in_topics(listing(2, topics=(45, 41)), fp)
    assert _in_topics({"topics": [69]}, fp)                           # older top-level shape
    assert _in_topics({"acf": {"helper_taxonomies": {"topics": ["69"]}}}, fp)
    assert not _in_topics({"acf": {"helper_taxonomies": False}}, fp)
    assert _in_topics(listing(3, topics=(45, 41)), set())             # default: all topics
    assert _in_topics({"acf": {"helper_taxonomies": False}}, set())


def test_podcast_filter():
    assert _is_podcast(listing(1, classes=("article-type-podcast",)))
    assert _is_podcast({"acf": {"details": {"article_parent_type": "Podcast"}}})
    assert not _is_podcast(listing(2))


def test_video_filter():
    """Input: none. Process: video markers. Output: asserts."""
    assert _is_video(listing(1, classes=("article-type-commentary", "article-type-video")))
    assert _is_video({"acf": {"details": {"article_parent_type": "Video"}}})
    assert not _is_video(listing(2))


def test_content_from_wysiwyg_blocks_only():
    body = _extract_content(full(1))
    assert body == PARA + "\n<p>Second part.</p>"
    assert _extract_content(full(2, blocks=[])) == ""
    assert _extract_content({"acf": False}) == ""


def test_description_and_dates():
    assert _build_description(full(1)) == "Ten pressing issues & options."
    assert _build_description({"excerpt": {"rendered": "<p>Excerpt.</p>"}}) == "Excerpt."
    assert _build_description({}) == ""
    assert _published_iso({"date_gmt": "2026-12-01T08:00:00"}) == "2026-12-01T08:00:00+00:00"
    assert _published_iso({"date_gmt": "1970-01-01T00:00:00"}) is None
    assert _published_iso({}) is None


def test_build_article():
    c = BrookingsInstitutionConnector(dry_run=True)
    a = c.build_article(full(7))
    assert a["url"] == "https://www.brookings.edu/articles/article-7/"
    assert a["title"] == "Allies & rivals" and a["html"].startswith(PARA)
    assert a["text"].startswith("Washington weighed") and a["text"].endswith("Second part.")
    assert a["summary"] == "Ten pressing issues & options."


def test_skip_reasons():
    c = BrookingsInstitutionConnector(dry_run=True)
    assert c.skip_reason(full(1)) is None
    assert c.skip_reason(full(2, blocks=[], link="https://example.org/elsewhere")) == "no ACF content"
    assert c.skip_reason(listing(3, classes=("article-type-podcast",))) == "podcast"
    assert c.skip_reason(listing(6, classes=("article-type-video",))) == "video"
    assert c.skip_reason(dict(listing(4), error="full article fetch failed")) == "full article fetch failed"
    assert c.skip_reason(full(5, age_days=30)).startswith("stale")


# ---------------------------------------------------------------- REST window

def test_fetch_all_topics_by_default(monkeypatch):
    """Input: none. Process: default scope keeps every topic; videos are not re-fetched. Output: asserts."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = BrookingsInstitutionConnector(dry_run=True)
    assert c.topic_ids == set()
    pages = {1: [listing(1, topics=(45,)), listing(2, topics=()),
                 listing(3, classes=("article-type-video",))]}

    def fake_get(url, params=None, timeout=None):
        if url.endswith("/article"):
            return FakeResp(200, pages.get(params["page"], []))
        return FakeResp(200, full(int(url.rsplit("/", 1)[-1])))

    monkeypatch.setattr(c.session, "get", fake_get)
    items = c.fetch_items(now=NOW)
    assert [i["id"] for i in items] == [1, 2, 3]
    assert "page_layout" not in items[2]["acf"]           # video: not re-fetched
    assert c.describe_cycle(items) == "3 articles in the 7-day window, 3 in scope (all topics)"


def test_fetch_filters_topic_and_refetches_full(monkeypatch):
    """Input: none. Process: a topic setting narrows the scope. Output: asserts."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = BrookingsInstitutionConnector(dry_run=True)
    c.topic_ids = {69}
    c.per_page = 2
    calls = []
    pages = {1: [listing(1), listing(2, topics=(45,))],
             2: [listing(3, classes=("article-type-podcast",)), listing(4)],
             3: []}

    def fake_get(url, params=None, timeout=None):
        calls.append((url, dict(params or {})))
        if url.endswith("/article"):
            return FakeResp(200, pages[params["page"]])
        aid = int(url.rsplit("/", 1)[-1])
        return FakeResp(500) if aid == 4 else FakeResp(200, full(aid))

    monkeypatch.setattr(c.session, "get", fake_get)
    items = c.fetch_items(now=NOW)
    assert [i["id"] for i in items] == [1, 3, 4]
    assert "page_layout" in items[0]["acf"]               # re-fetched in full
    assert "page_layout" not in items[1]["acf"]           # podcast: not re-fetched
    assert items[2]["error"] == "full article fetch failed"
    first = calls[0][1]
    assert first["orderby"] == "date" and first["order"] == "asc" and "after" in first
    assert "acf.helper_taxonomies" in first["_fields"]
    assert c.describe_cycle(items) == "4 articles in the 7-day window, 3 in scope (topics 69)"


def test_fetch_listing_failure_is_none(monkeypatch):
    c = BrookingsInstitutionConnector(dry_run=True)
    monkeypatch.setattr(c.session, "get", lambda *a, **k: FakeResp(503))
    assert c.fetch_items(now=NOW) is None


# ---------------------------------------------------------------- end to end

def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = BrookingsInstitutionConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    items = [full(1), full(2, age_days=30), listing(3, classes=("article-type-podcast",))]
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id("https://www.brookings.edu/articles/article-1/")
    assert rep["name"] == "Allies & rivals" and rep["description"] == "Ten pressing issues & options."
    assert render.call_args.args[0].startswith(PARA)
    assert attach[0][2] == "brookings-article-1.pdf"
