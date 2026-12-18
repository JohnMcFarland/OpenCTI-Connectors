"""Offline tests for the Heritage Foundation connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover feed parsing, the topic and title scope, the promotion rule,
build_article, the skip reasons and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from html import escape
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import (
    DEFAULT_PROMO_EXCLUDE,
    DEFAULT_TITLE_SCOPE,
    HeritageFoundationConnector,
    _compile,
    _parse_topics,
    in_scope,
    is_promotion,
    parse_feed,
    topic_of,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BODY = ("<p>The border crisis strained local police and courts.</p>"
        "<p>" + " ".join(["Federal enforcement data show a sharp change this year."] * 6) + "</p>")
BASE = "https://www.heritage.org"


def rss_item(path, title, body=BODY, age_days=1, author="A. Analyst"):
    """Input: item fields. Output: one RSS <item> with the body as escaped description."""
    when = format_datetime(NOW - timedelta(days=age_days))
    return (f"<item><title>{title}</title><link>{BASE}{path}</link>"
            f"<description>{escape(body)}</description><pubDate>{when}</pubDate>"
            f"<dc:creator>{author}</dc:creator></item>")


def rss(*items):
    """Input: <item> strings. Output: an RSS 2.0 document as bytes."""
    return ('<?xml version="1.0" encoding="utf-8"?><rss version="2.0" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/"><channel><title>t</title>'
            + "".join(items) + "</channel></rss>").encode("utf-8")


class FakeResp:
    """Input: status, body and content type. Output: a requests-like response."""

    def __init__(self, status, content=b"", ctype="application/rss+xml; charset=utf-8"):
        self.status_code, self.content = status, content
        self.headers = {"Content-Type": ctype}


FEED = rss(
    rss_item("/border-security/commentary/inside-the-visa-scam", "Inside the Visa Scam"),
    rss_item("/energy/commentary/the-energy-anchor", "The Energy Anchor"),
    rss_item("/progressivism/commentary/congressional-immigrants", "The Common Thread Among Immigrants"),
    rss_item("/immigration/event/border-forum", "Border Forum"),
    rss_item("/immigration/report/old-report", "An Old Report", age_days=30),
)


def test_parse_feed_and_topic():
    """Input: none. Process: parse a feed. Output: asserts."""
    items = parse_feed(FEED)
    assert len(items) == 5
    first = items[0]
    assert first["url"] == BASE + "/border-security/commentary/inside-the-visa-scam"
    assert first["topic"] == "border-security" and first["title"] == "Inside the Visa Scam"
    assert first["html"] == BODY
    assert first["summary"] == "The border crisis strained local police and courts."
    assert first["author"] == "A. Analyst" and first["published"]
    assert topic_of(BASE + "/immigration/report/x") == "immigration" and topic_of("") == ""


def test_scope_filter():
    """Input: none. Process: topic and title scope. Output: asserts."""
    topics = _parse_topics("immigration, Border-Security")
    rx = _compile(DEFAULT_TITLE_SCOPE, "x")
    assert topics == {"immigration", "border-security"}
    assert in_scope({"topic": "border-security", "title": "Anything"}, topics, rx)
    assert in_scope({"topic": "progressivism", "title": "Immigrants in Congress"}, topics, rx)
    assert not in_scope({"topic": "energy", "title": "The Energy Anchor"}, topics, rx)
    assert not in_scope({"topic": "progressivism", "title": "Immigrants"}, topics, None)
    assert in_scope({"topic": "energy", "title": "x"}, set(), None)            # both rules off
    assert _parse_topics("off") == set()
    with pytest.raises(RuntimeError):
        _compile("[", "HERITAGE_FOUNDATION_TITLE_SCOPE")


def test_promo_filter():
    """Input: none. Process: promotion regex on title and path. Output: asserts."""
    rx = _compile(DEFAULT_PROMO_EXCLUDE, "x")
    assert is_promotion({"title": "Border Forum", "url": BASE + "/immigration/event/border-forum"}, rx)
    assert is_promotion({"title": "x", "url": BASE + "/immigration/video/clip"}, rx)
    assert is_promotion({"title": "Donate to the cause", "url": ""}, rx)
    assert not is_promotion({"title": "Inside the Visa Scam",
                             "url": BASE + "/border-security/commentary/inside"}, rx)
    assert not is_promotion({"title": "Donate", "url": ""}, None)


def test_fetch_items_keeps_scope(monkeypatch):
    """Input: none. Process: fetch with a fake feed; then a non-feed body. Output: asserts."""
    c = HeritageFoundationConnector(dry_run=True)
    monkeypatch.setattr(c.session, "get", lambda url, timeout=None: FakeResp(200, FEED))
    items = c.fetch_items()
    assert [i["url"].rsplit("/", 1)[-1] for i in items] == [
        "inside-the-visa-scam", "congressional-immigrants", "border-forum", "old-report"]
    assert c.describe_cycle(items) == ("5 feed items, 4 in scope "
                                       "(topics border-security,immigration; title rule on)")
    monkeypatch.setattr(c.session, "get", lambda url, timeout=None: FakeResp(403, b"no", "text/html"))
    assert c.fetch_items() is None
    monkeypatch.setattr(c.session, "get", lambda url, timeout=None: FakeResp(200, b"<html/>", "text/html"))
    assert c.fetch_items() is None


def test_build_article():
    """Input: none. Process: build from a parsed item. Output: asserts."""
    c = HeritageFoundationConnector(dry_run=True)
    a = c.build_article(parse_feed(FEED)[0])
    assert a["url"] == BASE + "/border-security/commentary/inside-the-visa-scam"
    assert a["html"] == BODY and len(a["text"]) >= 200
    assert a["summary"] == "The border crisis strained local police and courts."
    assert a["byline"] == {"author": "A. Analyst"}


def test_skip_reasons():
    """Input: none. Process: promotion, stale, no URL, fresh. Output: asserts."""
    c = HeritageFoundationConnector(dry_run=True)
    items = parse_feed(FEED)
    assert c.skip_reason(items[0]) is None
    assert c.skip_reason(items[3]) == "publisher promotion"
    assert c.skip_reason(items[4]).startswith("stale")
    assert c.skip_reason(dict(items[0], url="")) == "no url"


def test_one_item_end_to_end(monkeypatch):
    """Input: none. Process: process() with a fake helper. Output: asserts."""
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = HeritageFoundationConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    monkeypatch.setattr(c.session, "get", lambda url, timeout=None: FakeResp(200, FEED))
    items = c.fetch_items()
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 2 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id(BASE + "/border-security/commentary/inside-the-visa-scam")
    assert rep["name"] == "Inside the Visa Scam"
    assert render.call_args_list[0].args[0] == BODY
    assert attach[0][2] == "heritage-inside-the-visa-scam.pdf"
