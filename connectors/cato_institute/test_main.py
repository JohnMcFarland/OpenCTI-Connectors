"""Offline tests for the Cato Institute connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover feed parsing, the immigration scope, the promotion rule, the
challenge-page check, build_article, the skip reasons and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import (
    DEFAULT_PROMO_EXCLUDE,
    DEFAULT_SCOPE_REGEX,
    CatoInstituteConnector,
    _compile,
    in_scope,
    is_challenge,
    is_promotion,
    parse_feed,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
PARA = "<p>" + " ".join(["Congress weighed new rules for legal entry and work permits."] * 8) + "</p>"
IMMIG_BODY = "<p>" + " ".join(["Immigration reform matters for immigrants."] * 6) + "</p>"


def rss_item(slug, title, summary, body, age_days=1, author="A. Writer"):
    """Input: item fields. Output: one RSS <item> as text."""
    when = format_datetime(NOW - timedelta(days=age_days))
    return (f"<item><title>{title}</title>"
            f"<link>https://www.cato.org/blog/{slug}?utm_source=rss</link>"
            f"<description>{summary}</description><pubDate>{when}</pubDate>"
            f"<content:encoded><![CDATA[{body}]]></content:encoded>"
            f"<dc:creator>{author}</dc:creator></item>")


def rss(*items):
    """Input: <item> strings. Output: an RSS 2.0 document as bytes."""
    return ('<?xml version="1.0" encoding="utf-8"?><rss version="2.0" '
            'xmlns:content="http://purl.org/rss/1.0/modules/content/" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/"><channel><title>t</title>'
            + "".join(items) + "</channel></rss>").encode("utf-8")


class FakeResp:
    """Input: status, body and content type. Output: a requests-like response."""

    def __init__(self, status, content=b"", ctype="application/rss+xml"):
        self.status_code, self.content = status, content
        self.text = content.decode("utf-8", "replace")
        self.headers = {"Content-Type": ctype}


FEED = rss(
    rss_item("legal-immigration-needs-reform", "Legal Immigration Needs Reform", "A simpler system.", IMMIG_BODY),
    rss_item("tariffs-and-homes", "Tariffs Reach Every Part of a Home", "Lumber and HVAC.", PARA),
    rss_item("labor-market", "Jobs and the Labor Market", "Wages.", IMMIG_BODY, age_days=2),
    rss_item("latest-episode", "Immigrant Pay - Latest Episode of the Show", "Listen.",
             "<p>immigration</p>"),
    rss_item("old-immigration", "Immigration History", "Old piece.", IMMIG_BODY, age_days=30),
)


def test_parse_feed():
    """Input: none. Process: parse a feed. Output: asserts."""
    items = parse_feed(FEED, "https://www.cato.org/rss/blog")
    assert len(items) == 5
    first = items[0]
    assert first["url"] == "https://www.cato.org/blog/legal-immigration-needs-reform"   # query dropped
    assert first["title"] == "Legal Immigration Needs Reform"
    assert first["summary"] == "A simpler system."
    assert first["html"] == IMMIG_BODY and first["author"] == "A. Writer"
    assert first["published"] and first["feed"].endswith("/rss/blog")


def test_scope_filter():
    """Input: none. Process: title, summary and body-count scope. Output: asserts."""
    rx = _compile(DEFAULT_SCOPE_REGEX, "x")
    assert in_scope({"title": "Deportation flights rise", "summary": "", "html": ""}, rx, 5)
    assert in_scope({"title": "Labor", "summary": "Asylum seekers wait.", "html": ""}, rx, 5)
    assert in_scope({"title": "Jobs", "summary": "Wages.", "html": IMMIG_BODY}, rx, 5)
    assert not in_scope({"title": "Tariffs", "summary": "Lumber.", "html": PARA}, rx, 5)
    assert not in_scope({"title": "Tariffs", "summary": "", "html": "<p>one border mention</p>"}, rx, 5)
    assert in_scope({"title": "Tariffs", "summary": "", "html": ""}, None, 5)       # scope off
    assert _compile("off", "x") is None and _compile("", "x") is None
    with pytest.raises(RuntimeError):
        _compile("(", "CATO_INSTITUTE_SCOPE_REGEX")


def test_promo_filter():
    """Input: none. Process: promotion regex on title and path. Output: asserts."""
    rx = _compile(DEFAULT_PROMO_EXCLUDE, "x")
    assert is_promotion({"title": "Erik on Pay - Latest Episode of the Show", "url": ""}, rx)
    assert is_promotion({"title": "Immigration forum", "url": "https://www.cato.org/events/immigration"}, rx)
    assert is_promotion({"title": "Summer internships open", "url": ""}, rx)
    assert not is_promotion({"title": "Legal Immigration Needs Reform",
                             "url": "https://www.cato.org/blog/legal-immigration"}, rx)
    assert not is_promotion({"title": "Latest Episode", "url": ""}, None)


def test_challenge_page_detected():
    """Input: none. Process: XML feed vs bot-protection HTML. Output: asserts."""
    assert not is_challenge(FakeResp(200, FEED))
    page = b"<html><iframe>Request unsuccessful. Incapsula incident ID: 1</iframe></html>"
    assert is_challenge(FakeResp(200, page, "text/html"))


def test_fetch_items_scope_and_dedup(monkeypatch):
    """Input: none. Process: two feeds, one duplicate, one challenge. Output: asserts."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = CatoInstituteConnector(dry_run=True)
    c.feed_urls = ["https://www.cato.org/rss/blog", "https://www.cato.org/rss/recent-opeds"]
    feeds = {c.feed_urls[0]: FakeResp(200, FEED), c.feed_urls[1]: FakeResp(200, FEED)}
    monkeypatch.setattr(c.session, "get", lambda url, timeout=None: feeds[url])
    items = c.fetch_items()
    assert [i["url"].rsplit("/", 1)[-1] for i in items] == [
        "legal-immigration-needs-reform", "labor-market", "latest-episode", "old-immigration"]
    assert c.describe_cycle(items) == "2/2 feeds read, 5 distinct items, 4 in immigration scope"
    blocked = FakeResp(200, b"<html>_Incapsula_Resource</html>", "text/html")
    monkeypatch.setattr(c.session, "get", lambda url, timeout=None: blocked)
    assert c.fetch_items() is None


def test_build_article():
    """Input: none. Process: build from a parsed item. Output: asserts."""
    c = CatoInstituteConnector(dry_run=True)
    a = c.build_article(parse_feed(FEED, "f")[0])
    assert a["url"] == "https://www.cato.org/blog/legal-immigration-needs-reform"
    assert a["title"] == "Legal Immigration Needs Reform" and a["html"] == IMMIG_BODY
    assert a["text"].startswith("Immigration reform matters") and len(a["text"]) >= 200
    assert a["summary"] == "A simpler system." and a["byline"] == {"author": "A. Writer"}


def test_skip_reasons():
    """Input: none. Process: promotion, stale, no URL, fresh. Output: asserts."""
    c = CatoInstituteConnector(dry_run=True)
    items = parse_feed(FEED, "f")
    assert c.skip_reason(items[0]) is None
    assert c.skip_reason(items[3]) == "publisher promotion"
    assert c.skip_reason(items[4]).startswith("stale")
    assert c.skip_reason(dict(items[0], url="")) == "no url"


def test_one_item_end_to_end(monkeypatch):
    """Input: none. Process: process() with a fake helper. Output: asserts."""
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = CatoInstituteConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    items = [i for i in parse_feed(FEED, "f") if in_scope(i, c.scope_re, c.min_body_hits)]
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 2 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id("https://www.cato.org/blog/legal-immigration-needs-reform")
    assert rep["name"] == "Legal Immigration Needs Reform"
    assert render.call_args_list[0].args[0] == IMMIG_BODY
    assert attach[0][2] == "cato-legal-immigration-needs-reform.pdf"
