"""Offline tests for the City Journal connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover feed parsing, the topic scope, the promotion rule, body
extraction, build_article, the skip reasons and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import (
    DEFAULT_PROMO_EXCLUDE,
    DEFAULT_SCOPE_REGEX,
    CityJournalConnector,
    _compile,
    extract_body,
    in_scope,
    is_promotion,
    parse_feed,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.city-journal.org"
PARA = " ".join(["Three teenagers were charged after the attack on the train platform."] * 5)
PAGE = (
    "<html><head><script>var x=1;</script></head><body><nav>Menu</nav>"
    '<div class="m_gutenberg standard" id="article-content">'
    f"<p>{PARA}</p>"
    '<div class="wp-block-spacer"><div class="u_sticky-content">Sign up for our free newsletter today.'
    "<form><input name='email'/></form></div></div>"
    "<p>Second paragraph.</p>"
    '<div class="m_article-byline">The writer is a senior fellow.</div>'
    "</div><footer>Footer</footer></body></html>"
)


def rss_item(slug, title, cats, age_days=1, author="A. Writer"):
    """Input: item fields. Output: one RSS <item> as text."""
    when = format_datetime(NOW - timedelta(days=age_days))
    cat_xml = "".join(f"<category>{c}</category>" for c in cats)
    return (f"<item><title><![CDATA[{title}]]></title><description><![CDATA[Summary of {slug}.]]></description>"
            f"<link>{BASE}/article/{slug}</link><pubDate>{when}</pubDate>{cat_xml}"
            f"<dc:creator>{author}</dc:creator></item>")


def rss(*items):
    """Input: <item> strings. Output: an RSS 2.0 document as bytes."""
    return ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/"><channel><title>t</title>'
            + "".join(items) + "</channel></rss>").encode("utf-8")


class FakeResp:
    """Input: status, body and content type. Output: a requests-like response."""

    def __init__(self, status, content=b"", ctype="application/rss+xml; charset=utf-8"):
        self.status_code, self.content = status, content
        self.text = content.decode("utf-8", "replace")
        self.headers = {"Content-Type": ctype}


FEED = rss(
    rss_item("subway-violence", "Subway Violence Scourge", ["Public Safety", "New York"]),
    rss_item("red-tape", "Red Tape Makes Government Dysfunctional", ["Politics and Law"]),
    rss_item("border-towns", "What the Border Towns Know", ["Politics and Law"]),
    rss_item("daily-newsletter-dec-4", "The Safety Advisor", ["Public Safety", "CJ Daily Newsletter"]),
    rss_item("old-crime", "An Old Crime Story", ["Public Safety"], age_days=30),
    rss_item("broken-page", "Policing After Bail Reform", ["Public Safety"]),
)


def test_parse_feed():
    """Input: none. Process: parse a feed. Output: asserts."""
    items = parse_feed(FEED)
    assert len(items) == 6
    first = items[0]
    assert first["url"] == BASE + "/article/subway-violence"
    assert first["title"] == "Subway Violence Scourge" and first["summary"] == "Summary of subway-violence."
    assert first["categories"] == ["Public Safety", "New York"]
    assert first["author"] == "A. Writer" and first["published"]


def test_scope_filter():
    """Input: none. Process: category and title scope. Output: asserts."""
    rx = _compile(DEFAULT_SCOPE_REGEX, "x")
    assert in_scope({"title": "x", "categories": ["Public Safety"]}, rx)
    assert in_scope({"title": "Immigration Court Backlog", "categories": ["Politics and Law"]}, rx)
    assert not in_scope({"title": "Red Tape", "categories": ["Politics and Law", "Education"]}, rx)
    assert in_scope({"title": "Red Tape", "categories": []}, None)
    with pytest.raises(RuntimeError):
        _compile("(", "CITY_JOURNAL_SCOPE_REGEX")


def test_promo_filter():
    """Input: none. Process: promotion regex on title, path, categories. Output: asserts."""
    rx = _compile(DEFAULT_PROMO_EXCLUDE, "x")
    assert is_promotion({"title": "x", "url": "", "categories": ["CJ Daily Newsletter"]}, rx)
    assert is_promotion({"title": "x", "url": BASE + "/multimedia/clip", "categories": []}, rx)
    assert is_promotion({"title": "New Podcast on Crime", "url": "", "categories": []}, rx)
    assert not is_promotion({"title": "Subway Violence", "url": BASE + "/article/s",
                             "categories": ["Public Safety"]}, rx)
    assert not is_promotion({"title": "Podcast", "url": "", "categories": []}, None)


def test_extract_body_strips_signup_and_bio():
    """Input: none. Process: body container cleanup. Output: asserts."""
    body, text = extract_body(PAGE)
    assert text.startswith("Three teenagers") and text.endswith("Second paragraph.")
    assert "newsletter" not in text.lower() and "senior fellow" not in text
    assert "<form" not in body and "Menu" not in text and "Footer" not in text
    assert extract_body("<html><body><p>no container</p></body></html>") == ("", "")


def fake_get(url, timeout=None):
    """Input: a URL. Output: the feed, an article page, or a 404 for the broken page."""
    if url.endswith("/rss.xml"):
        return FakeResp(200, FEED)
    if url.endswith("/broken-page"):
        return FakeResp(404, b"gone", "text/html")
    return FakeResp(200, PAGE.encode("utf-8"), "text/html")


def test_fetch_items_loads_only_fresh_non_promo(monkeypatch):
    """Input: none. Process: fetch with fakes. Output: asserts."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = CityJournalConnector(dry_run=True)
    calls = []
    monkeypatch.setattr(c.session, "get", lambda url, timeout=None: calls.append(url) or fake_get(url))
    items = c.fetch_items()
    assert [i["url"].rsplit("/", 1)[-1] for i in items] == [
        "subway-violence", "border-towns", "daily-newsletter-dec-4", "old-crime", "broken-page"]
    loaded = [u.rsplit("/", 1)[-1] for u in calls[1:]]
    assert loaded == ["subway-violence", "border-towns", "broken-page"]
    assert items[0]["text"].startswith("Three teenagers") and items[0]["error"] is None
    assert items[4]["error"] == "HTTP 404"
    assert c.describe_cycle(items) == "6 feed items, 5 in topic scope, 3 article pages loaded"
    monkeypatch.setattr(c.session, "get", lambda url, timeout=None: FakeResp(200, b"<html/>", "text/html"))
    assert c.fetch_items() is None


def test_build_article_and_skip_reasons(monkeypatch):
    """Input: none. Process: build and skip on fetched items. Output: asserts."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = CityJournalConnector(dry_run=True)
    monkeypatch.setattr(c.session, "get", fake_get)
    items = c.fetch_items()
    a = c.build_article(items[0])
    assert a["url"] == BASE + "/article/subway-violence" and a["title"] == "Subway Violence Scourge"
    assert a["summary"] == "Summary of subway-violence." and len(a["text"]) >= 200
    assert a["byline"] == {"author": "A. Writer"} and "<form" not in a["html"]
    assert c.skip_reason(items[0]) is None
    assert c.skip_reason(items[2]) == "publisher promotion"
    assert c.skip_reason(items[3]).startswith("stale")
    assert c.skip_reason(items[4]) == "article page unavailable (HTTP 404)"
    assert c.skip_reason(dict(items[0], url="")) == "no url"


def test_one_item_end_to_end(monkeypatch):
    """Input: none. Process: process() with a fake helper. Output: asserts."""
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = CityJournalConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    monkeypatch.setattr(c.session, "get", fake_get)
    attach = []
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 2 and counts["skipped"] == 3
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id(BASE + "/article/subway-violence")
    assert rep["name"] == "Subway Violence Scourge"
    assert "Three teenagers" in render.call_args_list[0].args[0]
    assert attach[0][2] == "city-journal-subway-violence.pdf"
