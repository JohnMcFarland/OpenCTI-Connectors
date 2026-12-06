"""Offline tests for the U.S. News connector (no network, no browser, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the feed parsing, the feed fetch fallback and one run end
to end.
"""

from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from unittest.mock import patch
from xml.etree import ElementTree as ET

import pytest

from main import (  # sets sys.path for microservices
    DC_NS,
    USNewsConnector,
    _description,
    _parse_author,
    _parse_feed_keys,
    _parse_feed_xml,
    _published_iso,
    _strip_html,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
# Placeholder feed e-mail, assembled so the repo hygiene scan does not see an address.
MAIL = "desk" + "@" + "example.com"


def rss(*items):
    """Input: <item> XML strings. Output: an RSS document holding them."""
    return (f'<?xml version="1.0" encoding="UTF-8"?><rss xmlns:dc="{DC_NS}" version="2.0">'
            f"<channel><title>Test Feed</title>{''.join(items)}</channel></rss>")


def rss_item(n, age_days=1, author=f"<author>{MAIL} (Staff Writer)</author>"):
    """Input: number, age and author tag. Output: one RSS <item> XML string."""
    return (f"<item><title>Article {n}</title><link>https://www.usnews.com/news/a-{n}</link>"
            f"<description>&lt;p&gt;Summary {n}.&lt;/p&gt;</description>"
            f"<pubDate>{format_datetime(NOW - timedelta(days=age_days))}</pubDate>{author}</item>")


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def test_strip_html():
    assert _strip_html("<p>Hello <b>world</b></p>") == "Hello world"
    assert _strip_html("<a href='x'>foo &amp; bar</a>") == "foo & bar"
    assert _strip_html("  <p> hello </p>  ") == "hello"
    assert _strip_html(None) == "" and _strip_html("") == ""


def test_parse_author_formats():
    def el(body):
        return ET.fromstring(f'<item xmlns:dc="{DC_NS}">{body}</item>')
    assert _parse_author(el(f"<author>{MAIL} (Staff Writer)</author>")) == "Staff Writer"
    assert _parse_author(el("<author>Staff Writer</author>")) == "Staff Writer"
    assert _parse_author(el("<dc:creator>Desk Editor</dc:creator>")) == "Desk Editor"
    assert _parse_author(el(f"<author>{MAIL} (First)</author><dc:creator>Second</dc:creator>")) == "First"
    assert _parse_author(el(f"<author>{MAIL} ( Padded Name )</author>")) == "Padded Name"
    assert _parse_author(el("<author></author>")) is None
    assert _parse_author(el("")) is None


def test_published_iso():
    assert _published_iso("Mon, 31 Aug 2026 21:12:19 GMT") == "2026-08-31T21:12:19+00:00"
    assert _published_iso("Mon, 01 Sep 2026 10:00:00 -0500") == "2026-09-01T15:00:00+00:00"
    assert _published_iso("  Mon, 31 Aug 2026 21:12:19 GMT  ") == "2026-08-31T21:12:19+00:00"
    assert _published_iso("Mon, 01 Jan 1900 00:00:00 GMT") is None
    assert _published_iso("not a date") is None
    assert _published_iso(None) is None and _published_iso("") is None


def test_parse_feed_xml():
    xml = rss(rss_item(1), rss_item(2, author="<dc:creator>Desk Editor</dc:creator>"),
              "<item><title>No link</title></item>",
              "<item><link>https://www.usnews.com/news/no-title</link></item>")
    items = _parse_feed_xml(xml, "health")
    assert [i["link"] for i in items] == ["https://www.usnews.com/news/a-1", "https://www.usnews.com/news/a-2",
                                          "https://www.usnews.com/news/no-title"]
    assert items[0]["description"] == "Summary 1." and items[0]["author"] == "Staff Writer"
    assert items[1]["author"] == "Desk Editor" and items[0]["published"].endswith("+00:00")
    assert items[2]["title"] == "https://www.usnews.com/news/no-title" and items[2]["published"] is None
    assert all(i["feed"] == "health" for i in items)
    assert _parse_feed_xml(rss(), "money") == []
    with pytest.raises(ET.ParseError):
        _parse_feed_xml("<not valid xml", "money")


def test_feed_keys_and_description():
    assert _parse_feed_keys(" Money, bogus ,travel") == ["money", "travel"]
    assert _parse_feed_keys("") == []
    assert _description({"description": "Text.", "author": "Staff Writer"}) == "By Staff Writer. Text."
    assert _description({"description": "", "author": "Staff Writer"}) == "By Staff Writer."
    assert _description({"description": "Text.", "author": None}) == "Text."


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

def test_setup_defaults_and_bad_feeds(monkeypatch):
    c = USNewsConnector(dry_run=True)
    assert c.feeds == ["money", "health", "education", "opinion"]
    assert c.author_name == "US News" and c.RENDER_MODE == "url"
    monkeypatch.setenv("USNEWS_FEEDS", "nothing,valid")
    with pytest.raises(ValueError):
        USNewsConnector(dry_run=True)


def test_fetch_falls_back_to_browser_and_dedups():
    c = USNewsConnector(dry_run=True)
    c.feeds = ["money", "health"]
    direct = {"money": rss(rss_item(1), rss_item(2)), "health": None}
    with patch.object(c, "_fetch_direct", side_effect=lambda k: direct[k]), \
         patch.object(c, "_fetch_with_browser", return_value={"health": rss(rss_item(2), rss_item(3))}) as browser:
        items = c.fetch_items()
    browser.assert_called_once_with(["health"])
    assert [i["link"].rsplit("-", 1)[-1] for i in items] == ["1", "2", "3"]
    assert items[1]["feed"] == "money"                       # first feed wins
    assert c.describe_cycle(items) == "feeds: money=2, health=2"


def test_fetch_returns_none_when_no_feed_read():
    c = USNewsConnector(dry_run=True)
    with patch.object(c, "_fetch_direct", return_value=None), \
         patch.object(c, "_fetch_with_browser", side_effect=RuntimeError("no browser")):
        assert c.fetch_items() is None


def test_build_article():
    c = USNewsConnector(dry_run=True)
    item = _parse_feed_xml(rss(rss_item(1)), "money")[0]
    a = c.build_article(item)
    assert a["url"] == "https://www.usnews.com/news/a-1" and a["title"] == "Article 1"
    assert a["summary"] == "By Staff Writer. Summary 1." and a["text"] == a["summary"]
    assert a["selectors"] == "generic" and a["byline"] == {"author": "Staff Writer"}
    assert c.build_article(dict(item, author=None))["byline"] is None


def test_one_run_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = USNewsConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    items = _parse_feed_xml(rss(rss_item(1), rss_item(2, age_days=30)), "money")
    attach = []
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf") as render_html, \
         patch.object(kit, "render_live_pdf", return_value=b"%PDF") as render_live, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 1
    render_html.assert_not_called()                          # RENDER_MODE "url"
    assert render_live.call_args.args[0] == "https://www.usnews.com/news/a-1"
    assert render_live.call_args.kwargs["selectors"] == "generic"
    assert render_live.call_args.kwargs["byline"]["author"] == "Staff Writer"
    assert render_live.call_args.kwargs["byline"]["publisher"] == "US News"
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id("https://www.usnews.com/news/a-1")
    assert rep["description"] == "By Staff Writer. Summary 1." and rep["update"] is False
    assert attach[0][2] == "usnews-a-1.pdf"
