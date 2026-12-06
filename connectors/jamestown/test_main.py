"""Offline tests for The Jamestown Foundation connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the feed parsing and one item end to end.
"""

from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from unittest.mock import patch

from main import JamestownConnector, _entry_body, _published_iso  # sets sys.path for microservices
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BODY = "<p>" + " ".join(["Moscow expanded its presence in the region."] * 10) + "</p>"


def entry(n, body=BODY, age_days=1):
    """Input: number and fields. Output: a dict shaped like a feedparser entry."""
    return {
        "link": f"https://jamestown.org/article-{n}/",
        "title": "Russia in the Arctic",
        "summary": "<p>Short &amp; clear summary.</p>",
        "published": format_datetime(NOW - timedelta(days=age_days)),
        "content": [{"value": body}] if body is not None else [],
        "tags": [{"term": "Russia"}, {"term": "Arctic"}],
    }


def test_dates():
    assert _published_iso({"published": "not a date"}) is None
    assert _published_iso({}) is None
    assert _published_iso({"published": "Thu, 04 Dec 2026 10:00:00 +0000"}).startswith("2026-12-04T10:00:00")


def test_article_from_feed_entry():
    c = JamestownConnector(dry_run=True)
    a = c.build_article(entry(1))
    assert a["url"] == "https://jamestown.org/article-1/" and a["title"] == "Russia in the Arctic"
    assert a["html"] == BODY and a["summary"] == "Short & clear summary."
    assert a["text"].startswith("Moscow expanded") and a["published"]
    assert _entry_body(entry(2, body=None)) == ""
    assert c.describe_cycle([entry(1)]) == "categories: ['Arctic', 'Russia']"
    assert c.feed_url == "https://jamestown.org/feed/"


def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = JamestownConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    with patch.object(c, "fetch_items", return_value=[entry(1), entry(2, age_days=30)]), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 1
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id("https://jamestown.org/article-1/")
    assert render.call_args.args[0] == BODY
    assert attach[0][2] == "jamestown-article-1.pdf"
