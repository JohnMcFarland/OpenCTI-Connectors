"""Offline tests for The Marshall Project connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the feed parsing, the scope and promotion rules, the
article (summary fallback) and one item end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import feedparser
import pytest

from main import (  # sets sys.path for microservices
    MarshallProjectConnector,
    _caption,
    _published_iso,
    build_summary,
    compile_rule,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import SHORT_NOTE, pdf_body, report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)


def rss(items):
    """Input: list of (slug, title, age_days). Output: RSS bytes shaped like the site's feed."""
    out = []
    for slug, title, age in items:
        date = (NOW - timedelta(days=age)).strftime("%a, %d %b %Y %H:%M:%S +0000")
        out.append(f"""<item>
  <link>https://www.themarshallproject.org/2026/12/05/{slug}</link>
  <guid>https://www.themarshallproject.org/2026/12/05/{slug}</guid>
  <pubDate>{date}</pubDate>
  <dc:creator>Jane Reporter</dc:creator>
  <title>{title}</title>
  <description>Lawyers said the practice is unprecedented.</description>
  <media:content url="https://img.example/x.jpg" type="image/jpeg">
    <media:description>A county jail where children were held.</media:description>
  </media:content>
</item>""")
    return ("""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:media="http://search.yahoo.com/mrss/">
<channel><title>The Marshall Project</title>""" + "".join(out) + "</channel></rss>").encode()


FEED = rss([("florida-ice-child-jail-court", "ICE Is Locking Children up in an Adult Jail", 1),
            ("exhibit-new-sponsored-content-initiative", "Exhibit: A New Initiative", 1),
            ("jane-doe-joins-the-marshall-project-senior-editor", "Jane Doe Joins Us", 1),
            ("old-story", "An Old Story", 30)])


def entries():
    """Input: none. Output: parsed entries of FEED."""
    return feedparser.parse(FEED).entries


def test_feed_parsing():
    e = entries()[0]
    assert _published_iso(e).endswith("+00:00")
    assert _caption(e) == "A county jail where children were held."
    assert _published_iso({}) is None


def test_fetch_items_ok_and_failure():
    c = MarshallProjectConnector(dry_run=True)
    resp = MagicMock(content=FEED)
    with patch.object(c.session, "get", return_value=resp):
        assert len(c.fetch_items()) == 4
    with patch.object(c.session, "get", side_effect=OSError("down")):
        assert c.fetch_items() is None
    assert c.feed_url == "https://www.themarshallproject.org/rss/recent.rss"


def test_promo_and_scope_rules():
    c = MarshallProjectConnector(dry_run=True)
    e = entries()
    assert c.skip_reason(e[0]) is None
    assert c.skip_reason(e[1]) == "publisher promotion"
    assert c.skip_reason(e[2]) == "publisher promotion"
    assert c.skip_reason(e[3]).startswith("stale")
    c.include_re = compile_rule("immigra|\\bice\\b", "X")
    assert c.in_scope(e[0])
    c.include_re = compile_rule("death penalty", "X")
    assert c.skip_reason(e[0]) == "out of scope"
    assert compile_rule("", "X") is None and compile_rule("off", "X", "a") is None
    assert compile_rule("", "X", "abc").pattern == "abc"
    with pytest.raises(RuntimeError):
        compile_rule("(", "X")
    assert c.describe_cycle(e) == "2 promotion, 2 out of scope"


def test_build_article_uses_summary_fallback():
    c = MarshallProjectConnector(dry_run=True)
    a = c.build_article(entries()[0])
    assert a["title"] == "ICE Is Locking Children up in an Adult Jail"
    assert a["summary"] == ("By Jane Reporter. Lawyers said the practice is unprecedented. "
                            "Image: A county jail where children were held.")
    assert a["html"] == "" and a["text"] == "" and a["byline"] == {"author": "Jane Reporter"}
    body, short = pdf_body(a["html"], a["text"], a["summary"])
    assert short and SHORT_NOTE in body
    assert build_summary("", "Dek.", "") == "Dek."


def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = MarshallProjectConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    with patch.object(c, "fetch_items", return_value=entries()), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 3 and counts["short"] == 1
    url = "https://www.themarshallproject.org/2026/12/05/florida-ice-child-jail-court"
    assert c.helper.created[0]["stix_id"] == report_id(url)
    assert c.helper.created[0]["description"].startswith("By Jane Reporter.")
    assert render.call_args.kwargs["byline"]["author"] == "Jane Reporter"
    assert attach[0][2] == "marshall-project-florida-ice-child-jail-court.pdf"
