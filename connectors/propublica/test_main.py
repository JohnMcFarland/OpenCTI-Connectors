"""Offline tests for the ProPublica connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the feed parsing, the body cleaning, the description and one
item end to end.
"""

import time as _time
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from main import (  # sets sys.path for microservices
    ProPublicaConnector,
    _entry_content_html,
    _is_podcast,
    _published_iso,
    _without_footer,
    build_description,
    clean_body,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
PARA = "<p>" + " ".join(["Lawmakers demanded answers about staff shortages."] * 10) + "</p>"
FOOTER = ('<p>The post <a href="https://www.propublica.org/article/x">X</a> appeared first on '
          '<a href="https://www.propublica.org">ProPublica</a>.</p>')
PROMO = ('<div class="wp-block-propublica-lead-in"><h3>Read the Full Investigation</h3>'
         '<div class="wp-block-propublica-story-promo"><a class="story-promo" href="/a">'
         '<strong>Other story</strong></a></div></div>')
CALLOUT = ('<div class="wp-block-propublica-callout"><h2>Help ProPublica Report on Education</h2>'
           '<div class="wp-block-buttons"><a>Get in Touch</a></div></div>')
CONTACT = '<div class="wp-block-propublica-reporter-contact">Do You Have Information? Contact Me</div>'
METHOD = '<div class="wp-block-propublica-lead-in"><h3>How We Counted</h3><p>Court records.</p></div>'
BODY = PARA + PROMO + CALLOUT + METHOD + CONTACT + FOOTER


def struct(dt):
    """Input: a datetime. Output: a time.struct_time in UTC, like feedparser's *_parsed."""
    return dt.utctimetuple()


def entry(n, body=BODY, age_days=1, tags=("Health Care", "Military"), author="Joel Jacobs", link=None):
    """Input: number and fields. Output: a dict shaped like a feedparser entry."""
    url = link or f"https://www.propublica.org/article/story-{n}"
    return {
        "link": url,
        "title": "Citing ProPublica, Lawmakers Demand Answers &amp; Action",
        "author": author,
        "summary": f'<p>The post <a href="{url}">Citing ProPublica</a> appeared first on '
                   '<a href="https://www.propublica.org">ProPublica</a>.</p>',
        "published_parsed": struct(NOW - timedelta(days=age_days)),
        "content": [{"value": body}] if body is not None else [],
        "tags": [{"term": t} for t in tags],
    }


def test_dates():
    assert _published_iso({}) is None
    assert _published_iso({"published_parsed": _time.struct_time((1999, 1, 1, 0, 0, 0, 0, 1, 0))}) is None
    ts = _time.struct_time((2026, 12, 4, 22, 25, 0, 4, 338, 0))
    assert _published_iso({"published_parsed": ts}) == "2026-12-04T22:25:00+00:00"
    assert _published_iso({"updated_parsed": ts}) == "2026-12-04T22:25:00+00:00"


def test_clean_body_removes_promotion_keeps_content():
    out = clean_body(BODY)
    assert "Lawmakers demanded answers" in out
    assert "How We Counted" in out and "Court records." in out   # content lead-in kept
    for gone in ("Read the Full Investigation", "Other story", "Help ProPublica Report",
                 "Get in Touch", "Contact Me", "appeared first on"):
        assert gone not in out, gone
    assert not out.startswith("<html") and clean_body("") == ""


def test_description_and_footer():
    assert _without_footer("The post X appeared first on ProPublica.") == ""
    assert _without_footer("Real summary. The post X appeared first on ProPublica.") == "Real summary."
    assert _without_footer("Real summary.") == "Real summary."
    d = build_description("Joel Jacobs", ["Health Care"], "The post X appeared first on ProPublica.",
                          "word " * 300)
    assert d.startswith("By Joel Jacobs. Topics: Health Care. word word")
    assert d.endswith("...") and len(d) < 600
    assert build_description("", [], "Summary text.", "") == "Summary text."


def test_podcast_filter():
    assert _is_podcast(entry(1, tags=("Podcasts",)))
    assert _is_podcast(entry(1, link="https://www.propublica.org/podcast/episode-1"))
    assert not _is_podcast(entry(1))
    c = ProPublicaConnector(dry_run=True)
    assert c.skip_reason(entry(1, tags=("podcast",))) == "podcast"
    assert c.skip_reason(entry(1)) is None
    assert c.skip_reason(entry(1, age_days=30))
    assert c.describe_cycle([entry(1), entry(2, tags=("Podcast",))]) == "1 podcast items"


def test_article_from_feed_entry():
    c = ProPublicaConnector(dry_run=True)
    a = c.build_article(entry(1))
    assert a["url"] == "https://www.propublica.org/article/story-1"
    assert a["title"] == "Citing ProPublica, Lawmakers Demand Answers & Action"
    assert a["text"].startswith("Lawmakers demanded answers") and "Get in Touch" not in a["text"]
    assert a["summary"].startswith("By Joel Jacobs. Topics: Health Care, Military. Lawmakers demanded")
    assert a["byline"] == {"author": "Joel Jacobs"} and a["published"]
    assert c.build_article(entry(2, author=""))["byline"] is None
    assert _entry_content_html({"summary": "<p>s</p>"}) == "<p>s</p>"
    assert c.feed_url == "https://www.propublica.org/feed/"


def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = ProPublicaConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    items = [entry(1), entry(2, age_days=30), entry(3, tags=("Podcast",))]
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id("https://www.propublica.org/article/story-1")
    assert rep["name"] == "Citing ProPublica, Lawmakers Demand Answers & Action"
    assert rep["description"].startswith("By Joel Jacobs.")
    assert render.call_args.args[0] == clean_body(BODY)
    assert render.call_args.kwargs["byline"]["author"] == "Joel Jacobs"
    assert attach[0][2] == "propublica-story-1.pdf"
