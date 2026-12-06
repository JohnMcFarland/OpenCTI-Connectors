"""Offline tests for the Chalkbeat connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the index window, the page parsing, the promotion rule and
one run end to end.
"""

import time as _time
from unittest.mock import patch

import main  # sets sys.path for microservices
from main import (
    ChalkbeatConnector,
    _index_published,
    _parse_published,
    parse_article_page,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = int(_time.time())
BODY_TEXT = " ".join(["The district sent layoff notices to school staff."] * 10)


def page_html(title="Schools cut staff", published="2026-12-04T22:36:32.799Z", body=True):
    """Input: page fields. Output: an article page shaped like the Arc Publishing site."""
    ld = ('{"@type": "NewsArticle", "headline": "LD headline", "datePublished": "%s",'
          ' "author": [{"name": "A. Reporter"}, {"name": "B. Writer"}]}' % published)
    article = (f'<div class="article-body-wrapper"><p class="body-paragraph">{BODY_TEXT}</p>'
               '<div class="newsletter-signup">Sign up now</div><aside>Related</aside></div>'
               if body else "<div>nothing here</div>")
    return (f'<html><head><meta property="og:title" content="{title}"/>'
            '<meta property="og:description" content="Budget gap forces cuts. "/>'
            f'<script type="application/ld+json">{ld}</script></head>'
            f"<body>{article}</body></html>")


def entry(n, age_days=1.0, title="Schools cut staff"):
    """Input: number and fields. Output: a dict shaped like a Queryly index entry."""
    return {"link": f"/chicago/2026/12/04/story-{n}/", "title": title,
            "description": "Did you know search engines are changing the way you see news?",
            "pubdate": "Dec 04, 2026", "pubdateunix": NOW - int(age_days * 86400)}


class FakeResp:
    def __init__(self, status=200, data=None, text=""):
        self.status_code, self._data, self.text = status, data, text

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


# ---------------------------------------------------------------- helpers

def test_dates():
    assert _parse_published("2026-12-04T22:36:32.799Z") == "2026-12-04T22:36:32+00:00"
    assert _parse_published("Dec 04, 2026") is None
    assert _parse_published("1999-01-01T00:00:00") is None
    assert _index_published({"pubdateunix": 0}) is None
    assert _index_published({"pubdateunix": "x"}) is None
    assert _index_published({"pubdateunix": 1796423792}).startswith("2026-")


def test_parse_article_page():
    p = parse_article_page(page_html())
    assert p["title"] == "Schools cut staff"
    assert p["description"] == "Budget gap forces cuts."
    assert p["published"] == "2026-12-04T22:36:32.799Z"
    assert p["byline"] == "A. Reporter, B. Writer"
    assert "Sign up now" not in p["html"] and "Related" not in p["html"]
    assert p["text"].startswith("The district sent layoff notices")
    empty = parse_article_page(page_html(body=False))
    assert empty["html"] == "" and empty["text"] == ""


def test_promotion_rule():
    c = ChalkbeatConnector(dry_run=True)
    for title in ["What do Memphis schools need? Join our virtual event to find out.",
                  "New data reveals a crisis. Join Chalkbeat\u2019s virtual event",
                  "RSVP for P.S. Weekly Live: student reporters take the mic",
                  "Virtual event: Has the administration returned education to the states?",
                  "You\u2019re invited: Hear about the changes for schools this election"]:
        assert c.skip_reason({"url": "https://x/a", "entry": {"title": title}}) == "event promotion"
    assert not c.is_promo({"entry": {"title": "Newark teachers seek donations for classroom supplies"}})


# ---------------------------------------------------------------- index window

def test_fetch_reads_window_and_loads_pages(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = ChalkbeatConnector(dry_run=True)
    index = [entry(1, 1), entry(2, 2, title="Join our virtual event"), entry(3, 30), entry(4, 31)]
    calls = []

    def fake_get(url, params=None, timeout=None, headers=None):
        calls.append(url)
        if url == main.QUERYLY_ENDPOINT:
            return FakeResp(200, {"items": index, "metadata": {"total": 4}})
        return FakeResp(200, text=page_html())

    monkeypatch.setattr(c.session, "get", fake_get)
    items = c.fetch_items()
    assert [i["url"] for i in items] == ["https://www.chalkbeat.org/chicago/2026/12/04/story-1/",
                                         "https://www.chalkbeat.org/chicago/2026/12/04/story-2/"]
    assert items[0]["page"]["title"] == "Schools cut staff" and items[1]["page"] is None
    assert calls.count(main.QUERYLY_ENDPOINT) == 1 and len(calls) == 2
    assert c.describe_cycle(items) == "2 index entries in window, 1 pages loaded"


def test_fetch_failures(monkeypatch):
    c = ChalkbeatConnector(dry_run=True)
    monkeypatch.setattr(c.session, "get", lambda *a, **k: FakeResp(503))
    assert c.fetch_items() is None
    page, err = c.fetch_page("https://www.chalkbeat.org/x/")
    assert page is None and "503" in err
    monkeypatch.setattr(c.session, "get", lambda *a, **k: FakeResp(200, text=page_html(body=False)))
    assert c.fetch_page("https://www.chalkbeat.org/x/") == (None, "no article content found in HTML")


def test_article_and_dates_fallback():
    c = ChalkbeatConnector(dry_run=True)
    item = {"url": "https://www.chalkbeat.org/a/", "entry": entry(1),
            "page": parse_article_page(page_html()), "error": None}
    a = c.build_article(item)
    assert a["title"] == "Schools cut staff" and a["summary"] == "Budget gap forces cuts."
    assert a["published"] == "2026-12-04T22:36:32+00:00"
    assert a["text"].startswith("The district") and "body-paragraph" in a["html"]
    assert a["byline"] == {"author": "A. Reporter, B. Writer"}
    undated = dict(item, page=parse_article_page(page_html(published="")))
    assert c.item_published(undated) == _index_published(entry(1))
    assert c.skip_reason(dict(item, error="HTTPError: 404")).startswith("article page unavailable")


# ---------------------------------------------------------------- end to end

def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = ChalkbeatConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    fresh = main._parse_published(_index_published(entry(1)))
    page = dict(parse_article_page(page_html(published=fresh)))
    stale = dict(parse_article_page(page_html(published="2026-01-01T00:00:00Z")))
    items = [
        {"url": "https://www.chalkbeat.org/chicago/2026/12/04/story-1/", "entry": entry(1), "page": page, "error": None},
        {"url": "https://www.chalkbeat.org/chicago/2026/01/01/story-2/", "entry": entry(2), "page": stale, "error": None},
        {"url": "https://www.chalkbeat.org/x/2026/12/04/story-3/", "entry": entry(3, title="Join our virtual event"),
         "page": None, "error": None},
    ]
    attach = []
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id("https://www.chalkbeat.org/chicago/2026/12/04/story-1/")
    assert rep["name"] == "Schools cut staff"
    assert render.call_args.args[0] == page["html"]
    assert render.call_args.kwargs["byline"]["author"] == "A. Reporter, B. Writer"
    assert attach[0][2] == "chalkbeat-story-1.pdf"
