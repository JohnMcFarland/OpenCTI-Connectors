"""Offline tests for the AdVaticanum connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the listing parsing, the listing walk and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import main  # sets sys.path for microservices
from main import (
    BROWSER_UA,
    AdVaticanumConnector,
    _clean_title,
    _parse_date,
    parse_listing,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc)
TEXT = " ".join(["The Holy See published a new document on the liturgy."] * 8)


def day(age_days):
    """Input: age in days. Output: the card date text, e.g. "Dec. 4, 2026"."""
    d = NOW - timedelta(days=age_days)
    return d.strftime("%b. ") + str(d.day) + d.strftime(", %Y")


def card(slug, title="Vatican issues new note", author="Niwa Limbu", age_days=1,
         excerpt="Short &amp; clear excerpt.", text=TEXT):
    """Input: card fields. Output: one listing card as the site renders it."""
    return (
        '<div><div><div class="flex">'
        f'<a href="/article/{slug}/"><img alt="{title}" src="/x.webp"/></a>'
        '<div>'
        f'<a href="/article/{slug}/"><h2>{title}</h2></a>'
        f'<a href="/article/{slug}/"><p>{excerpt}<!-- -->{text}</p></a>'
        '<div><div>'
        f'<a href="/author/x/">{author}</a><p>{day(age_days)}</p>'
        '</div></div></div></div></div><hr/></div>'
    )


def page(*cards, title="Latest | AdVaticanum"):
    """Input: cards and a page title. Output: a listing page."""
    return (f"<html><head><title>{title}</title></head><body><main>"
            '<div data-content-id="category-content-list">' + "".join(cards) + "</div>"
            "</main></body></html>")


class FakeResp:
    """A requests response with a status code and a body."""

    def __init__(self, status, body=""):
        self.status_code, self.content = status, body.encode("utf-8")


def connector(monkeypatch):
    """Input: monkeypatch. Output: a dry-run connector that never sleeps."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    return AdVaticanumConnector(dry_run=True)


# ---------------------------------------------------------------- parsing

def test_dates_and_titles():
    assert _parse_date("Sep. 8, 2026") == "2026-09-08T00:00:00+00:00"
    assert _parse_date("September 8, 2026") == "2026-09-08T00:00:00+00:00"
    assert _parse_date("May 1, 2026") == "2026-05-01T00:00:00+00:00"
    assert _parse_date("not a date") is None and _parse_date(None) is None
    assert _clean_title("A &amp; B - AdVaticanum") == "A & B"
    assert _clean_title("A title | AdVaticanum") == "A title"


def test_parse_listing_cards():
    html = page(card("one", age_days=1), card("two", title="", author="AdVaticanum", age_days=2),
                card("one"))
    title, items = parse_listing(html, "https://advaticanum.com")
    assert title == "latest | advaticanum" and len(items) == 2
    a, b = items
    assert a["url"] == "https://advaticanum.com/article/one/"
    assert a["title"] == "Vatican issues new note" and a["author"] == "Niwa Limbu"
    assert a["excerpt"] == "Short & clear excerpt." and a["text"] == TEXT
    assert a["date_text"] == day(1)
    assert b["title"] == "two" and b["author"] == "AdVaticanum"   # no heading or alt: slug


def test_card_without_comment_uses_text_start_as_excerpt():
    html = page(card("x", excerpt="", text="Body " * 200).replace("<!-- -->", ""))
    _title, items = parse_listing(html, "https://advaticanum.com")
    assert items[0]["text"].startswith("Body Body") and len(items[0]["excerpt"]) <= 500


# ---------------------------------------------------------------- listing walk

def test_fetch_listing_status_handling(monkeypatch):
    c = connector(monkeypatch)
    replies = {1: FakeResp(200, page(card("a"))), 2: FakeResp(404),
               3: FakeResp(403, "<title>Just a moment...</title>"),
               4: FakeResp(200, page(card("b"), title="AdVaticanum")), 5: FakeResp(500)}
    c.session.get = lambda url, timeout=0: replies[int(url.rstrip("/").rsplit("/", 1)[-1])]
    assert [i["url"] for i in c.fetch_listing(1)] == ["https://advaticanum.com/article/a/"]
    assert c.fetch_listing(2) == []          # past the last page
    assert c.fetch_listing(3) is None        # bot challenge
    assert c.fetch_listing(4) == []          # not the listing (out of range)
    assert c.fetch_listing(5) is None        # server error


def test_walk_stops_after_first_page_without_fresh_items(monkeypatch):
    c = connector(monkeypatch)
    pages = {1: [card("a", age_days=0), card("b", age_days=3)],
             2: [card("b", age_days=3), card("c", age_days=6), card("d", age_days=9)],
             3: [card("e", age_days=12)],
             4: [card("f", age_days=15)]}
    asked = []

    def get(url, timeout=0):
        n = int(url.rstrip("/").rsplit("/", 1)[-1])
        asked.append(n)
        return FakeResp(200, page(*pages[n]))

    c.session.get = get
    items = c.fetch_items()
    assert asked == [1, 2, 3]                # page 3 has nothing fresh: stop there
    assert [i["url"].split("/")[-2] for i in items] == ["a", "b", "c", "d", "e"]


def test_walk_failure_handling(monkeypatch):
    c = connector(monkeypatch)
    c.session.get = lambda url, timeout=0: FakeResp(503)
    assert c.fetch_items() is None           # page 1 failed: the cycle is skipped
    replies = {1: FakeResp(200, page(card("a", age_days=0))), 2: FakeResp(503)}
    c.session.get = lambda url, timeout=0: replies[int(url.rstrip("/").rsplit("/", 1)[-1])]
    assert [i["url"].split("/")[-2] for i in c.fetch_items()] == ["a"]


# ---------------------------------------------------------------- end to end

def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    c = connector(monkeypatch)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    refs = []
    real_ref_create = c.helper.api.external_reference.create
    c.helper.api.external_reference.create = lambda **kw: (refs.append(kw), real_ref_create(**kw))[1]
    _t, items = parse_listing(page(card("fresh-one", age_days=1), card("old-one", age_days=30)),
                              "https://advaticanum.com")
    attach = []
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_live_pdf", return_value=b"%PDF live") as live, \
         patch.object(kit, "render_html_pdf") as html_render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 1
    url = "https://advaticanum.com/article/fresh-one/"
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id(url) and rep["name"] == "Vatican issues new note"
    assert rep["description"] == "Short & clear excerpt."
    assert rep["published"] == _parse_date(day(1))
    # RENDER_MODE "url": the live page goes to the renderer; no HTML render.
    assert c.RENDER_MODE == "url" and not html_render.called
    args, kw = live.call_args
    assert args[0] == url and kw["selectors"] == "generic"
    assert kw["headers"] == {"User-Agent": BROWSER_UA}
    assert kw["byline"]["author"] == "Niwa Limbu" and kw["byline"]["publisher"] == "AdVaticanum"
    assert refs[0]["source_name"] == "AdVaticanum"
    assert refs[0]["description"] == "By Niwa Limbu. Source article on advaticanum.com"
    assert attach[0][2] == "advaticanum-fresh-one.pdf"
