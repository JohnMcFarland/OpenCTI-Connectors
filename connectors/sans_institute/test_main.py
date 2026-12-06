"""Offline tests for the SANS Institute connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the listing walk, the page metadata and body, the
course-update filter and one run end to end.
"""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from bs4 import BeautifulSoup

import main  # sets sys.path for microservices
from main import (
    SansInstituteConnector,
    _canonical_url,
    _parse_published_iso,
    build_description,
    extract_content,
    extract_metadata,
    is_promo,
    parse_listing,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.sans.org"
BODY_TEXT = " ".join(["The ransomware crew kept access after patching."] * 10)


def card_date(age_days):
    """Input: age in days. Output: the listing card date text ("9 Nov 2026")."""
    d = NOW - timedelta(days=age_days)
    return f"{d.day} {d.strftime('%b %Y')}"


def card(slug, age_days, title="Patched Is Not Evicted", href=None):
    """Input: slug, age, title. Output: one listing card HTML like the site's."""
    href = href or f"/blog/{slug}"
    return (f'<a class="c-insight-card" data-prefetch="false" href="{href}">'
            f'<h3 class="insight-card__title">{title}</h3>'
            f'<ul class="c-detail-list"><li class="detail-list__list-item">'
            f'<svg><use href="/icons.svg#calendar"></use></svg> <!-- -->{card_date(age_days)}<!-- --> </li>'
            f'<li class="detail-list__list-item"><svg><use href="/icons.svg#instructors"></use></svg>'
            f' Sean O\'Connor</li></ul></a>')


def article_page(age_days=1, headline="Patched Is Not Evicted", authors=("Sean O'Connor",),
                 body=f"<p>{BODY_TEXT}</p>", ld=True):
    """Input: page fields. Output: an article page HTML with JSON-LD and body."""
    day = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%d")
    block = ""
    if ld:
        block = '<script type="application/ld+json">' + json.dumps({
            "@context": "https://schema.org", "@type": "BlogPosting", "headline": headline,
            "description": "Why patching alone does not remove attackers.",
            "datePublished": day, "author": [{"@type": "Person", "name": n} for n in authors]}) + "</script>"
    return (f"<html><head><title>Fallback title</title>{block}"
            f'<meta property="og:description" content="OG description"></head><body>'
            f'<div class="c-rich-text">Short promo strip</div>'
            f'<div class="c-rich-text generic-content-block__rich-text">{body}'
            f'<div class="social-share">Share this</div><script>x()</script>'
            f'<nav>Next post</nav></div>'
            f'<div class="c-rich-text generic-content-block__rich-text"><p>Second block text.</p></div>'
            f'</body></html>')


class FakeResp:
    """Minimal requests.Response stand-in."""

    def __init__(self, status=200, text=""):
        self.status_code, self.text = status, text

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


# ---------------------------------------------------------------- helpers

def test_canonical_url_matches_earlier_id_form():
    assert _canonical_url(BASE, "/blog/a-post") == "https://www.sans.org/blog/a-post"
    assert _canonical_url(BASE, "https://www.sans.org/blog/a-post/?x=1#y") == "https://www.sans.org/blog/a-post"
    assert _canonical_url(BASE, "/white-papers/x") == ""
    assert _canonical_url(BASE, "/blog") == ""


def test_dates():
    assert _parse_published_iso("2026-11-09") == "2026-11-09T00:00:00+00:00"
    assert _parse_published_iso("9 Nov 2026") == "2026-11-09T00:00:00+00:00"
    assert _parse_published_iso("November 9, 2026") == "2026-11-09T00:00:00+00:00"
    assert _parse_published_iso("1999-01-01") is None
    assert _parse_published_iso("soon") is None and _parse_published_iso("") is None


def test_parse_listing_cards():
    html_text = card("one", 1) + card("two", 3, href="https://www.sans.org/blog/two/") + \
        card("x", 1, href="/white-papers/x")
    cards = parse_listing(html_text, BASE)
    assert [c["url"] for c in cards] == [f"{BASE}/blog/one", f"{BASE}/blog/two"]
    assert cards[0]["title"] == "Patched Is Not Evicted"
    assert cards[0]["date"] == _parse_published_iso(card_date(1))


def test_metadata_and_body():
    soup = BeautifulSoup(article_page(authors=("A One", "B Two")), "lxml")
    title, desc, published, authors = extract_metadata(soup)
    assert title == "Patched Is Not Evicted" and desc.startswith("Why patching")
    assert authors == ["A One", "B Two"] and published
    content = extract_content(soup)
    text = content.get_text(" ", strip=True)
    assert text.startswith("The ransomware crew") and "Share this" not in text and "Next post" not in text
    assert text.endswith("Second block text.") and "Short promo strip" not in text
    # Fallbacks when there is no JSON-LD block.
    title, desc, _p, authors = extract_metadata(BeautifulSoup(article_page(ld=False), "lxml"))
    assert title == "Fallback title" and desc == "OG description" and authors == []


def test_description_and_promo():
    assert build_description("Text.", ["A", "B"]) == "By A, B. Text."
    assert build_description("", ["A"]) == "By A."
    assert build_description("Text.", []) == "Text."
    assert is_promo("Catch What Prevention Misses: Inside the Largest SEC541 Update Yet")
    assert is_promo("SEC501 Major Update: Applied Cyber Defense")
    assert not is_promo("Everything Is a Web Application, Including Your Firewall")
    assert not is_promo("Update on the 2026 ICS threat landscape")


# ---------------------------------------------------------------- listing walk

def test_walk_stops_at_first_page_outside_window(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = SansInstituteConnector(dry_run=True)
    pages = {f"{BASE}/blog": card("a", 1) + card("b", 5),
             f"{BASE}/blog?page=1": card("b", 5) + card("c", 10),
             f"{BASE}/blog?page=2": card("d", 20)}
    calls = []

    def fake_get(url, timeout=None):
        calls.append(url)
        return FakeResp(200, pages.get(url, article_page()))

    c.session.get = fake_get
    items = c.fetch_items()
    # b is listed twice (read once); d is on the last page read, outside the window.
    assert [i["url"] for i in items] == [f"{BASE}/blog/{s}" for s in "abcd"]
    assert f"{BASE}/blog?page=2" in calls and f"{BASE}/blog?page=3" not in calls
    # Only in-window cards are loaded; c (10 days) is not.
    assert f"{BASE}/blog/c" not in calls
    assert items[0]["meta"]["title"] == "Patched Is Not Evicted" and items[2]["meta"] is None


def test_first_listing_page_failure_fails_the_fetch(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = SansInstituteConnector(dry_run=True)
    c.session.get = lambda url, timeout=None: FakeResp(503)
    assert c.fetch_items() is None


# ---------------------------------------------------------------- one run

@pytest.fixture
def conn(monkeypatch):
    from microservices.test_report_connector import FakeHelper, FakeQueue
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = SansInstituteConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    c.queue = FakeQueue()
    return c


def test_run_writes_new_post_skips_promo_failed_and_stale(conn):
    listing = (card("new-post", 1) + card("sec541-update", 1, title="Inside the Largest SEC541 Update Yet")
               + card("broken", 2) + card("old-post", 30))
    pages = {f"{BASE}/blog": listing, f"{BASE}/blog/new-post": article_page(authors=("A One",))}

    def fake_get(url, timeout=None):
        return FakeResp(200, pages[url]) if url in pages else FakeResp(404)

    conn.session.get = fake_get
    attach = []
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = conn.process()
    assert counts["created"] == 1 and counts["skipped"] == 3
    rep = conn.helper.created[0]
    assert rep["stix_id"] == report_id(f"{BASE}/blog/new-post")
    assert rep["name"] == "Patched Is Not Evicted"
    assert rep["description"] == "By A One. Why patching alone does not remove attackers."
    assert rep["report_types"] == ["open-source-reporting"] and rep["update"] is False
    body = render.call_args.args[0]
    assert BODY_TEXT in body and "Share this" not in body
    assert render.call_args.kwargs["byline"]["author"] == "A One"
    assert attach[0][2] == "sans-new-post.pdf" and attach[0][4] == "tlp-clear"
    assert conn.queue.added == [rep["stix_id"]]


def test_existing_report_is_not_written_again(conn):
    conn.helper.existing.add(report_id(f"{BASE}/blog/new-post"))
    pages = {f"{BASE}/blog": card("new-post", 1), f"{BASE}/blog/new-post": article_page()}
    conn.session.get = lambda url, timeout=None: FakeResp(200, pages[url])
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf"):
        counts = conn.process()
    assert counts["present"] == 1 and counts["created"] == 0 and not render.called
