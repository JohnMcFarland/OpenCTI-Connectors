"""Offline tests for the Mediendienst Integration connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the listing parse, the pager link, the page body, the
promotion filter, the listing walk, the skip reasons and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import main  # sets sys.path for microservices
from main import MediendienstIntegrationConnector, page_number_link, parse_listing, parse_page
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

BASE = "https://mediendienst-integration.de"
NOW = datetime.now(timezone.utc).replace(microsecond=0)
PARA = "<p>" + " ".join(["Im Jahr 2025 registrierte das BKA mehr Ermittlungsverfahren."] * 8) + "</p>"


def stamp(age_days):
    """Input: age in days. Output: an ISO datetime string with a +01:00 offset."""
    return (NOW - timedelta(days=age_days)).astimezone(timezone(timedelta(hours=1))).isoformat()


def card_html(href, title, tag="Zahlen &amp; Studien", age_days=1, kicker="Neue Zahlen"):
    """Input: card fields. Output: one listing card as the site renders it."""
    return (f'<div class="article articletype-1" itemprop="relatedLink">'
            f'<span class="news-list-short" itemprop="alternativeHeadline">{kicker}</span>'
            f'<div class="header"><h3><a href="{href}" itemprop="url">'
            f'<span itemprop="headline">{title}</span></a></h3></div>'
            f'<div class="footer"><p><span class="news-list-tag" itemprop="isPartOf">'
            f'<a href="/zahlen-und-studien/">{tag}</a></span>'
            f'<span class="news-list-date"><time datetime="{stamp(age_days)}" itemprop="datePublished">'
            f'x</time></span></p></div></div>')


def listing_html(cards, pages=(2, 3)):
    """Input: card HTML strings and pager page numbers. Output: a listing page."""
    pager = "".join(f'<a href="/news/?tx_news_pi1%5Bcontroller%5D=News&amp;tx_news_pi1%5BcurrentPage%5D={n}'
                    f'&amp;cHash=abc{n}">{n}</a>' for n in pages)
    return (f'<html><body><main><div class="news-list-view">{"".join(cards)}</div>'
            f'<ul class="f3-widget-paginator">{pager}</ul></main></body></html>')


PAGE = (f'<html><head><meta property="og:description" content="Die Zahl der Betroffenen &amp; T\u00e4ter."></head>'
        f'<body><main><div class="split-layout-container"><div class="main frame news-text-wrap" id="main">'
        f'{PARA}<iframe src="https://datawrapper.example/x"></iframe></div>'
        f'<aside><p>Newsletter abonnieren</p></aside></div></main></body></html>')

FACTSHEET = "/kriminalitaet/menschenhandel/betroffene-von-menschenhandel/#:~:text=Im%20Jahr%202025"
NEWS = "/news/auslaenderkriminalitaet-neue-erkenntnisse-aus-der-forschung/"


class FakeResp:
    """Input: status and body text. Output: a minimal requests.Response stand-in."""

    def __init__(self, status, text=""):
        self.status_code, self.text = status, text

    def raise_for_status(self):
        """Input: none. Process: raise on HTTP >= 400. Output: None."""
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def card(url=BASE + "/news/a/", title="Neue Erkenntnisse", tag="Expertise", age_days=1, kind="news"):
    """Input: card fields. Output: a parsed card dict with a loaded page."""
    return {"url": url, "title": title, "kicker": "Forschung", "tag": tag, "published": stamp(age_days),
            "kind": kind, "page": parse_page(PAGE), "error": None}


# ---------------------------------------------------------------- parsing

def test_parse_listing_cards_and_kinds():
    """Input: none. Process: parse two cards. Output: asserts on fields and kinds."""
    html = listing_html([card_html(FACTSHEET, "Organisation z\u00e4hlt 253 neue F\u00e4lle"),
                         card_html(NEWS, "Ausl\u00e4nderkriminalit\u00e4t", tag="Expertise")])
    cards = parse_listing(html, BASE)
    assert [c["kind"] for c in cards] == ["factsheet", "news"]
    assert cards[0]["url"] == BASE + "/kriminalitaet/menschenhandel/betroffene-von-menschenhandel/"
    assert cards[0]["title"] == "Organisation z\u00e4hlt 253 neue F\u00e4lle"
    assert cards[0]["tag"] == "Zahlen & Studien" and cards[0]["kicker"] == "Neue Zahlen"
    assert cards[1]["url"] == BASE + NEWS and cards[1]["published"].endswith("+01:00")


def test_pager_link():
    """Input: none. Process: find the link to page 2 and a missing page. Output: asserts."""
    html = listing_html([], pages=(2, 3, 12))
    assert page_number_link(html, BASE, 2).endswith("currentPage%5D=2&cHash=abc2")
    assert page_number_link(html, BASE, 1) is None
    assert page_number_link(html, BASE, 4) is None


def test_parse_page_body_and_summary():
    """Input: none. Process: parse a fact-sheet page. Output: asserts on body and summary."""
    page = parse_page(PAGE)
    assert page["description"] == "Die Zahl der Betroffenen & T\u00e4ter."
    assert page["text"].startswith("Im Jahr 2025") and "Newsletter" not in page["text"]
    assert "<iframe" not in page["html"]
    assert parse_page("<html><body></body></html>")["html"] == ""


# ---------------------------------------------------------------- filters and article

def test_promotion_filter():
    """Input: none. Process: tag, title and slug rules. Output: asserts."""
    c = MediendienstIntegrationConnector(dry_run=True)
    assert c.is_promotion(card(tag="Veranstaltung"))
    assert c.is_promotion(card(title="Unser Podcast zur Migration"))
    assert c.is_promotion(card(url=BASE + "/newsletter/"))
    assert not c.is_promotion(card(title="Veranstaltungen gegen Rassismus", tag="Recherche"))
    assert not c.is_promotion(card())


def test_build_article():
    """Input: none. Process: build an Article from a card. Output: asserts."""
    c = MediendienstIntegrationConnector(dry_run=True)
    a = c.build_article(card())
    assert a["url"] == BASE + "/news/a/" and a["title"] == "Neue Erkenntnisse"
    assert a["summary"] == "Forschung: Die Zahl der Betroffenen & T\u00e4ter."
    assert a["html"].startswith('<div class="main frame news-text-wrap"')
    assert a["text"].startswith("Im Jahr 2025") and len(a["text"]) > 200


def test_skip_reasons():
    """Input: none. Process: each skip rule. Output: asserts."""
    c = MediendienstIntegrationConnector(dry_run=True)
    assert c.skip_reason(card()) is None
    assert c.skip_reason(card(title="")) == "no title"
    assert c.skip_reason(card(tag="Veranstaltung")) == "publisher promotion"
    assert c.skip_reason(card(age_days=20)).startswith("stale")
    assert c.skip_reason(dict(card(), page=None, error="HTTPError: 404")) == "page unavailable (HTTPError: 404)"
    assert c.skip_reason(dict(card(), page={"html": ""})) == "no content container"


# ---------------------------------------------------------------- listing walk

def test_fetch_walks_until_a_stale_card(monkeypatch):
    """Input: none. Process: page 1 all fresh, page 2 ends with a stale card. Output: asserts."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = MediendienstIntegrationConnector(dry_run=True)
    page1 = listing_html([card_html(NEWS, "A", tag="Expertise"),
                          card_html(FACTSHEET, "B"),
                          card_html("/news/return-hubs/", "C", tag="Veranstaltung")])
    page2 = listing_html([card_html(FACTSHEET.split("#")[0], "B older update", age_days=2),
                          card_html("/news/old/", "D", age_days=30)], pages=(1, 3))
    gets = []

    def fake_get(url, timeout=None):
        """Input: URL. Output: the listing pages and a fixed article page."""
        gets.append(url)
        if url == c.listing_url:
            return FakeResp(200, page1)
        if "currentPage%5D=2" in url:
            return FakeResp(200, page2)
        return FakeResp(200, PAGE)

    monkeypatch.setattr(c.session, "get", fake_get)
    items = c.fetch_items()
    assert [i["title"] for i in items] == ["A", "B", "C", "D"]      # older duplicate of B dropped
    assert [i["page"] is not None for i in items] == [True, True, False, False]
    assert sum("currentPage" in g for g in gets) == 1                 # stopped after page 2
    assert "listing pages: 2" in c.describe_cycle(items)


def test_fetch_listing_failure_is_none(monkeypatch):
    """Input: none. Process: listing page 1 returns HTTP 503. Output: None."""
    c = MediendienstIntegrationConnector(dry_run=True)
    monkeypatch.setattr(c.session, "get", lambda *a, **k: FakeResp(503))
    assert c.fetch_items() is None


# ---------------------------------------------------------------- end to end

def test_one_item_end_to_end(monkeypatch):
    """Input: none. Process: process() over three cards with a fake helper. Output: asserts."""
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = MediendienstIntegrationConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    url = BASE + "/kriminalitaet/auslaenderkriminalitaet/"
    items = [card(url=url, kind="factsheet"), card(age_days=30), card(tag="Veranstaltung")]
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id(url) and rep["name"] == "Neue Erkenntnisse"
    assert "Im Jahr 2025" in render.call_args.args[0]
    assert attach[0][2] == "mediendienst-auslaenderkriminalitaet.pdf"
