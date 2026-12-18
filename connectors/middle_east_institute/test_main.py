"""Offline tests for the Middle East Institute connector (no network, no OpenCTI)."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import requests

import main  # sets sys.path for microservices
from main import canonical_url, in_scope, parse_article, parse_date, parse_listing, url_variants
import microservices.report_connector as kit  # noqa: E402
from microservices.make_pdf import ContentUnavailable  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
LISTING = "https://mei.edu/research-commentary-publications/"
BODY = " ".join(["Gulf states weigh the cost of the new security pact."] * 8)


def day(age):
    """Input: age in days. Output: a listing card date string."""
    return (NOW - timedelta(days=age)).strftime("%B %d, %Y")


def card(slug, age=1, label="Analysis", path="publication"):
    """Input: card fields. Output: one listing card."""
    return (f'<article class="article-card post-card"><a class="overlink" href="https://mei.edu/{path}/{slug}/">'
            f'<span>{slug}</span></a><menu><span class="tag">{label}</span></menu>'
            f'<h3 class="article-card__title">Title {slug}</h3>'
            f'<div class="article-card__abstract">Abstract {slug}. <a href="https://other.test/a/b">x</a></div>'
            f'<p class="meta-list__item meta-list__item--date"> {day(age)} </p>'
            f'<p class="meta-list__item"><a href="https://mei.edu/person/x/">X</a></p></article>')


def listing(*cards):
    """Input: cards. Output: listing page HTML."""
    return f"<html><head><title>Research</title></head><body><main>{''.join(cards)}</main></body></html>"


def article(title="A Title", age=1, body=BODY):
    """Input: fields. Output: article page HTML."""
    when = (NOW - timedelta(days=age)).isoformat()
    return (f'<html><head><title>{title}</title><script type="application/ld+json">'
            f'{{"@graph":[{{"@type":"WebPage","datePublished":"{when}"}}]}}</script></head><body>'
            f'<header class="post-hero"><h1>{title}</h1>'
            '<span class="post-hero__author__name">Desk Analyst</span>'
            '<p class="post-hero__topics"><a href="#">Iran</a><a href="#">Gulf</a></p></header>'
            f'<main><section class="wysiwyg"><a class="btn standard-button" href="x.pdf">Read the PDF</a><p>{body}</p></section>'
            '<section class="wysiwyg"><p>The Middle East Institute (MEI) is an independent, non-partisan, body.</p></section>'
            '<section class="research-feature feed"><p>More Like This</p></section></main></body></html>')


class FakeSession:
    """Serves canned pages by URL and records the requests."""

    def __init__(self, pages):
        self.pages, self.calls, self.headers = pages, [], {}

    def get(self, url, timeout=None):
        """Input: URL. Output: a response-like object (404 when unknown)."""
        self.calls.append(url)
        page = self.pages.get(url, (404, ""))
        status, text = page if isinstance(page, tuple) else (200, page)

        def check():
            if status >= 400:
                raise requests.HTTPError(f"HTTP {status}")
        return SimpleNamespace(status_code=status, text=text, url=url, raise_for_status=check)


@pytest.fixture
def make(monkeypatch):
    """Output: a factory of dry-run connectors on canned pages."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)

    def factory(pages):
        conn = main.MiddleEastInstituteConnector(dry_run=True)
        conn.session = FakeSession(pages)
        return conn
    return factory


def test_defaults():
    conn = main.MiddleEastInstituteConnector(dry_run=True)
    assert conn.listing_urls == [LISTING]
    assert (conn.poll_interval, conn.confidence, conn.author_name) == (21600, 50, "Middle East Institute")
    assert conn.promo_re is not None
    assert "Mozilla" not in conn.session.headers["User-Agent"]


def test_canonical_url_and_variants():
    want = "https://mei.edu/publication/a-b"
    for href in ("https://mei.edu/publication/a-b/", "https://www.mei.edu/publication/a-b",
                 "/publication/a-b/?x=1#top"):
        assert canonical_url(href, "https://www.mei.edu/x") == want
    assert canonical_url("https://ft.test/a/b", LISTING) == ""
    assert set(url_variants(want)) == {want, want + "/", "https://www.mei.edu/publication/a-b",
                                       "https://www.mei.edu/publication/a-b/"}


def test_in_scope():
    assert in_scope("https://mei.edu/publication/a", "Analysis")
    assert not in_scope("https://mei.edu/podcast/a", "Podcast")
    assert not in_scope("https://mei.edu/publication/a", "Event")
    assert not in_scope("https://mei.edu/about")


def test_parse_date():
    assert parse_date("December 10, 2026") == "2026-12-10T00:00:00+00:00"
    assert parse_date("2026-12-01T18:55:42Z") == "2026-12-01T18:55:42+00:00"
    assert parse_date("soon") is None and parse_date(None) is None


def test_parse_listing_reads_cards_only():
    items, cards = parse_listing(listing(card("a"), card("b", label="Podcast", path="podcast"), card("a")), LISTING)
    assert cards == 3
    assert [i["url"] for i in items] == ["https://mei.edu/publication/a"]
    assert items[0]["card_title"] == "Title a" and items[0]["abstract"].startswith("Abstract a.")
    assert items[0]["card_date"]


def test_parse_article_cleans_body():
    page = parse_article(article())
    assert page["title"] == "A Title" and page["author"] == "Desk Analyst"
    assert page["topics"] == ["Iran", "Gulf"] and page["published"]
    assert page["text"] == BODY
    for gone in ("Read the PDF", "non-partisan", "More Like This"):
        assert gone not in page["html"]


def test_parse_article_bad_json_ld_uses_hero_date():
    page = parse_article('<script type="application/ld+json">{bad</script><div class="post-hero"><h1>T</h1>'
                         '<p class="meta-list__item--date">December 1, 2026</p></div>')
    assert page["published"] == "2026-12-01T00:00:00+00:00" and page["text"] == ""


def test_walk_stops_at_stale_page_and_caches(make):
    conn = make({LISTING: listing(card("a"), card("b")),
                 LISTING + "?pg=2": listing(card("c", 2), card("d", 30)),
                 LISTING + "?pg=3": listing(card("e", 40)),
                 "https://mei.edu/publication/a": article("A"),
                 "https://mei.edu/publication/b": article("B"),
                 "https://mei.edu/publication/c": article("C", 2)})
    items = conn.fetch_items()
    assert [i["url"][-1] for i in items] == ["a", "b", "c"]
    assert LISTING + "?pg=4" not in conn.session.calls
    assert "https://mei.edu/publication/d" not in conn.session.calls
    before = len(conn.session.calls)
    conn.fetch_items()
    assert len(conn.session.calls) - before == 3            # listing pages only


def test_one_dead_listing_does_not_stop_the_other(make):
    conn = make({LISTING: listing(card("a")), "https://mei.edu/publication/a": article()})
    conn.listing_urls = ["https://mei.edu/experts/articles", LISTING]
    assert len(conn.fetch_items()) == 1


def test_fetch_failed_is_none(make):
    assert make({}).fetch_items() is None
    assert make({LISTING: "<html><main>new template</main></html>"}).fetch_items() is None
    assert make({LISTING: (403, "no")}).fetch_items() is None
    assert make({LISTING: "<title>Just a moment...</title>"}).fetch_items() is None


def test_refusal_stops_article_loads(make):
    conn = make({LISTING: listing(card("a"), card("b")), "https://mei.edu/publication/a": (429, "")})
    items = conn.fetch_items()
    assert "https://mei.edu/publication/b" not in conn.session.calls
    assert all("unavailable" in conn.skip_reason(i) for i in items)


def test_dry_run_totals(make):
    conn = make({LISTING: listing(card("a"), card("mei-webinar-on-iran")),
                 "https://mei.edu/publication/a": article(),
                 "https://mei.edu/publication/mei-webinar-on-iran": article("MEI webinar on Iran")})
    assert conn.dry_run() == {"would-write": 1, "skip": 1}


def test_promo_off_and_bad_regex(monkeypatch):
    monkeypatch.setenv("MEI_PROMO_EXCLUDE", "off")
    assert main.MiddleEastInstituteConnector(dry_run=True).promo_re is None
    monkeypatch.setenv("MEI_PROMO_EXCLUDE", "")
    assert main.MiddleEastInstituteConnector(dry_run=True).promo_re is not None
    monkeypatch.setenv("MEI_PROMO_EXCLUDE", "(")
    with pytest.raises(RuntimeError):
        main.MiddleEastInstituteConnector(dry_run=True)


@pytest.mark.parametrize("title", ["Countries donate aid to Gaza", "Egypt's annual conference on water",
                                   "Voters register in Iraq"])
def test_promo_rule_keeps_news(title):
    conn = main.MiddleEastInstituteConnector(dry_run=True)
    assert not conn.is_promotion({"url": "https://mei.edu/publication/x", "card_title": title})


def test_build_article(make):
    conn = make({LISTING: listing(card("a")), "https://mei.edu/publication/a": article()})
    art = conn.build_article(conn.fetch_items()[0])
    assert art["url"] == "https://mei.edu/publication/a" and art["title"] == "A Title"
    assert art["summary"] == "By Desk Analyst. Topics: Iran, Gulf. Abstract a. x"
    assert art["byline"] == {"author": "Desk Analyst"} and art["text"] == BODY


def live(conn, report=None, ref=None):
    """Input: a connector and canned OpenCTI answers. Process: attach a fake helper. Output: it."""
    conn.helper = MagicMock(connect_id="c")
    conn.helper.api.report.read.return_value = report
    conn.helper.api.external_reference.read.return_value = ref
    conn.helper.api.report.create.return_value = {"id": "r"}
    conn.helper.api.external_reference.create.return_value = {"id": "x"}
    conn.author_id, conn.marking_id = "au", "tlp"
    return conn


def test_earlier_version_guard(make):
    conn = make({LISTING: listing(card("a")), "https://mei.edu/publication/a": article()})
    item = conn.fetch_items()[0]
    assert live(conn).skip_reason(item) is None
    assert "earlier version" in live(conn, ref={"id": "x"}).skip_reason(item)
    assert live(conn, report={"id": "r"}, ref={"id": "x"}).skip_reason(item) is None
    conn.helper.api.report.read.side_effect = RuntimeError("down")
    assert "lookup failed" in conn.skip_reason(item)


def test_process_end_to_end(make):
    conn = live(make({LISTING: listing(card("a")), "https://mei.edu/publication/a": article()}))
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
            patch.object(kit, "attach_pdf") as attach:
        counts = conn.process()
    assert counts["created"] == 1 and render.called
    kwargs = conn.helper.api.report.create.call_args.kwargs
    assert kwargs["stix_id"] == kit.report_id("https://mei.edu/publication/a") and kwargs["update"] is False
    assert attach.call_args.args[2] == "mei-a.pdf"


def test_thin_body_prints_live_page_then_summary(make):
    conn = make({LISTING: listing(card("a")), "https://mei.edu/publication/a": article(body="Short.")})
    art = conn.build_article(conn.fetch_items()[0])
    with patch.object(kit, "render_live_pdf", return_value=b"live"), patch.object(kit, "render_html_pdf"):
        assert conn.render(art) == (b"live", False)
    with patch.object(kit, "render_live_pdf", side_effect=ContentUnavailable("no")), \
            patch.object(kit, "render_html_pdf", return_value=b"sum"):
        assert conn.render(art) == (b"sum", True)
    assert conn.RENDER_MODE == "html"
