"""Offline tests for the Migration Policy Institute connector (no network, no OpenCTI)."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import requests

import main  # sets sys.path for microservices
from main import canonical_url, in_scope, parse_article, parse_date, parse_listing, sub_brand
import microservices.report_connector as kit  # noqa: E402
from microservices.freshness import is_fresh  # noqa: E402
from microservices.make_pdf import ContentUnavailable  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.migrationpolicy.org"
RESEARCH, NEWS = BASE + "/research", BASE + "/about/newsroom"
BODY = " ".join(["Border states changed the rules for labor migration."] * 8)


def day(age):
    """Input: age in days. Output: a site date string."""
    return (NOW - timedelta(days=age)).strftime("%B %d, %Y")


def card(path, when=None, kind="c-listing-card"):
    """Input: link path, date text, card class. Output: one listing card."""
    when = day(1) if when is None else when
    return (f'<article class="{kind}"><a class="{kind}__link" href="{path}">Title {path}</a>'
            f'<time datetime="{when}">{when}</time></article>')


def listing(*cards):
    """Input: cards. Output: listing page HTML with the site's navigation links."""
    return ('<html><head><title>Research</title></head><body><main>'
            '<a class="c-sub-navigation__link" href="/research/commentary">Commentary</a>'
            f"{''.join(cards)}</main></body></html>")


def article(title="A Title", body=BODY, when=None):
    """Input: fields. Output: article page HTML."""
    return (f'<html><head><title>{title}</title><meta property="og:description" content="Summary text."></head>'
            '<body><div class="c-content-item-header"><div class="c-content-item-header__aside">'
            '<small class="c-content-item-header__content-label">Report</small>'
            f'<time datetime="{when or day(1)}">x</time><a href="/topic/border">Border</a></div><h1>{title}</h1>'
            '<a class="c-content-item-header__author" href="/person/x">Desk Analyst</a></div>'
            f'<div class="c-node__contents"><section class="c-media-contact">Press phone</section><p>{body}</p>'
            '<section class="c-call-to-action">Find more</section></div>'
            '<div class="block-footnotes"><p>1 Source note.</p></div>'
            '<section class="o-card-block"><time datetime="July 2020">x</time>Related card</section></body></html>')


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
    """Output: a factory of dry-run connectors on canned pages (research listing only)."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)

    def factory(pages, listings=(RESEARCH,)):
        conn = main.MigrationPolicyInstituteConnector(dry_run=True)
        conn.session = FakeSession(pages)
        conn.listing_urls = list(listings)
        return conn
    return factory


def test_defaults():
    conn = main.MigrationPolicyInstituteConnector(dry_run=True)
    assert conn.listing_urls == [RESEARCH, NEWS]
    assert (conn.poll_interval, conn.confidence, conn.author_name) == (21600, 50, "Migration Policy Institute")
    assert "Mozilla" not in conn.session.headers["User-Agent"]


def test_canonical_url_keeps_the_earlier_id_form():
    assert canonical_url("/publication/a/", RESEARCH) == BASE + "/publication/a"
    assert canonical_url(BASE + "/es/commentary/b?x=1#f", RESEARCH) == BASE + "/es/commentary/b"
    assert canonical_url("https://other.test/a/b", RESEARCH) == ""
    assert canonical_url("/", RESEARCH) == ""


def test_in_scope():
    assert in_scope(BASE + "/mpi-europe/publication/a") and in_scope(BASE + "/press-release/a")
    assert not in_scope(BASE + "/multimedia/a") and not in_scope(BASE + "/events/a")
    assert not in_scope(BASE + "/celebrating")


def test_parse_date():
    assert parse_date("October 22, 2026") == ("2026-10-22T00:00:00+00:00",) * 2
    assert parse_date("February 2028") == ("2028-02-01T00:00:00+00:00", "2028-02-29T00:00:00+00:00")
    assert parse_date("2026-10-22") == ("2026-10-22T00:00:00+00:00",) * 2
    assert parse_date("octubre de 2026") == (None, None) and parse_date(None) == (None, None)


def test_month_only_date_is_fresh_for_the_month_and_a_week():
    _pub, gate = parse_date("November 2026")
    for when, want in ((datetime(2026, 11, 2), True), (datetime(2026, 11, 30), True),
                       (datetime(2026, 12, 6), True), (datetime(2026, 12, 9), False)):
        assert is_fresh(gate, now=when.replace(tzinfo=timezone.utc))[0] is want


def test_parse_listing_cards_only():
    page = listing(card("/publication/a", kind="c-card"), card("/publication/a"),
                   card("/es/commentary/b", "October 2026"), card("/multimedia/c"), card("/one-segment"))
    items, cards = parse_listing(page, RESEARCH)
    assert cards == 5
    assert [i["url"] for i in items] == [BASE + "/publication/a", BASE + "/es/commentary/b"]
    assert items[1]["published"].startswith("2026-10-01") and items[1]["gate"].startswith("2026-10-31")


def test_parse_article_cleans_body():
    page = parse_article(article())
    assert (page["title"], page["label"], page["author"], page["topics"]) == (
        "A Title", "Report", "Desk Analyst", ["Border"])
    assert page["text"] == BODY + " 1 Source note." and page["description"] == "Summary text."
    for gone in ("Press phone", "Find more", "Related card"):
        assert gone not in page["html"]


def test_parse_article_never_takes_a_related_card_date():
    page = parse_article('<h1>T</h1><div class="o-card-block"><time datetime="July 2020">x</time></div>')
    assert page["gate"] is None


def test_walk_stops_although_featured_cards_repeat(make):
    featured = card("/publication/f", kind="c-card")
    conn = make({RESEARCH: listing(featured, card("/publication/a")),
                 RESEARCH + "?page=1": listing(featured, card("/publication/b", day(2))),
                 RESEARCH + "?page=2": listing(featured, card("/publication/old", day(40))),
                 RESEARCH + "?page=3": listing(featured, card("/publication/older", day(50))),
                 **{BASE + f"/publication/{x}": article(x) for x in "fab"}})
    assert sorted(i["url"][-1] for i in conn.fetch_items()) == ["a", "b", "f"]
    assert RESEARCH + "?page=3" not in conn.session.calls
    before = len(conn.session.calls)
    conn.fetch_items()
    assert len(conn.session.calls) - before == 3            # article pages come from the cache


def test_fetch_failed_is_none(make):
    assert make({}).fetch_items() is None
    assert make({RESEARCH: "<html><main>new template</main></html>"}).fetch_items() is None
    assert make({RESEARCH: (403, "no")}).fetch_items() is None
    assert make({RESEARCH: "<title>Attention Required!</title>"}).fetch_items() is None


def test_rate_limit_stops_every_further_request(make):
    conn = make({RESEARCH: listing(card("/publication/a")), RESEARCH + "?page=1": (429, "")},
                (RESEARCH, NEWS))
    assert conn.fetch_items() is None
    assert conn.session.calls == [RESEARCH, RESEARCH + "?page=1"]


def test_article_error_is_skipped(make):
    conn = make({RESEARCH: listing(card("/publication/a")), BASE + "/publication/a": (500, "")})
    assert "unavailable" in conn.skip_reason(conn.fetch_items()[0])


def test_dry_run_totals(make):
    conn = make({RESEARCH: listing(card("/publication/a"), card("/press-release/annual-gala")),
                 BASE + "/publication/a": article(),
                 BASE + "/press-release/annual-gala": article("Join our annual gala")})
    assert conn.dry_run() == {"would-write": 1, "skip": 1}


def test_promo_off_and_bad_regex(monkeypatch):
    monkeypatch.setenv("MPI_PROMO_EXCLUDE", "off")
    assert main.MigrationPolicyInstituteConnector(dry_run=True).promo_re is None
    monkeypatch.setenv("MPI_PROMO_EXCLUDE", "(")
    with pytest.raises(RuntimeError):
        main.MigrationPolicyInstituteConnector(dry_run=True)


def test_sub_brand():
    assert sub_brand(BASE + "/mpi-europe/publication/a") == "MPI Europe"
    assert sub_brand(BASE + "/es/publication/a") == "MPI en Espanol"
    assert sub_brand(BASE + "/publication/a") == ""


def test_build_article_month_only(make):
    month = NOW.strftime("%B %Y")
    conn = make({RESEARCH: listing(card("/mpi-europe/publication/a", month)),
                 BASE + "/mpi-europe/publication/a": article(when=month)})
    item = conn.fetch_items()[0]
    assert conn.skip_reason(item) is None
    art = conn.build_article(item)
    assert art["published"] == NOW.strftime("%Y-%m-01T00:00:00+00:00")
    assert art["summary"] == ("By Desk Analyst. Published by MPI Europe. Type: Report. "
                              "Topics: Border. Summary text.")


def live(conn, report=None):
    """Input: a connector and a canned Report. Process: attach a fake helper. Output: it."""
    conn.helper = MagicMock(connect_id="c")
    conn.helper.api.report.read.return_value = report
    conn.helper.api.report.create.return_value = {"id": "r"}
    conn.helper.api.external_reference.create.return_value = {"id": "x"}
    conn.author_id, conn.marking_id = "au", "tlp"
    return conn


def test_process_end_to_end(make):
    pages = {RESEARCH: listing(card("/publication/a")), BASE + "/publication/a": article()}
    conn = live(make(pages))
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF"), patch.object(kit, "attach_pdf") as attach:
        assert conn.process()["created"] == 1
    kwargs = conn.helper.api.report.create.call_args.kwargs
    assert kwargs["stix_id"] == kit.report_id(BASE + "/publication/a") and kwargs["update"] is False
    assert attach.call_args.args[2] == "mpi-a.pdf"


def test_process_skips_existing(make):
    pages = {RESEARCH: listing(card("/publication/a")), BASE + "/publication/a": article()}
    counts = live(make(pages), report={"id": "r"}).process()
    assert (counts["present"], counts["created"]) == (1, 0)


def test_thin_body_prints_live_page_then_summary(make):
    conn = make({RESEARCH: listing(card("/publication/a")), BASE + "/publication/a": article(body="Short.")})
    art = conn.build_article(conn.fetch_items()[0])
    with patch.object(kit, "render_live_pdf", return_value=b"live"), patch.object(kit, "render_html_pdf"):
        assert conn.render(art) == (b"live", False)
    with patch.object(kit, "render_live_pdf", side_effect=ContentUnavailable("no")), \
            patch.object(kit, "render_html_pdf", return_value=b"sum"):
        assert conn.render(art) == (b"sum", True)
    assert conn.RENDER_MODE == "html"
