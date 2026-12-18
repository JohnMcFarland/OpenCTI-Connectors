"""Offline tests for the Migration Observatory connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the sitemap window, the index-page rule, the promotion
filter, the page parsing, the skip reasons and one run end to end.
"""

import json
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import (
    MigrationObservatoryConnector,
    _in_window,
    _parse_date,
    _parse_sections,
    is_index_page,
    parse_article_page,
    parse_sitemap,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://migrationobservatory.ox.ac.uk"
PARA = " ".join(["Around 2,150 people were held in immigration detention in June."] * 8)


def page_html(title="Immigration Detention in the UK", shown=None, body=PARA, by=True):
    """Input: page fields. Output: HTML shaped like a Migration Observatory article page."""
    shown = shown or (NOW - timedelta(days=1)).strftime("%d %b %Y")
    ld = {"@context": "https://schema.org", "@graph": [
        {"@type": "WebPage", "datePublished": "2022-11-02T00:01:28+00:00",
         "dateModified": "2026-11-27T10:43:55+00:00"}]}
    byline = ('<p>by <a href="/about/people/ada-example/">Ada Example</a> &amp; '
              '<a href="/about/people/ben-sample/">Ben Sample</a></p>') if by else ""
    return f"""<html><head><title>{title} - Migration Observatory</title>
<meta property="og:title" content="{title} - Migration Observatory">
<meta property="og:description" content="This briefing examines detention &amp; its costs.">
<script type="application/ld+json">{json.dumps(ld)}</script></head>
<body><div id="title" class="section briefing"><div class="max-pad">
<p class="small"><a href="/">Home</a> / <a href="/resources/">publications</a> /</p>
<h1 class="h1">{title}</h1><p><a>{shown}</a></p></div></div>
<article class="briefing type-briefing"><div>{byline}<p>{body}</p></div>
<div class="tableauPlaceholder"><object><param name="x"></object></div>
<script>chart()</script></article></body></html>"""


SITEMAP = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>{base}/resources/{plural}/</loc><lastmod>{recent}T10:43:55+00:00</lastmod></url>
<url><loc>{base}/resources/{plural}/{slug}/</loc><lastmod>{recent}T10:43:55+00:00</lastmod></url>
<url><loc>{base}/resources/{plural}/old-{slug}/</loc><lastmod>2019-01-01T00:00:00+00:00</lastmod></url>
</urlset>"""


class FakeResp:
    def __init__(self, status, text=""):
        self.status_code, self.text, self.content = status, text, text.encode()

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def fake_site(pages, fail=()):
    """Input: {url: (status, html)} and failing sections. Output: session.get replacement and calls."""
    recent = (NOW - timedelta(days=1)).date().isoformat()
    plural = {"briefing": "briefings", "commentary": "commentaries", "report": "reports"}
    slugs = {"briefing": "immigration-detention", "commentary": "join-us-webinar", "report": "net-migration"}
    calls = []

    def get(url, timeout=None):
        calls.append(url)
        for section in plural:
            if url == f"{BASE}/{section}-sitemap.xml":
                if section in fail:
                    return FakeResp(500)
                return FakeResp(200, SITEMAP.format(base=BASE, plural=plural[section],
                                                    slug=slugs[section], recent=recent))
        status, body = pages.get(url, (404, ""))
        return FakeResp(status, body)

    return get, calls


def site_pages():
    """Input: none. Output: the article pages of the fake site."""
    return {
        f"{BASE}/resources/briefings/immigration-detention/": (200, page_html()),
        f"{BASE}/resources/commentaries/join-us-webinar/": (200, page_html(title="Join us: webinar on visas")),
        f"{BASE}/resources/reports/net-migration/": (200, page_html(title="Net migration", shown="09 Sep 2024")),
    }


@pytest.fixture
def conn(monkeypatch):
    """Input: monkeypatch. Output: a dry-run connector with sleeps removed."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    return MigrationObservatoryConnector(dry_run=True)


# ---------------------------------------------------------------- helpers

def test_helpers():
    """Input: none. Process: window, dates, sections, index rule, sitemap. Output: asserts."""
    start = date(2026, 12, 1)
    assert _in_window("2026-12-03T10:00:00+00:00", start) and not _in_window("2026-11-01", start)
    assert _in_window(None, start)
    assert _parse_date("27 Nov 2026") == "2026-11-27T00:00:00+00:00"
    assert _parse_date("27 November 2026") == "2026-11-27T00:00:00+00:00"
    assert _parse_date("2022-11-02T00:01:28+00:00") == "2022-11-02T00:01:28+00:00"
    assert _parse_date("Home / publications") is None and _parse_date("") is None
    assert _parse_sections("briefing, report,briefing,x y") == ["briefing", "report"]
    assert _parse_sections("") == ["briefing", "commentary", "report"]
    assert is_index_page(f"{BASE}/resources/briefings/")
    assert not is_index_page(f"{BASE}/resources/briefings/immigration-detention/")
    entries = parse_sitemap(SITEMAP.format(base=BASE, plural="reports", slug="x", recent="2026-12-01").encode())
    assert entries[1] == (f"{BASE}/resources/reports/x/", "2026-12-01T10:43:55+00:00")


def test_parse_article_page():
    """Input: none. Process: metadata and body. Output: asserts."""
    page = parse_article_page(page_html(shown="27 Nov 2026"))
    assert page["title"] == "Immigration Detention in the UK"
    assert page["published"] == "2026-11-27T00:00:00+00:00"
    assert page["description"] == "This briefing examines detention & its costs."
    assert page["author"] == "Ada Example, Ben Sample"
    assert PARA in page["text"] and "chart()" not in page["html"] and "<object" not in page["html"]
    nodate = parse_article_page(page_html(shown="no date here", by=False))
    assert nodate["published"] == "2022-11-02T00:01:28+00:00" and nodate["author"] is None


def test_promotion_rule(conn):
    """Input: a connector. Process: titles and slugs against the promo rule. Output: asserts."""
    def item(title, slug="x"):
        return {"url": f"{BASE}/resources/commentaries/{slug}/", "page": {"title": title}}
    assert conn.is_promotion(item("Join us: webinar on visas"))
    assert conn.is_promotion(item("Event: launch of the 2026 report"))
    assert conn.is_promotion(item("Research vacancy", "research-officer-vacancy"))
    assert not conn.is_promotion(item("What happens in the event of a visa refusal?"))
    assert not conn.is_promotion(item("Immigration Detention in the UK"))
    conn.promo_re = None
    assert not conn.is_promotion(item("Join us: webinar on visas"))


def test_bad_promo_regex_refuses_to_start(monkeypatch):
    """Input: an invalid regex. Process: setup. Output: RuntimeError."""
    monkeypatch.setenv("MIGRATION_OBSERVATORY_PROMO_EXCLUDE", "(unclosed")
    with pytest.raises(RuntimeError):
        MigrationObservatoryConnector(dry_run=True)


# ---------------------------------------------------------------- fetch

def test_fetch_items_and_skip_reasons(conn, monkeypatch):
    """Input: fake site. Process: fetch_items, skip_reason, build_article. Output: asserts."""
    get, calls = fake_site(site_pages())
    monkeypatch.setattr(conn.session, "get", get)
    items = conn.fetch_items(now=NOW)
    by_url = {i["url"]: i for i in items}
    assert len(items) == 3 and f"{BASE}/resources/briefings/" not in calls     # index page not loaded
    assert not any("old-" in u for u in calls)                                  # outside the window
    assert conn.describe_cycle(items) == ("9 sitemap entries in briefing,commentary,report, "
                                          "3 inside the 7-day window loaded")
    assert conn.skip_reason(by_url[f"{BASE}/resources/briefings/immigration-detention/"]) is None
    assert conn.skip_reason(by_url[f"{BASE}/resources/commentaries/join-us-webinar/"]) == "publisher promotion"
    assert conn.skip_reason(by_url[f"{BASE}/resources/reports/net-migration/"]).startswith("stale")
    assert conn.skip_reason({"url": "u", "error": "HTTP 503"}) == "article page unavailable (HTTP 503)"
    a = conn.build_article(by_url[f"{BASE}/resources/briefings/immigration-detention/"])
    assert a["title"] == "Immigration Detention in the UK" and PARA in a["text"]
    assert a["byline"] == {"author": "Ada Example, Ben Sample"}


def test_fetch_items_section_failures(conn, monkeypatch):
    """Input: failing sitemaps. Process: fetch_items. Output: partial list, or None when all fail."""
    get, _calls = fake_site(site_pages(), fail=("report",))
    monkeypatch.setattr(conn.session, "get", get)
    items = conn.fetch_items(now=NOW)
    assert len(items) == 2 and conn.describe_cycle(items).endswith("; failed: report")
    get, _calls = fake_site(site_pages(), fail=("briefing", "commentary", "report"))
    monkeypatch.setattr(conn.session, "get", get)
    assert conn.fetch_items(now=NOW) is None


# ---------------------------------------------------------------- end to end

def test_one_item_end_to_end(conn, monkeypatch):
    """Input: fake site and FakeHelper. Process: process(). Output: one Report written."""
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    get, _calls = fake_site(site_pages())
    monkeypatch.setattr(conn.session, "get", get)
    items = conn.fetch_items(now=NOW)
    conn.helper = FakeHelper()
    conn.author_id, conn.marking_id = "author-1", "tlp-clear"
    attach = []
    with patch.object(conn, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = conn.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = conn.helper.created[0]
    assert rep["stix_id"] == report_id(f"{BASE}/resources/briefings/immigration-detention/")
    assert rep["name"] == "Immigration Detention in the UK"
    assert PARA in render.call_args.args[0]
    assert attach[0][2] == "migobs-immigration-detention.pdf"
