"""Offline tests for the Carnegie Endowment connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the sitemap window, the page parsing and one run end to end.
"""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import (
    CarnegieEndowmentConnector,
    _date_from_url,
    _in_window,
    _is_english_url,
    _parse_date,
    parse_article_page,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://carnegieendowment.org"
PARA = " ".join(["The border district remains a hub for cross-border trade."] * 8)


def page_html(published=None, ld_date="Dec 4, 2026", pdf=True, chart=True, body=PARA):
    """Input: page fields. Output: HTML shaped like a Carnegie article page."""
    published = published or (NOW - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    ld = {"@context": "https://schema.org", "@type": "Article",
          "headline": "A Transit Outpost in the Desert", "datePublished": ld_date,
          "author": [{"@type": "Person", "name": "Ada Example"},
                     {"@type": "Person", "name": "Ben Sample"}]}
    pdf_meta = ('<meta name="citation_pdf_url" '
                'content="https://assets.carnegieendowment.org/files/Outpost.pdf">') if pdf else ""
    chart_text = " ".join(["Table of district trade volumes by year and route."] * 6)
    chart_div = (f'<div class="cms-html html-block"><div class="flourish-embed"></div>'
                 f'<noscript><figure>{chart_text}</figure></noscript></div>') if chart else ""
    return f"""<html><head><title>Outpost | Carnegie</title>
<meta property="og:description" content="The town will remain a hub for trade.">
<meta property="article:published_time" content="{published}">
{pdf_meta}
<script type="application/ld+json">{json.dumps(ld)}</script></head>
<body><nav>Menu</nav><main><section id="content">
<div class="white-scheme">{chart_div}<div class="cms-html payload-richtext"><p>{body}</p>
<script>track()</script><div class="share-buttons">Share</div></div></div>
</section></main></body></html>"""


SITEMAP = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>{base}/research/{ym}/new-one</loc><lastmod>{recent}</lastmod></url>
  <url><loc>{base}/ar/research/{ym}/new-one</loc><lastmod>{recent}</lastmod></url>
  <url><loc>{base}/research/2012/02/old-one</loc><lastmod>2012-02-10</lastmod></url>
  <url><loc>{base}/middle-east/research/{ym}/second</loc><lastmod>{recent}</lastmod></url>
</urlset>"""


class FakeResp:
    def __init__(self, status, text="", content=b""):
        self.status_code, self.text, self.content = status, text, content or text.encode()

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def fake_site(pages):
    """Input: {url: (status, html)}. Output: a session.get replacement serving the sitemap and pages."""
    ym = NOW.strftime("%Y/%m")
    sitemap = SITEMAP.format(base=BASE, ym=ym, recent=(NOW - timedelta(days=1)).date().isoformat())
    calls = []

    def get(url, timeout=None):
        calls.append(url)
        if url.endswith("/sitemaps/research-0.xml"):
            return FakeResp(200, sitemap)
        status, body = pages.get(url, (404, ""))
        return FakeResp(status, body)
    return get, calls, ym


# ---------------------------------------------------------------- helpers

def test_language_filter_and_url_date():
    assert _is_english_url(f"{BASE}/research/2026/12/x")
    assert not _is_english_url(f"{BASE}/ru/research/2026/12/x")
    assert not _is_english_url(f"{BASE}/hi/research/2026/12/x")
    assert _date_from_url(f"{BASE}/europe/research/2012/02/x") == "2012-02-01T00:00:00+00:00"
    assert _date_from_url(f"{BASE}/about") is None


def test_parse_date_forms():
    assert _parse_date("2026-12-04T08:48:33.021Z") == "2026-12-04T08:48:33+00:00"
    assert _parse_date("Dec 4, 2026") == "2026-12-04T00:00:00+00:00"
    assert _parse_date("December 4, 2026") == "2026-12-04T00:00:00+00:00"
    assert _parse_date("soon") is None and _parse_date("") is None


def test_window_by_lastmod_then_url_month():
    start = datetime(2026, 11, 28).date()
    assert _in_window("2026-12-01", f"{BASE}/research/2010/01/x", start)
    assert not _in_window("2026-11-20", f"{BASE}/research/2026/11/x", start)
    assert _in_window(None, f"{BASE}/research/2026/11/x", start)
    assert not _in_window("", f"{BASE}/research/2026/10/x", start)


# ---------------------------------------------------------------- page parsing

def test_page_metadata_body_and_pdf():
    p = parse_article_page(page_html(published="2026-12-04T08:48:33.021Z"))
    assert p["title"] == "A Transit Outpost in the Desert"
    assert p["description"] == "The town will remain a hub for trade."
    assert p["author"] == "Ada Example, Ben Sample"
    assert p["published"] == "2026-12-04T08:48:33+00:00"
    assert p["pdf_url"] == "https://assets.carnegieendowment.org/files/Outpost.pdf"
    # the chart embed (first selector) must not win over the larger body;
    # scripts and share blocks are removed
    assert p["html"].startswith('<div class="white-scheme"')
    assert "The border district" in p["text"] and "track()" not in p["html"]
    assert "Share" not in p["text"] and "Menu" not in p["text"]


def test_page_date_falls_back_to_jsonld_and_no_body():
    p = parse_article_page(page_html(published="bad", pdf=False, chart=False, body="short"))
    assert p["published"] == "2026-12-04T00:00:00+00:00"
    assert p["pdf_url"] is None
    assert p["text"] == "short"
    empty = parse_article_page("<html><head></head><body><p>x</p></body></html>")
    assert empty["html"] == "" and empty["text"] == "" and empty["published"] is None


def test_related_cards_do_not_beat_a_short_body():
    card = "<article>" + " ".join(["Related research card text."] * 20) + "</article>"
    html = page_html(chart=False, body="Short stub page linking an outside paper.")
    p = parse_article_page(html.replace("</section>", card + "</section>"))
    assert p["text"] == "Short stub page linking an outside paper."


# ---------------------------------------------------------------- sitemap window

def test_fetch_loads_only_english_entries_inside_window(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = CarnegieEndowmentConnector(dry_run=True)
    get, calls, ym = fake_site({f"{BASE}/research/{ym_}/new-one": (200, page_html())
                                for ym_ in [NOW.strftime("%Y/%m")]})
    c.session.get = get
    items = c.fetch_items()
    assert [i["url"] for i in items] == [f"{BASE}/research/{ym}/new-one",
                                         f"{BASE}/middle-east/research/{ym}/second"]
    assert items[0]["page"]["title"] and items[0]["error"] is None
    assert items[1]["page"] is None and items[1]["error"] == "HTTP 404"
    assert c.last_stats == {"english": 3, "loaded": 2}
    assert not any("/ar/" in u or "old-one" in u for u in calls)


def test_sitemap_failure_is_none():
    c = CarnegieEndowmentConnector(dry_run=True)
    c.session.get = lambda url, timeout=None: FakeResp(503)
    assert c.fetch_items() is None


# ---------------------------------------------------------------- one run

@pytest.fixture
def conn(monkeypatch):
    from microservices.test_report_connector import FakeHelper, FakeQueue
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = CarnegieEndowmentConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    c.queue = FakeQueue()
    return c


def test_run_writes_new_article_skips_failed_and_stale(conn):
    ym = NOW.strftime("%Y/%m")
    stale = (NOW - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    get, _calls, _ = fake_site({
        f"{BASE}/research/{ym}/new-one": (200, page_html()),
        f"{BASE}/middle-east/research/{ym}/second": (200, page_html(published=stale, ld_date="")),
    })
    conn.session.get = get
    attach = []
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = conn.process()
    assert counts["created"] == 1 and counts["skipped"] == 1
    url = f"{BASE}/research/{ym}/new-one"
    rep = conn.helper.created[0]
    assert rep["stix_id"] == report_id(url) and rep["update"] is False
    assert rep["name"] == "A Transit Outpost in the Desert"
    assert rep["description"] == "The town will remain a hub for trade."
    assert rep["externalReferences"] == ["ext-" + url,
                                         "ext-https://assets.carnegieendowment.org/files/Outpost.pdf"]
    assert "The border district" in render.call_args.args[0]
    assert render.call_args.kwargs["byline"]["author"] == "Ada Example, Ben Sample"
    assert attach[0][2] == "carnegie-new-one.pdf" and attach[0][4] == "tlp-clear"
    assert conn.queue.added == [rep["stix_id"]]
