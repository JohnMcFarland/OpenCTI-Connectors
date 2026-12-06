"""Offline tests for the Center for Immigration Studies connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the sitemap window, the path exclusions, the promotion
filter, the page parsing, the skip reasons and one run end to end.
"""

import json
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import (
    CenterForImmigrationStudiesConnector,
    _in_window,
    _parse_date,
    excluded_kind,
    parse_article_page,
    parse_sitemap,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://cis.org"
PARA = " ".join(["The county jail released the detainee despite the request."] * 8)


def page_html(title="Sanctuary Update", published=None, body=PARA, full=True, author="Jane Example"):
    """Input: page fields. Output: HTML shaped like a cis.org article page."""
    published = published or (NOW - timedelta(days=1)).date().isoformat()
    ld = {"@context": "https://schema.org", "@graph": [
        {"@type": "BlogPosting", "headline": title, "datePublished": "December 3, 2026 - 11:32am"},
        {"@type": "Organization", "url": BASE}]}
    cls = "blog is-promoted full clearfix" if full else "publication teaser clearfix"
    return f"""<html><head><title>{title} | Center for Immigration Studies</title>
<meta name="description" content="Short description.">
<meta name="citation_title" content="{title}">
<meta name="citation_author" content="{author}">
<meta name="citation_publication_date" content="{published}">
<meta property="og:title" content="{title}">
<meta property="og:description" content="Litigation may continue &amp; harm follows.">
<script type="application/ld+json">{json.dumps(ld)}</script></head>
<body><div class="social"><div class="field--name-body">Whistleblower Contact</div></div>
<article class="{cls}"><div class="content">
<div class="field field--name-body"><p>{body}</p><script>track()</script></div>
</div></article>
<aside><div class="field--name-body">Sidebar text that is long enough to matter here.</div></aside>
</body></html>"""


INDEX = """<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap><loc>{base}/sitemap.xml?page=1</loc></sitemap>
<sitemap><loc>{base}/sitemap.xml?page=2</loc></sitemap>
</sitemapindex>"""

PAGE1 = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>{base}/</loc></url>
<url><loc>{base}/Vaughan/Sanctuary-Update</loc><lastmod>{recent}T16:32Z</lastmod></url>
<url><loc>{base}/Video/Panel-Video</loc><lastmod>{recent}T10:00Z</lastmod></url>
<url><loc>{base}/Report/Old-Report</loc><lastmod>2017-06-20T14:50Z</lastmod></url>
</urlset>"""

PAGE2 = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>{base}/Immigration-Studies/Giving-Tuesday-2026</loc><lastmod>{older}T09:00Z</lastmod></url>
<url><loc>{base}/Comson-Cao</loc><lastmod>{recent}T01:00Z</lastmod></url>
</urlset>"""


class FakeResp:
    def __init__(self, status, text=""):
        self.status_code, self.text, self.content = status, text, text.encode()

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def fake_site(pages, fail_sub=False):
    """Input: {url: (status, html)}; fail_sub. Output: session.get replacement and its call list."""
    recent = (NOW - timedelta(days=1)).date().isoformat()
    older = (NOW - timedelta(days=3)).date().isoformat()
    calls = []

    def get(url, timeout=None):
        calls.append(url)
        if url == f"{BASE}/sitemap.xml":
            return FakeResp(200, INDEX.format(base=BASE))
        if url == f"{BASE}/sitemap.xml?page=1":
            return FakeResp(200, PAGE1.format(base=BASE, recent=recent))
        if url == f"{BASE}/sitemap.xml?page=2":
            return FakeResp(500) if fail_sub else FakeResp(200, PAGE2.format(base=BASE, recent=recent, older=older))
        status, body = pages.get(url, (404, ""))
        return FakeResp(status, body)

    return get, calls


def site_pages():
    """Input: none. Output: the article pages of the fake site."""
    return {
        f"{BASE}/Vaughan/Sanctuary-Update": (200, page_html()),
        f"{BASE}/Immigration-Studies/Giving-Tuesday-2026": (200, page_html(title="Giving Tuesday 2026")),
        f"{BASE}/Comson-Cao": (200, page_html(title="Author: Comson Cao", full=False)),
    }


@pytest.fixture
def conn(monkeypatch):
    """Input: monkeypatch. Output: a dry-run connector with sleeps removed."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    return CenterForImmigrationStudiesConnector(dry_run=True)


# ---------------------------------------------------------------- helpers

def test_window_and_dates():
    """Input: none. Process: lastmod window and date parsing. Output: asserts."""
    start = date(2026, 12, 1)
    assert _in_window("2026-12-03T16:32Z", start)
    assert not _in_window("2026-11-20T16:32Z", start)
    assert not _in_window(None, start) and not _in_window("junk", start)
    assert _parse_date("2026-12-03") == "2026-12-03T00:00:00+00:00"
    assert _parse_date("December 3, 2026 - 11:32am") == "2026-12-03T11:32:00+00:00"
    assert _parse_date("") is None and _parse_date("not a date") is None


def test_excluded_paths():
    """Input: none. Process: path exclusion rule. Output: asserts."""
    assert excluded_kind(f"{BASE}/Video/Panel-Video") == "video"
    assert excluded_kind(f"{BASE}/Parsing-Immigration-Policy/Panel-Podcast") == "podcast"
    assert excluded_kind(f"{BASE}/Immigration-Topic/Costs") == "topic page"
    assert excluded_kind(f"{BASE}/") == "site page"
    assert excluded_kind(f"{BASE}/Arthur/Some-Post") == ""
    assert excluded_kind(f"{BASE}/Report/Some-Report") == ""


def test_parse_sitemap_index_and_urlset():
    """Input: none. Process: parse an index and a url set. Output: asserts."""
    subs, entries = parse_sitemap(INDEX.format(base=BASE).encode())
    assert subs == [f"{BASE}/sitemap.xml?page=1", f"{BASE}/sitemap.xml?page=2"] and entries == []
    subs, entries = parse_sitemap(PAGE1.format(base=BASE, recent="2026-12-03").encode())
    assert subs == [] and entries[0] == (f"{BASE}/", None)
    assert entries[1] == (f"{BASE}/Vaughan/Sanctuary-Update", "2026-12-03T16:32Z")


def test_parse_article_page():
    """Input: none. Process: metadata and body of a full article. Output: asserts."""
    page = parse_article_page(page_html())
    assert page["title"] == "Sanctuary Update" and page["is_article"]
    assert page["description"] == "Litigation may continue & harm follows."
    assert page["author"] == "Jane Example"
    assert page["text"] == PARA and "track()" not in page["html"]
    assert "Whistleblower" not in page["text"] and "Sidebar" not in page["text"]
    teaser = parse_article_page(page_html(full=False))
    assert not teaser["is_article"] and teaser["text"] == ""


def test_published_falls_back_to_json_ld():
    """Input: none. Process: no citation date. Output: JSON-LD date used."""
    html = page_html().replace('name="citation_publication_date"', 'name="other"')
    assert parse_article_page(html)["published"] == "2026-12-03T11:32:00+00:00"


def test_promotion_rule(conn):
    """Input: a connector. Process: titles and slugs against the promo rule. Output: asserts."""
    def item(title, slug):
        return {"url": f"{BASE}/x/{slug}", "page": {"title": title}}
    assert conn.is_promotion(item("Giving Tuesday 2026", "Giving-Tuesday-2026"))
    assert conn.is_promotion(item("Event: Honoring the Victims", "Event-Honoring-Victims"))
    assert conn.is_promotion(item("Panel: Third-Country Removals", "Panel-ThirdCountry-Removals"))
    assert conn.is_promotion(item("Support our work", "Donate-Today"))
    assert not conn.is_promotion(item("Panel Transcript: Honoring the Victims", "Panel-Transcript"))
    assert not conn.is_promotion(item("Sanctuaries Release Criminal Aliens", "Sanctuaries-Release"))
    conn.promo_re = None
    assert not conn.is_promotion(item("Giving Tuesday 2026", "Giving-Tuesday-2026"))


def test_bad_promo_regex_refuses_to_start(monkeypatch):
    """Input: an invalid regex. Process: setup. Output: RuntimeError."""
    monkeypatch.setenv("CENTER_FOR_IMMIGRATION_STUDIES_PROMO_EXCLUDE", "(unclosed")
    with pytest.raises(RuntimeError):
        CenterForImmigrationStudiesConnector(dry_run=True)


# ---------------------------------------------------------------- fetch

def test_fetch_items_window_and_exclusions(conn, monkeypatch):
    """Input: fake site. Process: fetch_items. Output: window kept, excluded paths not loaded."""
    get, calls = fake_site(site_pages())
    monkeypatch.setattr(conn.session, "get", get)
    items = conn.fetch_items(now=NOW)
    urls = [i["url"] for i in items]
    assert urls[0] == f"{BASE}/Immigration-Studies/Giving-Tuesday-2026"     # oldest first
    assert f"{BASE}/Report/Old-Report" not in urls and f"{BASE}/" not in urls
    video = next(i for i in items if "/Video/" in i["url"])
    assert video["excluded"] == "video" and f"{BASE}/Video/Panel-Video" not in calls
    assert conn.describe_cycle(items) == "6 sitemap entries, 4 inside the 7-day window, 3 pages loaded"


def test_fetch_items_sub_sitemap_failure_is_none(conn, monkeypatch):
    """Input: a failing sitemap page. Process: fetch_items. Output: None."""
    get, _calls = fake_site(site_pages(), fail_sub=True)
    monkeypatch.setattr(conn.session, "get", get)
    assert conn.fetch_items(now=NOW) is None


def test_skip_reasons_and_build_article(conn, monkeypatch):
    """Input: fake site. Process: skip_reason and build_article per item. Output: asserts."""
    pages = site_pages()
    get, _calls = fake_site(pages)
    monkeypatch.setattr(conn.session, "get", get)
    by_url = {i["url"]: i for i in conn.fetch_items(now=NOW)}
    assert conn.skip_reason(by_url[f"{BASE}/Vaughan/Sanctuary-Update"]) is None
    assert conn.skip_reason(by_url[f"{BASE}/Video/Panel-Video"]) == "video"
    assert conn.skip_reason(by_url[f"{BASE}/Immigration-Studies/Giving-Tuesday-2026"]) == "publisher promotion"
    assert conn.skip_reason(by_url[f"{BASE}/Comson-Cao"]) == "not an article page"
    assert conn.skip_reason({"url": "u", "error": "HTTP 503"}) == "article page unavailable (HTTP 503)"
    stale = {"url": f"{BASE}/a/b", "page": parse_article_page(page_html(published="2020-01-01"))}
    assert conn.skip_reason(stale).startswith("stale")
    a = conn.build_article(by_url[f"{BASE}/Vaughan/Sanctuary-Update"])
    assert a["title"] == "Sanctuary Update" and a["text"] == PARA
    assert a["byline"] == {"author": "Jane Example"} and a["published"].endswith("+00:00")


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
    assert counts["created"] == 1 and counts["skipped"] == 3
    rep = conn.helper.created[0]
    assert rep["stix_id"] == report_id(f"{BASE}/Vaughan/Sanctuary-Update")
    assert rep["name"] == "Sanctuary Update"
    assert rep["description"] == "Litigation may continue & harm follows."
    assert PARA in render.call_args.args[0]
    assert attach[0][2] == "cis-Sanctuary-Update.pdf"
