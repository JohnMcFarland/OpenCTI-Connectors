"""Offline tests for the OCCRP connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py.
The page samples use the selectors the connector reads; they are not copies of
real pages.
"""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from bs4 import BeautifulSoup

import main  # sets sys.path for microservices
from main import MIN_BODY_WORDS, OccrpConnector, parse_article, parse_date, parse_sitemap
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.occrp.org"
WORDS = " ".join(["Prosecutors froze accounts tied to the shell company."] * 20)
NS = 'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"'


def day(age):
    """Input: age in days. Output: ISO 8601 timestamp."""
    return (NOW - timedelta(days=age)).isoformat()


def index(*names):
    """Input: sub-sitemap file names. Output: sitemap index bytes."""
    return (f"<sitemapindex {NS}>" + "".join(
        f"<sitemap><loc>{BASE}/{n}</loc></sitemap>" for n in names) + "</sitemapindex>").encode()


def urlset(*pairs):
    """Input: (path, age in days or None). Output: sub-sitemap bytes."""
    rows = "".join(f"<url><loc>{BASE}{p}</loc>"
                   + (f"<lastmod>{day(a)}</lastmod>" if a is not None else "") + "</url>"
                   for p, a in pairs)
    return f"<urlset {NS}>{rows}</urlset>".encode()


def page(title="Bank Raided", age=1, body=f"<p>{WORDS}</p>"):
    """Input: fields. Output: article page bytes."""
    date = (NOW - timedelta(days=age)).strftime("%B %d, %Y")
    return (f'<html><head><meta property="og:title" content="{title}">'
            f'<meta property="og:description" content="Desc."></head><body><article>'
            f'<div class="article-details__date">{date}</div>'
            f'<div class="article-template__content-generator">{body}'
            f'<div class="related-articles">Related headline</div></div>'
            f'</article></body></html>').encode()


class FakeResp:
    """Minimal requests.Response stand-in."""

    def __init__(self, content, status):
        self.content, self.status_code = content, status

    def raise_for_status(self):
        """Input: none. Output: none; raises on an HTTP error."""
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def connector(monkeypatch, pages):
    """Input: {path: bytes} (others 404). Output: dry-run connector; .calls lists fetched paths."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = OccrpConnector(dry_run=True)
    c.calls = []

    def _get(url, timeout=None):
        """Input: a URL. Output: the canned page, or a 404."""
        path = url[len(BASE):]
        c.calls.append(path)
        return FakeResp(pages[path], 200) if path in pages else FakeResp(b"", 404)

    c.session.get = _get
    return c


def paths(items):
    """Input: items. Output: their URL paths."""
    return [i["url"][len(BASE):] for i in items]


def test_id_matches_earlier_version():
    url = f"{BASE}/en/news/x"
    assert report_id(url) == "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, url))


def test_parse_date():
    assert parse_date("December 9, 2026") == "2026-12-09T00:00:00+00:00"
    assert parse_date("9 December 2026") == "2026-12-09T00:00:00+00:00"
    assert parse_date("Published: Dec 9, 2026 by staff") == "2026-12-09T00:00:00+00:00"
    assert parse_date("2026-12-09T10:00:00Z") == "2026-12-09T10:00:00+00:00"
    assert parse_date("2026-12-09") == "2026-12-09T00:00:00+00:00"
    assert parse_date("yesterday") is None and parse_date(None) is None


def test_parse_sitemap():
    assert parse_sitemap(urlset(("/en/news/a", 1), ("/en/news/b", None)))[1] == (f"{BASE}/en/news/b", "")
    assert parse_sitemap(b"not xml") is None


def test_walk_reads_only_recent_english_articles(monkeypatch):
    c = connector(monkeypatch, {
        "/sitemap.xml": index("sitemap_pages.xml", "sitemap_articles_1.xml", "sitemap_articles_2.xml"),
        "/sitemap_articles_1.xml": urlset(("/en/news/old", 400), ("/en/news/edited", 1), ("/ru/news/x", 1)),
        "/sitemap_articles_2.xml": urlset(("/en/news/new", 0), ("/en/announcement/award", 0),
                                          ("/en/news/nodate", None), ("/en/news/new", 0)),
        "/en/news/new": page(), "/en/news/edited": page(age=400),
    })
    items = c.fetch_items()
    assert paths(items) == ["/en/news/new", "/en/news/edited"]  # newest lastmod first
    assert "/sitemap_pages.xml" not in c.calls and "/en/announcement/award" not in c.calls
    assert c.skip_reason(items[0]) is None
    assert c.skip_reason(items[1]).startswith("stale")  # an old article with a new lastmod
    assert "recent in sitemaps: 2" in c.describe_cycle(items)


def test_walk_never_stalls_at_the_end_of_the_sitemaps(monkeypatch):
    """Two polls in a row both read the sitemaps in full: no position is kept."""
    sitemaps = {"/sitemap.xml": index("sitemap_articles_1.xml"),
                "/sitemap_articles_1.xml": urlset(("/en/news/a", 1)), "/en/news/a": page()}
    c = connector(monkeypatch, sitemaps)
    assert paths(c.fetch_items()) == ["/en/news/a"]
    sitemaps["/sitemap_articles_1.xml"] = urlset(("/en/news/b", 0), ("/en/news/a", 1))
    sitemaps["/en/news/b"] = page()
    assert paths(c.fetch_items()) == ["/en/news/b", "/en/news/a"]


def test_candidate_cap(monkeypatch):
    monkeypatch.setattr(main, "MAX_CANDIDATES", 2)
    c = connector(monkeypatch, {
        "/sitemap.xml": index("sitemap_articles_1.xml"),
        "/sitemap_articles_1.xml": urlset(("/en/news/c", 3), ("/en/news/a", 1), ("/en/news/b", 2))})
    assert paths(c.fetch_items()) == ["/en/news/a", "/en/news/b"]


def test_sitemap_failures(monkeypatch):
    assert connector(monkeypatch, {}).fetch_items() is None
    assert connector(monkeypatch, {"/sitemap.xml": index("sitemap_pages.xml")}).fetch_items() is None
    idx = index("sitemap_articles_1.xml", "sitemap_articles_2.xml")
    assert connector(monkeypatch, {"/sitemap.xml": idx}).fetch_items() is None
    one = connector(monkeypatch, {"/sitemap.xml": idx, "/en/news/a": page(),
                                  "/sitemap_articles_2.xml": urlset(("/en/news/a", 1))})
    assert paths(one.fetch_items()) == ["/en/news/a"]


def test_body_joins_blocks_and_drops_furniture():
    html = ('<article><p>Headline blurb</p>'
            f'<div class="article-template__content-generator"><p>First. {WORDS}</p></div>'
            '<div class="article-template__content-generator"><p>Second block.</p>'
            '<div class="related-articles">Related headline</div></div></article>')
    a = parse_article(html)
    assert a["text"].startswith("First.") and a["text"].endswith("Second block.")
    assert "Related headline" not in a["html"] and "Headline blurb" not in a["html"]


def test_body_falls_back_past_a_thin_container():
    html = (f'<article><div class="article-template__content-generator"><p>Blurb.</p></div>'
            f'<div><p>{WORDS}</p></div></article>')
    assert len(parse_article(html)["text"].split()) >= MIN_BODY_WORDS


def test_metadata_dates():
    ld = '<script type="application/ld+json">{"@graph":[{"datePublished":"2026-12-01T08:00:00Z"}]}</script>'
    assert parse_article(ld)["published"] == "2026-12-01T08:00:00+00:00"
    mod = '<meta property="article:modified_time" content="2026-12-01T08:00:00Z">'
    assert parse_article(mod)["published"] is None  # an edit date is not a publish date
    assert BeautifulSoup(parse_article("")["html"], "lxml").get_text() == ""


def test_skips(monkeypatch):
    c = connector(monkeypatch, {})

    def reason(content, path="/en/news/a"):
        """Input: page bytes and path. Output: the skip reason."""
        return c.skip_reason({"url": BASE + path, "meta": parse_article(content), "error": None})

    assert reason(page()) is None
    assert reason(page(body="<p>Only a headline and a blurb.</p>")).startswith("no usable article body")
    assert reason(page(title="Support OCCRP This Year")) == "publisher promotion"
    assert reason(page(title="Join Us"), "/en/news/webinar-on-sanctions") == "publisher promotion"
    assert reason(page(title="Minister Took Donations From Cartel")) is None
    assert reason(page(title="")) == "no title in page metadata"
    assert c.skip_reason({"url": "u", "meta": {}, "error": "x"}).startswith("article page unavailable")


def test_promo_setting(monkeypatch):
    monkeypatch.setenv("ORGANIZED_CRIME_CORRUPTION_REPORTING_PROMO_EXCLUDE", "off")
    assert OccrpConnector(dry_run=True).promo_re is None
    monkeypatch.setenv("ORGANIZED_CRIME_CORRUPTION_REPORTING_PROMO_EXCLUDE", "([unclosed")
    with pytest.raises(RuntimeError):
        OccrpConnector(dry_run=True)


def test_run(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    c = connector(monkeypatch, {
        "/sitemap.xml": index("sitemap_articles_1.xml"),
        "/sitemap_articles_1.xml": urlset(("/en/news/new", 0), ("/en/news/thin", 0), ("/en/news/seen", 1)),
        "/en/news/new": page(), "/en/news/thin": page(body="<p>Blurb.</p>"), "/en/news/seen": page()})
    c.helper = FakeHelper()
    c.helper.existing = {report_id(f"{BASE}/en/news/seen")}
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "render_live_pdf") as live, \
         patch.object(kit, "attach_pdf") as attach:
        counts = c.process()
    assert (counts["created"], counts["present"], counts["skipped"]) == (1, 1, 1)
    assert not live.called and WORDS in render.call_args.args[0]
    assert c.helper.created[0]["stix_id"] == report_id(f"{BASE}/en/news/new")
    assert attach.call_args.args[2] == "occrp-new.pdf"
    assert any(level == "warning" and "without a usable body" in m for level, m in c.helper.logs)
