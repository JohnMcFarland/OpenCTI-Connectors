"""Offline tests for the Southern Poverty Law Center connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the sitemap parsing, the window, the page parsing and one
run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import main  # sets sys.path for microservices
from main import (
    SplcConnector,
    build_description,
    extract_post_type,
    is_article_url,
    parse_article_page,
    parse_published_iso,
    parse_sitemap_index,
    parse_sub_sitemap,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.splcenter.org"
PARA = " ".join(["The group held a rally and recruited new members online."] * 8)


def ago(days):
    """Input: age in days. Output: an ISO 8601 timestamp that many days ago."""
    return (NOW - timedelta(days=days)).isoformat()


def index_xml(*sitemaps):
    """Input: (path, lastmod) pairs. Output: a sitemap index document."""
    body = "".join(f"<sitemap><loc>{BASE}/{p}</loc><lastmod>{lm}</lastmod></sitemap>" for p, lm in sitemaps)
    return ('<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            + body + "</sitemapindex>").encode()


def urlset_xml(*urls):
    """Input: (path, lastmod or None) pairs. Output: a sub-sitemap document."""
    body = "".join(f"<url><loc>{BASE}/{p}</loc>" + (f"<lastmod>{lm}</lastmod>" if lm else "") + "</url>"
                   for p, lm in urls)
    return ('<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            + body + "</urlset>").encode()


def article_html(title="Group rallies in Ohio", published=None, description="A short & clear summary.",
                 header="November 20, 2026 Hatewatch Staff Share (Open dialog)", body=True):
    """Input: page fields. Output: an article page shaped like the site's."""
    ld = ('{"@context":"https://schema.org","@graph":[{"@type":"WebPage","name":"%s",'
          '"datePublished":"%s","description":"%s"},{"@type":"WebSite","name":"SPLC"}]}'
          % (title, published or ago(1), description))
    content = ('<div class="entry-content"><p>%s</p><nav>menu</nav>'
               '<div class="splc-related-content">Related stories</div>'
               '<div class="wp-block-splc-newsletter">Sign up</div><script>x()</script></div>' % PARA)
    return ('<html><head><title>T</title><script type="application/ld+json">%s</script>'
            '<meta property="og:title" content="OG title"/>'
            '<meta property="article:modified_time" content="%s"/></head><body>'
            '<div class="topper-watch__details">%s</div>%s</body></html>'
            % (ld, ago(0), header, content if body else "<main>nothing</main>"))


class FakeResp:
    """A requests response with a status and a body."""

    def __init__(self, status, body=b""):
        self.status_code = status
        self.content = body if isinstance(body, bytes) else body.encode("utf-8")
        self.text = self.content.decode("utf-8")


def connector(monkeypatch):
    """Input: monkeypatch. Output: a dry-run connector that never sleeps."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    return SplcConnector(dry_run=True)


# ---------------------------------------------------------------- parsing

def test_post_type_and_article_urls():
    assert extract_post_type(f"{BASE}/splc_hatewatch-sitemap33.xml") == "splc_hatewatch"
    assert extract_post_type(f"{BASE}/splc_press-sitemap.xml") == "splc_press"
    assert extract_post_type(f"{BASE}/page-sitemap.xml") is None
    assert is_article_url(f"{BASE}/resources/hatewatch/some-slug/")
    assert is_article_url(f"{BASE}/presscenter/some-release/")
    assert not is_article_url(f"{BASE}/resources/hatewatch/")          # listing page
    assert not is_article_url(f"{BASE}/zh/resources/hatewatch/x/")     # language variant
    assert not is_article_url(f"{BASE}/es/presscenter/x/")
    assert not is_article_url(f"{BASE}/presscenter/")
    assert not is_article_url(f"{BASE}/donate/")


def test_dates_and_description():
    assert parse_published_iso("2026-11-20T17:07:40+00:00") == "2026-11-20T17:07:40+00:00"
    assert parse_published_iso("2026-11-20T12:00:00-05:00") == "2026-11-20T17:00:00+00:00"
    assert parse_published_iso(None, "bad", "1970-01-01T00:00:00Z", "2026-01-02") == "2026-01-02T00:00:00+00:00"
    assert parse_published_iso(None, "") is None
    assert build_description("Hatewatch", "Text") == "[Hatewatch] Text"
    assert build_description("Hatewatch", "") == "[Hatewatch]"
    assert build_description("", "Text") == "Text"


def test_sitemap_parsing():
    idx = parse_sitemap_index(index_xml(("splc_hatewatch-sitemap.xml", ago(1)),
                                        ("page-sitemap.xml", ago(1)),
                                        ("splc_press-sitemap7.xml", ago(2))))
    assert [(u.rsplit("/", 1)[-1], t) for u, t, _lm in idx] == [
        ("splc_hatewatch-sitemap.xml", "splc_hatewatch"), ("splc_press-sitemap7.xml", "splc_press")]
    urls = parse_sub_sitemap(urlset_xml(("resources/hatewatch/a/", ago(1)), ("zh/resources/hatewatch/", ago(1)),
                                        ("resources/hatewatch/b/", None)))
    assert urls == [(f"{BASE}/resources/hatewatch/a/", ago(1)), (f"{BASE}/resources/hatewatch/b/", None)]


def test_article_page_parsing():
    page = parse_article_page(article_html(published="2026-11-20T17:07:40+00:00"))
    assert page["title"] == "Group rallies in Ohio"
    assert page["description"] == "A short & clear summary."
    assert page["published"] == "2026-11-20T17:07:40+00:00"
    assert page["author"] == "Hatewatch Staff"
    assert page["text"] == PARA
    assert "Related stories" not in page["html"] and "Sign up" not in page["html"] and "menu" not in page["html"]
    bare = parse_article_page(article_html(header="", body=False))
    assert bare["html"] is None and bare["author"] is None


# ---------------------------------------------------------------- window walk

def test_fetch_items_reads_only_the_window(monkeypatch):
    c = connector(monkeypatch)
    replies = {
        f"{BASE}/sitemap_index.xml": FakeResp(200, index_xml(
            ("splc_hatewatch-sitemap.xml", ago(1)),
            ("splc_hatewatch-sitemap2.xml", ago(400)),       # old sitemap: never read
            ("splc_press-sitemap7.xml", ago(2)),
            ("splc_story-sitemap19.xml", ago(1)))),
        f"{BASE}/splc_hatewatch-sitemap.xml": FakeResp(200, urlset_xml(
            ("resources/hatewatch/new/", ago(1)), ("resources/hatewatch/old/", ago(90)))),
        f"{BASE}/splc_press-sitemap7.xml": FakeResp(200, urlset_xml(
            ("presscenter/release/", ago(2)), ("resources/hatewatch/new/", ago(1)))),
        f"{BASE}/splc_story-sitemap19.xml": FakeResp(503),
        f"{BASE}/resources/hatewatch/new/": FakeResp(200, article_html()),
        f"{BASE}/presscenter/release/": FakeResp(404),
    }
    asked = []

    def get(url, timeout=0):
        asked.append(url)
        return replies[url]

    c.session.get = get
    items = c.fetch_items()
    assert f"{BASE}/splc_hatewatch-sitemap2.xml" not in asked
    assert f"{BASE}/resources/hatewatch/old/" not in asked
    assert [i["url"] for i in items] == [f"{BASE}/resources/hatewatch/new/", f"{BASE}/presscenter/release/"]
    assert items[0]["post_type"] == "splc_hatewatch" and items[0]["page"]["author"] == "Hatewatch Staff"
    assert c.skip_reason(items[0]) is None
    assert c.skip_reason(items[1]) == "article page unavailable (HTTP 404)"
    assert c.describe_cycle(items) == "2/3 sub-sitemaps in window read, 2 article pages loaded"


def test_index_failure_skips_the_cycle(monkeypatch):
    c = connector(monkeypatch)
    c.session.get = lambda url, timeout=0: FakeResp(500)
    assert c.fetch_items() is None


def test_stale_page_and_missing_body_are_skipped(monkeypatch):
    c = connector(monkeypatch)
    stale = {"url": f"{BASE}/resources/hatewatch/x/", "lastmod": ago(1), "post_type": "splc_hatewatch",
             "page": parse_article_page(article_html(published=ago(40))), "error": None}
    assert c.skip_reason(stale).startswith("stale")
    empty = dict(stale, page=parse_article_page(article_html(body=False)))
    assert c.skip_reason(empty) == "no article content container"


# ---------------------------------------------------------------- end to end

def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    c = connector(monkeypatch)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    url = f"{BASE}/resources/hatewatch/group-rallies/"
    items = [
        {"url": url, "lastmod": ago(0), "post_type": "splc_hatewatch",
         "page": parse_article_page(article_html()), "error": None},
        {"url": f"{BASE}/resources/hatewatch/old/", "lastmod": ago(0), "post_type": "splc_hatewatch",
         "page": parse_article_page(article_html(published=ago(30))), "error": None},
    ]
    attach = []
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 1
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id(url)
    assert rep["name"] == "Group rallies in Ohio"
    assert rep["description"] == "[Hatewatch] A short & clear summary."
    assert PARA in render.call_args.args[0] and "Related stories" not in render.call_args.args[0]
    assert render.call_args.kwargs["byline"]["author"] == "Hatewatch Staff"
    assert render.call_args.kwargs["byline"]["publisher"] == "Southern Poverty Law Center"
    assert attach[0][2] == "splc-group-rallies.pdf"
