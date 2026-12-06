"""Offline tests for the 404 Media connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the listing walk, the page metadata and body, the
earlier-version check and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from bs4 import BeautifulSoup

import main  # sets sys.path for microservices
from main import (
    FourZeroFourMediaConnector,
    _slug,
    _strip_html,
    extract_content,
    extract_metadata,
    parse_article,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.404media.co"
BODY_WORDS = " ".join(["Police bought access to a location data broker."] * 8)

LISTING_CARD_HTML = """
<html><body>
<div class="post-card">
  <a class="post-card__image" href="/first-article-slug/"><img src="/img/1.jpg"></a>
  <h4 class="post-card__title"><a href="/first-article-slug/">First Article</a></h4>
</div>
<div class="post-card">
  <a class="post-card__image" href="https://www.404media.co/second-article/"><img src="/i.jpg"></a>
  <h4 class="post-card__title"><a href="/second-article/">Second Article</a></h4>
</div>
<nav><a href="/about/">About</a><a href="/tag/tech/">Tech</a></nav>
</body></html>
"""

LISTING_NO_CARDS_HTML = """
<html><body>
<a href="https://www.404media.co/generic-article/">Article</a>
<a href="https://www.404media.co/about/">About</a>
<a href="https://www.404media.co/tag/tech/">Tech Tag</a>
<a href="https://www.404media.co/another-article/">Another</a>
<a href="https://other-site.com/external/">External</a>
</body></html>
"""

ARTICLE_OG_HTML = """
<html><head>
<title>Test Article</title>
<meta property="og:title" content="OG Title &amp; more">
<meta property="og:description" content="OG description text">
<meta property="article:published_time" content="2026-01-15T12:00:00.000Z">
</head><body>
<article class="post">
  <div class="post__content">
    <p>Article body.</p>
    <div class="outpost-pub-container">Subscribe!</div>
    <p>More content.</p>
  </div>
</article>
</body></html>
"""

ARTICLE_JSONLD_HTML = """
<html><head><title>Fallback Title</title></head><body>
<script type="application/ld+json">{"@type": "Article", "datePublished": "2025-06-01T08:30:00.000Z"}</script>
<article class="post"><div class="post__content"><p>Body text.</p></div></article>
</body></html>
"""


def listing(*slugs):
    """Input: article slugs. Output: listing HTML with one Ghost card per slug."""
    cards = "".join(f'<div class="post-card"><a class="post-card__image" href="/{s}/"></a>'
                    f'<h4 class="post-card__title"><a href="/{s}/">{s}</a></h4></div>' for s in slugs)
    return f"<html><body>{cards}</body></html>"


def page(title="Cops Bought Location Data", age_days=1, body=None):
    """Input: fields. Output: article page HTML with OG metadata and a body."""
    published = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    body = f"<p>{BODY_WORDS}</p>" if body is None else body
    return (f'<html><head><meta property="og:title" content="{title}">'
            f'<meta property="og:description" content="Desc &amp; more">'
            f'<meta property="article:published_time" content="{published}"></head>'
            f'<body><article><div class="post__content">{body}'
            f'<div class="outpost-pub-container">Join us</div></div></article></body></html>')


class FakeResp:
    """Minimal requests.Response stand-in."""

    def __init__(self, status, text=""):
        self.status_code, self.text = status, text

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def fake_get(pages):
    """Input: {url: (status, html)}. Output: a session.get replacement (others 404)."""
    def _get(url, timeout=None):
        status, text = pages.get(url, (404, ""))
        return FakeResp(status, text)
    return _get


def connector(monkeypatch):
    """A dry-run connector with no sleeping."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    return FourZeroFourMediaConnector(dry_run=True)


# ---------------------------------------------------------------- helpers

def test_strip_html_and_slug():
    assert _strip_html(None) == "" and _strip_html("") == ""
    assert _strip_html("<p>hello <b>world</b></p>") == "hello world"
    assert _strip_html("a &amp; b &lt; c") == "a & b < c"
    assert _strip_html("  <p> spaced </p>  ") == "spaced"
    assert _slug(f"{BASE}/some-article/") == "some-article"
    assert _slug(f"{BASE}/some-article") == "some-article"
    assert _slug(f"{BASE}/") == "article"


# ---------------------------------------------------------------- listing

def test_extract_urls_card_links(monkeypatch):
    c = connector(monkeypatch)
    assert c.extract_article_urls(LISTING_CARD_HTML) == [
        f"{BASE}/first-article-slug/", f"{BASE}/second-article/"]
    assert c.extract_article_urls("<html><body></body></html>") == []


def test_extract_urls_fallback_filters(monkeypatch):
    c = connector(monkeypatch)
    urls = c.extract_article_urls(LISTING_NO_CARDS_HTML)
    assert urls == [f"{BASE}/generic-article/", f"{BASE}/another-article/"]


def test_walk_stops_at_stale_page_and_reads_each_url_once(monkeypatch):
    c = connector(monkeypatch)
    pages = {
        f"{BASE}/": (200, listing("featured", "new-1")),
        f"{BASE}/page/2/": (200, listing("featured", "new-2", "old-1")),
        f"{BASE}/page/3/": (200, listing("featured", "old-2")),
        f"{BASE}/page/4/": (200, listing("old-3")),
        f"{BASE}/featured/": (200, page(age_days=2)),
        f"{BASE}/new-1/": (200, page(age_days=1)),
        f"{BASE}/new-2/": (200, page(age_days=3)),
        f"{BASE}/old-1/": (200, page(age_days=20)),
        f"{BASE}/old-2/": (200, page(age_days=30)),
    }
    c.session.get = fake_get(pages)
    items = c.fetch_items()
    assert [i["url"].rsplit("/", 2)[-2] for i in items] == ["featured", "new-1", "new-2", "old-1", "old-2"]
    assert c.last_stats == {"pages": 3, "loaded": 5}
    assert c.describe_cycle(items) == "listing pages: 3, articles loaded: 5"


def test_walk_ends_at_404_and_fails_only_on_page_one(monkeypatch):
    c = connector(monkeypatch)
    c.session.get = fake_get({f"{BASE}/": (200, listing("a")), f"{BASE}/a/": (200, page())})
    assert [i["url"] for i in c.fetch_items()] == [f"{BASE}/a/"]
    c.session.get = fake_get({f"{BASE}/": (503, "")})
    assert c.fetch_items() is None


# ---------------------------------------------------------------- article page

def test_metadata_og_and_jsonld():
    meta = extract_metadata(BeautifulSoup(ARTICLE_OG_HTML, "lxml"))
    assert meta == {"title": "OG Title & more", "published": "2026-01-15T12:00:00.000Z",
                    "description": "OG description text"}
    meta = extract_metadata(BeautifulSoup(ARTICLE_JSONLD_HTML, "lxml"))
    assert meta["title"] == "Fallback Title" and meta["published"] == "2025-06-01T08:30:00.000Z"
    meta = extract_metadata(BeautifulSoup("<html><head></head><body></body></html>", "lxml"))
    assert meta == {"title": "", "published": None, "description": ""}


def test_content_container_and_cta_removed():
    content = extract_content(BeautifulSoup(ARTICLE_OG_HTML, "lxml"))
    assert "Article body" in content.get_text() and "More content" in content.get_text()
    assert "Subscribe!" not in content.get_text()
    fallback = extract_content(BeautifulSoup("<article><p>Fallback</p></article>", "lxml"))
    assert "Fallback" in fallback.get_text()
    assert extract_content(BeautifulSoup("<div class='x'>none</div>", "lxml")) is None
    parsed = parse_article(ARTICLE_OG_HTML)
    assert parsed["text"] == "Article body. More content."
    assert parsed["html"].startswith('<div class="post__content">') and "Subscribe!" not in parsed["html"]


def test_article_fields_and_skips(monkeypatch):
    c = connector(monkeypatch)
    url = f"{BASE}/cops-location-data/"
    item = {"url": url, "meta": parse_article(page()), "error": None}
    a = c.build_article(item)
    assert a["title"] == "Cops Bought Location Data" and a["summary"] == "Desc & more"
    assert a["text"] == BODY_WORDS and "Join us" not in a["html"]
    assert c.skip_reason(item) is None
    assert c.skip_reason({"url": url, "meta": None, "error": "HTTPError: 500"}).startswith("article page unavailable")
    assert c.skip_reason({"url": url, "meta": parse_article(page(title="")), "error": None}) == \
        "no title in page metadata"
    assert c.skip_reason({"url": url, "meta": parse_article(page(age_days=30)), "error": None}).startswith("stale")
    no_body = {"url": url, "error": None, "meta": parse_article(
        '<meta property="og:title" content="T"><meta property="article:published_time" content="%s">'
        % NOW.isoformat())}
    assert c.skip_reason(no_body) == "no article content container"


def test_publisher_promotion_skipped(monkeypatch):
    c = connector(monkeypatch)
    promo = {"url": f"{BASE}/support-cyber-journalism/", "error": None,
             "meta": parse_article(page(title="SUPPORT CYBER JOURNALISM"))}
    sale = {"url": f"{BASE}/support-cyber-journalism-with-our-cyber-monday-sale/", "error": None,
            "meta": parse_article(page(title="Our Holiday Offer"))}
    real = {"url": f"{BASE}/cyber-monday-scams/", "error": None,
            "meta": parse_article(page(title="Cyber Monday Scams Target Shoppers"))}
    assert c.skip_reason(promo) == "publisher promotion"
    assert c.skip_reason(sale) == "publisher promotion"  # matched by its slug
    assert c.skip_reason(real) is None
    monkeypatch.setenv("FOUR04MEDIA_PROMO_EXCLUDE", "off")
    assert FourZeroFourMediaConnector(dry_run=True).skip_reason(promo) is None
    monkeypatch.setenv("FOUR04MEDIA_PROMO_EXCLUDE", "([unclosed")
    with pytest.raises(RuntimeError):
        FourZeroFourMediaConnector(dry_run=True)


# ---------------------------------------------------------------- one run

def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    c = connector(monkeypatch)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    new, legacy = f"{BASE}/new-story/", f"{BASE}/legacy-story/"
    c.helper.api.external_reference.read = lambda filters: (
        {"id": "ref-1"} if filters["filters"][0]["values"] == [legacy] else None)
    c.session.get = fake_get({
        f"{BASE}/": (200, listing("new-story", "legacy-story", "old-story")),
        new: (200, page(title="Cops Bought Location Data", age_days=1)),
        legacy: (200, page(title="Older Version Story", age_days=2)),
        f"{BASE}/old-story/": (200, page(age_days=30)),
    })
    attach = []
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "render_live_pdf") as live, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id(new) and rep["name"] == "Cops Bought Location Data"
    assert rep["description"] == "Desc & more" and rep["update"] is False
    assert not live.called
    body = render.call_args.args[0]
    assert BODY_WORDS in body and "Join us" not in body
    assert render.call_args.args[1:4] == ("Cops Bought Location Data", new, "404 Media")
    assert render.call_args.kwargs["byline"]["publisher"] == "404 Media"
    assert attach[0][2] == "404media-new-story.pdf"
