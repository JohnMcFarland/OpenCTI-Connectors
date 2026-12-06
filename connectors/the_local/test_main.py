"""Offline tests for The Local connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the tag-feed discovery and merge, the page parsing, the
promotion rule, the members-only skip, the article and one item end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from main import (  # sets sys.path for microservices
    TheLocalConnector,
    _split,
    parse_page,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
PARA = "<p>" + " ".join(["Police in Zurich arrested six people in a counter-terrorism operation."] * 6) + "</p>"


def rss(links):
    """Input: list of (url, title, age_days). Output: RSS bytes shaped like a tag feed."""
    items = "".join(
        f"<item><title>{t}</title><link>{u}</link><guid>{u}</guid><description>Dek of {t}.</description>"
        f"<pubDate>{(NOW - timedelta(days=a)).strftime('%a, %d %b %Y %H:%M:%S +0000')}</pubDate></item>"
        for u, t, a in links)
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>The Local</title>{items}</channel></rss>'.encode()


def page(title="Six arrests in Switzerland", body=PARA, tier="metered", age_days=1):
    """Input: fields. Output: an article page shaped like the site's."""
    pub = (NOW - timedelta(days=age_days)).isoformat()
    return f"""<html><head>
<meta property="og:title" content="{title}">
<meta property="og:description" content="Swiss police arrested six people.">
<meta property="article:published_time" content="{pub}">
<meta property="og:article:author" content="Jane Reporter">
<meta property="article:content_tier" content="{tier}">
</head><body><h1>{title}</h1><div class="article-single__content cXenseParse paywall">{body}
<div class="tl-newsletter-form"><p>Sign up to our newsletter</p><form><input></form></div>
<div class="tl-ad-container"><span class="tl-ad-heading">Advertisement</span></div>
</div></body></html>"""


U1 = "https://www.thelocal.ch/20261204/counter-terrorism-six-arrests"
U2 = "https://www.thelocal.ch/20261204/swiss-immigration-fee"
U3 = "https://www.thelocal.ch/20261205/swiss-german-word-of-the-day-x"
U4 = "https://www.thelocal.ch/20240101/old-story"


def connector(monkeypatch, editions="ch", tags="crime,immigration"):
    """Input: settings. Output: a dry-run connector with sleeps disabled."""
    monkeypatch.setenv("THE_LOCAL_EDITIONS", editions)
    monkeypatch.setenv("THE_LOCAL_TAGS", tags)
    monkeypatch.setattr("main.time.sleep", lambda s: None)
    return TheLocalConnector(dry_run=True)


def fake_get(feeds, pages):
    """Input: url->feed bytes and url->page html. Output: a session.get replacement."""
    def get(url, timeout=None):
        if url in feeds:
            return MagicMock(content=feeds[url], raise_for_status=MagicMock())
        if url in pages:
            return MagicMock(text=pages[url], raise_for_status=MagicMock())
        raise OSError(f"no fake for {url}")
    return get


def test_settings_defaults(monkeypatch):
    monkeypatch.delenv("THE_LOCAL_EDITIONS", raising=False)
    c = TheLocalConnector(dry_run=True)
    assert c.editions == ["se", "de", "fr", "dk", "it", "es", "at", "ch", "no"]
    assert c.tags == ["crime", "immigration"]
    assert c.feed_url("se", "crime") == "https://feeds.thelocal.com/rss/se/crime"
    assert _split(" SE, de,se ,") == ["se", "de"]


def test_discovery_merges_tags_and_loads_only_fresh(monkeypatch):
    c = connector(monkeypatch)
    feeds = {c.feed_url("ch", "crime"): rss([(U1, "Six arrests", 1), (U4, "Old", 400)]),
             c.feed_url("ch", "immigration"): rss([(U1, "Six arrests", 1), (U2, "Fee", 2),
                                                   (U3, "Word of the day", 1)])}
    pages = {U1: page(), U2: page(title="Fee", tier="locked")}
    with patch.object(c.session, "get", side_effect=fake_get(feeds, pages)) as get:
        items = c.fetch_items()
    by_url = {i["url"]: i for i in items}
    assert set(by_url) == {U1, U2, U3, U4}
    assert by_url[U1]["tags"] == ["crime", "immigration"] and by_url[U1]["edition"] == "ch"
    assert "page" in by_url[U1] and "page" in by_url[U2]
    assert "page" not in by_url[U3] and "page" not in by_url[U4]     # promo and stale: never loaded
    assert get.call_count == 4


def test_all_feeds_failed_is_none_one_failed_is_ok(monkeypatch):
    c = connector(monkeypatch)
    with patch.object(c.session, "get", side_effect=OSError("down")):
        assert c.fetch_items() is None
    feeds = {c.feed_url("ch", "crime"): rss([(U1, "Six arrests", 1)])}
    with patch.object(c.session, "get", side_effect=fake_get(feeds, {U1: page()})):
        items = c.fetch_items()
    assert len(items) == 1 and c.feeds_failed == 1


def test_parse_page():
    p = parse_page(page())
    assert p["title"] == "Six arrests in Switzerland" and p["author"] == "Jane Reporter"
    assert p["tier"] == "metered" and p["published"].endswith("+00:00")
    assert "Police in Zurich" in p["html"]
    for gone in ("newsletter", "Advertisement", "<form"):
        assert gone not in p["html"], gone
    assert parse_page("<html></html>")["html"] == ""


def test_skip_reasons(monkeypatch):
    c = connector(monkeypatch)
    base = {"url": U1, "title": "Six arrests", "feed_published": NOW.isoformat(), "edition": "ch",
            "tags": ["crime"]}
    assert c.skip_reason(dict(base, page=parse_page(page()))) is None
    assert c.skip_reason(dict(base, url=U3)) == "publisher promotion"
    assert c.skip_reason(dict(base, url="https://www.thelocal.se/x/inside-sweden-behind-the-scenes")) == \
        "publisher promotion"
    assert c.skip_reason(dict(base, error="503")) == "article page unavailable (503)"
    assert c.skip_reason(dict(base, page=parse_page(page(body="<p>Short.</p>", tier="locked")))) == \
        "members-only, no usable body"
    assert c.skip_reason(dict(base, page=parse_page(page(body="<p>Short.</p>")))) == "no usable body"
    assert c.skip_reason(dict(base, page=parse_page(page(age_days=20)))).startswith("stale")


def test_build_article(monkeypatch):
    c = connector(monkeypatch)
    item = {"url": U1, "title": "feed title", "feed_published": NOW.isoformat(), "edition": "ch",
            "tags": ["crime", "immigration"], "summary": "feed dek", "page": parse_page(page())}
    a = c.build_article(item)
    assert a["title"] == "Six arrests in Switzerland"
    assert a["summary"] == ("The Local (ch). Tags: crime, immigration. By Jane Reporter. "
                            "Swiss police arrested six people.")
    assert a["text"].startswith("Police in Zurich") and len(a["text"]) > 200
    assert a["byline"] == {"author": "Jane Reporter"}


def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = connector(monkeypatch)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    base = {"title": "t", "feed_published": NOW.isoformat(), "edition": "ch", "tags": ["crime"]}
    items = [dict(base, url=U1, page=parse_page(page())),
             dict(base, url=U2, page=parse_page(page(body="<p>x</p>", tier="locked"))),
             dict(base, url=U3)]
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    assert c.helper.created[0]["stix_id"] == report_id(U1)
    assert "Police in Zurich" in render.call_args.args[0]
    assert attach[0][2] == "the-local-counter-terrorism-six-arrests.pdf"
