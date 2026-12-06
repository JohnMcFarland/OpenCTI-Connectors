"""Offline tests for the Bellingcat connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the archive walk, the page metadata, the earlier-version
check and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import main  # sets sys.path for microservices
from main import BellingcatConnector, _clean_title, _url_date, extract_body_text, parse_article_meta
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.bellingcat.com"


def day_path(age_days):
    """Input: age in days. Output: the YYYY/MM/DD permalink part for that date."""
    return (NOW - timedelta(days=age_days)).strftime("%Y/%m/%d")


def art_url(slug, age_days, segment="news"):
    """Input: slug, age and first segment. Output: a dated article permalink."""
    return f"{BASE}/{segment}/{day_path(age_days)}/{slug}/"


def listing(*urls):
    """Input: article URLs. Output: archive HTML linking each one twice (card + title)."""
    return "".join(f'<a href="{u}"><img></a><h2><a href="{u.rstrip("/")}">T</a></h2>' for u in urls)


def page(title="Drone Strike in Mali - bellingcat", published=None, ld=None,
         desc="Civilians &amp; a <b>village</b>.", author="Investigations Team", body=""):
    """Input: metadata fields and body HTML. Output: an article page HTML."""
    metas = f'<meta property="og:title" content="{title}" />'
    metas += f'<meta property="og:description" content="{desc}" />'
    metas += f'<meta name="author" content="{author}" />'
    if published:
        metas += f'<meta property="article:published_time" content="{published}" />'
    script = f'<script type="application/ld+json">{ld}</script>' if ld else ""
    return f"<html><head><title>Page</title>{metas}{script}</head><body>{body}</body></html>"


class FakeResp:
    """A requests-like response."""

    def __init__(self, status, text=""):
        self.status_code, self.text = status, text

    def raise_for_status(self):
        """Input: none. Process: raise on 4xx/5xx. Output: None."""
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def fake_get(pages):
    """Input: {url: (status, text)}. Output: a session.get stand-in (unknown URL = 404)."""
    def _get(url, timeout=None):
        status, text = pages.get(url, (404, ""))
        return FakeResp(status, text)
    return _get


def connector(monkeypatch, archives="/category/news/,/tag/open-source-in-short/"):
    """Input: archive setting. Output: a dry-run connector with no sleeping."""
    monkeypatch.setenv("BELLINGCAT_ARCHIVES", archives)
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    return BellingcatConnector(dry_run=True)


def test_title_url_date_and_meta():
    assert _clean_title("Drone Strike in Mali - bellingcat") == "Drone Strike in Mali"
    assert _clean_title("A | Bellingcat") == "A"
    assert _url_date(f"{BASE}/news/2026/12/05/x/").isoformat() == "2026-12-05"
    assert _url_date(f"{BASE}/about/") is None
    m = parse_article_meta(page(published="2026-12-05T15:58:33+00:00"))
    assert m == {"title": "Drone Strike in Mali", "description": "Civilians & a village .",
                 "published": "2026-12-05T15:58:33+00:00", "author": "Investigations Team",
                 "text": ""}
    ld = '{"@graph": [{"@type": "WebPage"}, {"datePublished": "2026-12-01T10:00:00+00:00"}]}'
    assert parse_article_meta(page(ld=ld))["published"] == "2026-12-01T10:00:00+00:00"
    assert parse_article_meta(page(ld="{not json"))["published"] is None
    assert parse_article_meta(page(title=""))["title"] == "Page"


BODY = ('<main><nav>Menu</nav><div class="singular__content">'
        '<div class="singular__content__text__title">Title</div>'
        '<div class="singular__content__text__content"><p>First   paragraph,<br>with a break.</p>'
        '<div class="wp-block-bellingcat-related-article-block"><div><p>Related card</p></div></div>'
        '<script>var x = 1;</script><figure><img src="a.jpg"><figcaption>Caption</figcaption></figure>'
        '<p>Last &amp; final.</p></div>'
        '<div class="singular__related__posts">More posts</div></div></main><footer>Foot</footer>')


def test_body_text():
    assert extract_body_text(BODY) == "First paragraph, with a break. Caption Last & final."
    # fallback containers: .singular__content, then main
    assert extract_body_text(BODY.replace("singular__content__text__content", "x")) ==         "Title First paragraph, with a break. Caption Last & final."
    assert extract_body_text("<main><p>Only main</p></main>") == "Only main"
    assert extract_body_text("<div>none</div>") == ""
    assert parse_article_meta(page(body=BODY))["text"].startswith("First paragraph")


def test_extract_urls_any_segment_and_host_only(monkeypatch):
    c = connector(monkeypatch)
    a, b = art_url("one", 1), art_url("two", 2, segment="resources")
    other = "https://example.com/news/2026/12/01/x/"
    assert c.extract_article_urls(listing(a, b) + f'<a href="{other}">') == [a, b]


def test_walk_stops_at_stale_page_and_merges_archives(monkeypatch):
    c = connector(monkeypatch)
    fresh, fresh2, old = art_url("fresh", 1), art_url("fresh2", 2), art_url("old", 60)
    older = art_url("older", 90)
    pages = {
        f"{BASE}/category/news/": (200, listing(fresh, old)),
        f"{BASE}/category/news/page/2/": (200, listing(fresh2, older)),
        f"{BASE}/category/news/page/3/": (200, listing(art_url("x", 120))),
        f"{BASE}/category/news/page/4/": (200, listing(art_url("y", 150))),
        f"{BASE}/tag/open-source-in-short/": (200, listing(fresh, older)),
        fresh: (200, page(published=(NOW - timedelta(days=1)).isoformat())),
        fresh2: (500, ""),
    }
    c.session.get = fake_get(pages)
    items = c.fetch_items()
    urls = [i["url"] for i in items]
    # page 3 has nothing in the window, so page 4 is never read
    assert urls == [fresh, old, fresh2, older, art_url("x", 120)]
    by = {i["url"]: i for i in items}
    assert by[fresh]["meta"]["title"] == "Drone Strike in Mali"
    assert by[old]["meta"] is None and c.skip_reason(by[old]).startswith("stale")
    assert c.skip_reason(by[fresh2]).startswith("article page unavailable")
    assert c.skip_reason(by[fresh]) is None
    assert c.describe_cycle(items) == "5 unique URLs from 2 archives, 2 article pages loaded"


def test_fetch_fails_only_when_no_archive_readable(monkeypatch):
    c = connector(monkeypatch)
    c.session.get = fake_get({})
    assert c.fetch_items() is None
    c.session.get = fake_get({f"{BASE}/tag/open-source-in-short/": (200, listing(art_url("a", 40)))})
    assert [i["url"] for i in c.fetch_items()] == [art_url("a", 40)]


def test_article_fields(monkeypatch):
    c = connector(monkeypatch)
    url = art_url("drone-strike", 1)
    item = {"url": url, "url_date": None, "error": None,
            "meta": {"title": "", "description": "Desc", "published": "2026-12-05T10:00:00+00:00",
                     "author": "Team"}}
    a = c.build_article(item)
    assert a["title"] == "drone-strike" and a["summary"] == "Desc" and a["text"] == "Desc"
    item["meta"]["text"] = "Body words here."
    assert c.build_article(item)["text"] == "Body words here." and c.build_article(item)["summary"] == "Desc"
    assert a["published"] == "2026-12-05T10:00:00+00:00"
    assert a["selectors"] == main.CONTENT_SELECTORS and a["strip"] == main.STRIP_SELECTORS
    assert a["byline"] == {"author": "Team"} and a["headers"]["User-Agent"] == main.BROWSER_UA


def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    c = connector(monkeypatch)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    new, legacy = art_url("new-story", 1), art_url("legacy-story", 2)
    c.helper.api.external_reference.read = lambda filters: (
        {"id": "ref-1"} if filters["filters"][0]["values"] == [legacy] else None)
    pages = {
        f"{BASE}/category/news/": (200, listing(new, legacy, art_url("old", 30))),
        new: (200, page(published=(NOW - timedelta(days=1)).isoformat())),
        legacy: (200, page(published=(NOW - timedelta(days=2)).isoformat())),
    }
    c.session.get = fake_get(pages)
    attach = []
    with patch.object(kit, "render_live_pdf", return_value=b"%PDF") as live, \
         patch.object(kit, "render_html_pdf") as html_pdf, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id(new) and rep["name"] == "Drone Strike in Mali"
    assert rep["description"] == "Civilians & a village ."
    assert not html_pdf.called
    assert live.call_args.args[:3] == (new, "Drone Strike in Mali", "Bellingcat")
    assert live.call_args.kwargs["selectors"] == main.CONTENT_SELECTORS
    assert live.call_args.kwargs["byline"]["publisher"] == "Bellingcat"
    assert attach[0][2] == "bellingcat-new-story.pdf"
