"""Offline tests for the Hungarian Conservative connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the REST window, the body cleaning, the live-page fallback,
the byline and description, and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import main  # sets sys.path for microservices
from main import (
    HungarianConservativeConnector,
    _build_description,
    _clean_body,
    _extract_live_content,
    _post_title,
    _published_iso,
    _seo_author,
    _strip_html,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import MAX_DESCRIPTION_CHARS, report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
PARA = "<p>" + " ".join(["Budapest set out its position on the European budget."] * 6) + "</p>"
SELF_EMBED = ('<figure class="wp-block-embed is-type-wp-embed is-provider-hungarian-conservative">'
              '<div>Related article teaser</div></figure>')
BODY = PARA + SELF_EMBED + '<div class="adsense-middle-container">ad</div><script>x()</script>' + PARA


def post(pid, body=BODY, age_days=1, author=7, seo=None, title="Budget &amp; Brussels"):
    """Input: id and fields. Output: a REST post dict shaped like the WordPress API."""
    when = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S")
    p = {"id": pid, "date_gmt": when, "modified_gmt": when,
         "link": f"https://www.hungarianconservative.com/articles/politics/post-{pid}/",
         "title": {"rendered": title}, "excerpt": {"rendered": "<p>Short summary.</p>"},
         "content": {"rendered": body}, "author": author, "categories": [88]}
    if seo is not None:
        p["yoast_head_json"] = seo
    return p


class FakeResp:
    """Input: status, JSON data, optional total and text. Output: a requests-like response."""

    def __init__(self, status, data=None, total=None, text=""):
        self.status_code, self._data, self.text = status, data, text
        self.headers = {"X-WP-Total": str(total)} if total is not None else {}

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def connector():
    """Input: none. Output: a dry-run connector with lookups preloaded (no network)."""
    c = HungarianConservativeConnector(dry_run=True)
    c.wp_authors = {7: "Jane Example"}
    c.wp_categories = {88: "POLITICS"}
    c.lookups_loaded = True
    return c


# ---------------------------------------------------------------- helpers

def test_strip_html_and_title():
    assert _strip_html("<p>Hello <b>world</b></p>") == "Hello world"
    assert _strip_html("&amp; &lt;tag&gt;") == "& <tag>"
    assert _strip_html(None) == ""
    assert _post_title({"title": {"rendered": "<b>Bold &amp; Title</b>"}}) == "Bold & Title"
    assert _post_title({}) == "" and _post_title({"title": None}) == ""


def test_published_iso():
    assert _published_iso({"date_gmt": "2024-06-15T10:30:00"}) == "2024-06-15T10:30:00+00:00"
    assert _published_iso({"date_gmt": None, "modified_gmt": "2024-07-01T12:00:00"}).startswith("2024-07-01")
    assert _published_iso({"date_gmt": "not-a-date", "modified_gmt": "2024-07-01T12:00:00"}).startswith("2024-07-01")
    assert _published_iso({"date_gmt": "1999-01-01T00:00:00"}) is None
    assert _published_iso({}) is None


def test_clean_body_strips_site_furniture():
    cleaned, text = _clean_body(BODY)
    assert "is-provider-hungarian-conservative" not in cleaned
    assert "adsense-middle-container" not in cleaned and "<script" not in cleaned
    assert "<html" not in cleaned and "<body" not in cleaned
    assert text.startswith("Budapest set out") and "teaser" not in text
    assert _clean_body("") == ("", "")


def test_extract_live_content():
    page = ('<html><body><div class="elementor-widget-theme-post-content">'
            '<div class="elementor-widget-container"><p>Article body here.</p>'
            '<div class="hc-donation-box">donate</div></div></div></body></html>')
    inner = _extract_live_content(page)
    assert "Article body here." in inner
    assert "donate" not in _clean_body(inner)[1]
    assert "Fallback" in _extract_live_content('<div class="entry-content"><p>Fallback</p></div>')
    assert "Tag" in _extract_live_content("<article><p>Tag</p></article>")
    assert _extract_live_content("<div>no article</div>") is None


def test_byline_and_description():
    assert _seo_author({"yoast_head_json": {"author": "A. Writer"}}) == "A. Writer"
    assert _seo_author({"yoast_head_json": {"twitter_misc": {"Written by": "B. Writer"}}}) == "B. Writer"
    assert _seo_author({}) == ""
    assert _build_description("Summary.", "Jane Example") == "By Jane Example. Summary."
    assert _build_description("", "Jane Example") == "By Jane Example."
    assert _build_description("Summary.", "") == "Summary."
    assert _build_description("x" * 5000, "") == "x" * MAX_DESCRIPTION_CHARS


# ---------------------------------------------------------------- articles

def test_article_from_post():
    c = connector()
    a = c.build_article(post(1))
    assert a["url"].endswith("/post-1/") and a["title"] == "Budget & Brussels"
    assert a["summary"] == "By Jane Example. Short summary."
    assert a["byline"] == {"author": "Jane Example"}
    assert "is-provider-hungarian-conservative" not in a["html"]
    assert a["text"].startswith("Budapest set out") and len(a["text"]) > 200
    # Users endpoint unreadable: the SEO author is used instead.
    c.wp_authors = {}
    a = c.build_article(post(2, seo={"twitter_misc": {"Written by": "Doug Example"}}))
    assert a["summary"].startswith("By Doug Example.")
    assert c.describe_cycle([post(1)]) == "categories: ['POLITICS']"


def test_thin_rest_body_uses_live_page():
    c = connector()
    page = ('<html><body><div class="entry-content">' + PARA +
            '<div class="hc-donation-box">donate</div></div></body></html>')
    with patch.object(c.session, "get", return_value=FakeResp(200, text=page)) as get:
        a = c.build_article(post(3, body="<p>Too short.</p>"))
    assert get.call_args.args[0].endswith("/post-3/")
    assert a["text"].startswith("Budapest set out") and "donate" not in a["html"]
    with patch.object(c.session, "get", return_value=FakeResp(404)):
        a = c.build_article(post(4, body="<p>Too short.</p>"))
    assert a["text"] == "Too short."


# ---------------------------------------------------------------- REST window

def test_fetch_reads_the_window_oldest_first_across_pages(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = connector()
    c.per_page = 2
    calls = []

    def fake_get(url, params=None, timeout=None):
        calls.append(dict(params))
        return FakeResp(200, {1: [post(1), post(2)], 2: [post(3)]}[params["page"]])

    with patch.object(c.session, "get", side_effect=fake_get):
        items = c.fetch_items(now=NOW)
    assert [p["id"] for p in items] == [1, 2, 3]
    assert calls[0]["order"] == "asc" and calls[0]["orderby"] == "date"
    assert calls[0]["after"] == (NOW - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S")
    assert "content" in calls[0]["_fields"] and "categories" not in calls[0]


def test_fetch_failure_on_first_page_is_none_later_keeps_pages(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = connector()
    with patch.object(c.session, "get", return_value=FakeResp(500)):
        assert c.fetch_items(now=NOW) is None
    c.per_page = 1
    with patch.object(c.session, "get", side_effect=[FakeResp(200, [post(1)]), FakeResp(503)]):
        assert [p["id"] for p in c.fetch_items(now=NOW)] == [1]


def test_lookups_are_loaded_once_and_tolerate_403():
    c = HungarianConservativeConnector(dry_run=True)

    def fake_get(url, params=None, timeout=None):
        if url.endswith("/users"):
            return FakeResp(403)
        if url.endswith("/categories"):
            return FakeResp(200, [{"id": 5, "name": "CULTURE &amp; SOCIETY"}])
        return FakeResp(200, [])

    with patch.object(c.session, "get", side_effect=fake_get) as get:
        c.fetch_items(now=NOW)
        c.fetch_items(now=NOW)
    assert c.wp_authors == {} and c.wp_categories == {5: "CULTURE & SOCIETY"}
    assert sum(1 for call in get.call_args_list if call.args[0].endswith("/users")) == 1


# ---------------------------------------------------------------- end to end

def test_one_run_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = connector()
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    c.helper.existing.add(report_id(post(3)["link"]))
    attach = []
    with patch.object(c, "fetch_items", return_value=[post(1), post(2, age_days=30), post(3)]), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 1 and counts["present"] == 1
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id("https://www.hungarianconservative.com/articles/politics/post-1/")
    assert rep["name"] == "Budget & Brussels" and rep["description"].startswith("By Jane Example.")
    assert rep["update"] is False
    html_sent = render.call_args.args[0]
    assert "Budapest set out" in html_sent and "is-provider-hungarian-conservative" not in html_sent
    assert render.call_args.kwargs["byline"]["author"] == "Jane Example"
    assert render.call_args.kwargs["byline"]["publisher"] == "Hungarian Conservative"
    assert attach[0][2] == "hungarian-conservative-post-1.pdf"
