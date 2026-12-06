"""Offline tests for the Policy Exchange connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover sitemap parsing and the lastmod window, page parsing, the
topic scope, the promotion rule, build_article, the skip reasons and one run
end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import (
    DEFAULT_PROMO_EXCLUDE,
    DEFAULT_SCOPE_REGEX,
    PolicyExchangeConnector,
    _compile,
    in_scope,
    in_window,
    is_promotion,
    parse_page,
    parse_sitemap,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://policyexchange.org.uk"
SUMMARY = " ".join(["This research note finds that most small-boat migrants arriving in the UK "
                    "continue to be younger men."] * 3)
OTHER = " ".join(["Successive governments have framed the rollout of solar and wind as a path to growth."] * 3)


def day(age_days):
    """Input: age in days. Output: that day as 'Month D, YYYY'."""
    d = NOW - timedelta(days=age_days)
    return f"{d.strftime('%B')} {d.day}, {d.year}"


def widget(kind, inner):
    """Input: widget type and inner HTML. Output: one Elementor widget div."""
    return (f'<div class="elementor-element elementor-widget" data-widget_type="{kind}">'
            f'<div class="elementor-widget-container">{inner}</div></div>')


def page(title, body, age_days=1, subtitle="", pdf="/wp-content/uploads/Report.pdf"):
    """Input: page fields. Output: a publication page as HTML text."""
    parts = [widget("heading.default", f"<h1>{title}</h1>")]
    if subtitle:
        parts.append(widget("heading.default", f"<h2>{subtitle}</h2>"))
    parts += [widget("text-editor.default", day(age_days)),
              widget("button.default", f'<a href="{pdf}">Download Publication</a>'),
              widget("text-editor.default", f"<p>{body}</p>"),
              widget("heading.default", "<h2>Related Publications</h2>"),
              widget("posts.cards", "<article>Other publication Read More</article>"),
              widget("text-editor.default", "<p>" + "Join our mailing list for updates. " * 3 + "</p>")]
    return (f'<html><head><meta property="og:title" content="{title} - Policy Exchange"/>'
            '<script type="application/ld+json">{"@graph":[{"@type":"WebPage",'
            '"datePublished":"2020-01-01T10:00:00+00:00"}]}</script></head><body>'
            + "".join(parts) + "</body></html>")


def sitemap(entries):
    """Input: (loc, lastmod) pairs. Output: a sitemap XML document as bytes."""
    urls = "".join(f"<url><loc>{loc}</loc><lastmod>{lm}</lastmod></url>" for loc, lm in entries)
    return ('<?xml version="1.0" encoding="UTF-8"?><urlset '
            'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + urls + "</urlset>").encode("utf-8")


def iso(age_days):
    """Input: age in days. Output: an ISO 8601 lastmod string."""
    return (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S+00:00")


PAGES = {
    f"{BASE}/publication/small-boats/": page("An Ongoing Emergency", SUMMARY, subtitle="Britain's Small-Boats Crisis"),
    f"{BASE}/publication/china-trap/": page("The China Trap", OTHER),
    f"{BASE}/publication/old-policing/": page("Policing Reform", SUMMARY, age_days=40),
    f"{BASE}/publication/broken/": None,
}
SITEMAP = sitemap([
    (f"{BASE}/publication/ancient/", "2020-05-01T10:00:00+00:00"),
    (f"{BASE}/publication/small-boats/", iso(1)),
    (f"{BASE}/publication/china-trap/", iso(2)),
    (f"{BASE}/publication/old-policing/", iso(1)),
    (f"{BASE}/publication/broken/", iso(1)),
])


class FakeResp:
    """Input: status and body. Output: a requests-like response."""

    def __init__(self, status, content=b""):
        self.status_code, self.content = status, content
        self.text = content.decode("utf-8", "replace")

    def raise_for_status(self):
        """Input: none. Process: raise on a non-2xx status. Output: None."""
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def fake_get(url, timeout=None):
    """Input: a URL. Output: the sitemap, a page, or a 500 for the broken page."""
    if url.endswith("-sitemap.xml"):
        return FakeResp(200, SITEMAP)
    body = PAGES.get(url)
    return FakeResp(500) if body is None else FakeResp(200, body.encode("utf-8"))


def test_sitemap_and_window():
    """Input: none. Process: sitemap parsing and lastmod window. Output: asserts."""
    entries = parse_sitemap(SITEMAP)
    assert len(entries) == 5 and entries[0] == (f"{BASE}/publication/ancient/", "2020-05-01T10:00:00+00:00")
    start = (NOW - timedelta(days=7)).date()
    assert not in_window(entries[0][1], start)
    assert in_window(entries[1][1], start)
    assert in_window(None, start)


def test_parse_page():
    """Input: none. Process: widgets up to the Related block. Output: asserts."""
    p = parse_page(PAGES[f"{BASE}/publication/small-boats/"], f"{BASE}/publication/small-boats/")
    assert p["title"] == "An Ongoing Emergency" and p["subtitle"] == "Britain's Small-Boats Crisis"
    assert p["published"] == (NOW - timedelta(days=1)).strftime("%Y-%m-%dT00:00:00+00:00")
    assert p["text"] == SUMMARY and "mailing list" not in p["text"]
    assert p["pdf_url"] == f"{BASE}/wp-content/uploads/Report.pdf"
    assert p["summary"] == SUMMARY[:600]
    bare = parse_page('<html><head><meta property="og:title" content="Bare - Policy Exchange"/>'
                      '<script type="application/ld+json">{"datePublished":"2026-01-02T03:04:05Z"}'
                      "</script></head><body></body></html>")
    assert bare["title"] == "Bare" and bare["published"] == "2026-01-02T03:04:05+00:00"


def test_scope_filter():
    """Input: none. Process: title/subtitle and body-count scope. Output: asserts."""
    rx = _compile(DEFAULT_SCOPE_REGEX, "x")
    assert in_scope({"title": "Policing Reform", "subtitle": "", "text": ""}, rx, 3)
    assert in_scope({"title": "An Ongoing Emergency", "subtitle": "Small Boats", "text": ""}, rx, 3)
    assert in_scope({"title": "A Report", "subtitle": "", "text": SUMMARY}, rx, 3)
    assert not in_scope({"title": "The China Trap", "subtitle": "", "text": OTHER}, rx, 3)
    assert in_scope({"title": "The China Trap", "subtitle": "", "text": OTHER}, None, 3)
    with pytest.raises(RuntimeError):
        _compile("(", "POLICY_EXCHANGE_SCOPE_REGEX")


def test_promo_filter():
    """Input: none. Process: promotion regex on title and path. Output: asserts."""
    rx = _compile(DEFAULT_PROMO_EXCLUDE, "x")
    assert is_promotion(f"{BASE}/event/launch/", "Launch", rx)
    assert is_promotion(f"{BASE}/publication/x/", "Research vacancies", rx)
    assert not is_promotion(f"{BASE}/publication/small-boats/", "An Ongoing Emergency", rx)
    assert not is_promotion(f"{BASE}/event/launch/", "Launch", None)


def test_fetch_items_window_and_scope(monkeypatch):
    """Input: none. Process: fetch with fakes. Output: asserts."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = PolicyExchangeConnector(dry_run=True)
    calls = []
    monkeypatch.setattr(c.session, "get", lambda url, timeout=None: calls.append(url) or fake_get(url))
    items = c.fetch_items(now=NOW)
    assert f"{BASE}/publication/ancient/" not in calls                 # outside the lastmod window
    assert [i["url"].rstrip("/").rsplit("/", 1)[-1] for i in items] == ["small-boats", "old-policing", "broken"]
    assert items[2]["error"] == "HTTP 500" and items[2]["page"] is None
    assert c.describe_cycle(items) == "5 sitemap entries, 4 inside the 7-day window loaded, 3 in topic scope"
    monkeypatch.setattr(c.session, "get", lambda url, timeout=None: FakeResp(503))
    assert c.fetch_items(now=NOW) is None


def test_build_article_and_skip_reasons(monkeypatch):
    """Input: none. Process: build and skip on fetched items. Output: asserts."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = PolicyExchangeConnector(dry_run=True)
    monkeypatch.setattr(c.session, "get", fake_get)
    items = c.fetch_items(now=NOW)
    a = c.build_article(items[0])
    assert a["title"] == "An Ongoing Emergency: Britain's Small-Boats Crisis"
    assert a["url"] == f"{BASE}/publication/small-boats/" and a["text"] == SUMMARY
    assert a["extra_refs"] == [("Policy Exchange", f"{BASE}/wp-content/uploads/Report.pdf",
                                "Full publication PDF on policyexchange.org.uk")]
    assert c.skip_reason(items[0]) is None
    assert c.skip_reason(items[1]).startswith("stale")
    assert c.skip_reason(items[2]) == "publication page unavailable (HTTP 500)"
    assert c.skip_reason({"url": f"{BASE}/event/x/", "page": {"title": "Launch",
                          "published": items[0]["page"]["published"]}}) == "publisher promotion"
    assert c.skip_reason({"url": "u", "page": {"title": ""}}) == "no title on page"


def test_one_item_end_to_end(monkeypatch):
    """Input: none. Process: process() with a fake helper. Output: asserts."""
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = PolicyExchangeConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    monkeypatch.setattr(c.session, "get", fake_get)
    attach = []
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id(f"{BASE}/publication/small-boats/")
    assert rep["name"] == "An Ongoing Emergency: Britain's Small-Boats Crisis"
    assert SUMMARY in render.call_args.args[0]
    assert attach[0][2] == "policy-exchange-small-boats.pdf"
