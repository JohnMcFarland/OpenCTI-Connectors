"""Offline tests for the Remix News connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the lower confidence default, the migration/crime scope,
the promotion filter, the REST window, the skip reasons and one run end to
end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import main  # sets sys.path for microservices
from main import RemixNewsConnector, _description, _parse_ids, _published_iso
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
PARA = "<p>" + " ".join(["Police in North Rhine-Westphalia released new figures."] * 8) + "</p>"


def post(pid, cats=(2,), tags=(), age_days=1, title="Duisburg: knife drawn at Christmas market",
         body=PARA, slug=None):
    """Input: id and fields. Output: a dict shaped like a REST listing post."""
    when = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S")
    slug = slug or f"post-{pid}"
    return {"id": pid, "date_gmt": when, "modified_gmt": when, "format": "standard",
            "link": f"https://rmx.news/germany/{slug}/", "slug": slug,
            "title": {"rendered": title}, "categories": list(cats), "tags": list(tags),
            "excerpt": {"rendered": "<p>Figures &amp; context.</p>\n"},
            "content": {"rendered": body}}


class FakeResp:
    """Input: status and JSON data. Output: a minimal requests.Response stand-in."""

    def __init__(self, status, data=None):
        self.status_code, self._data, self.headers = status, data, {}

    def json(self):
        """Input: none. Output: the JSON data."""
        return self._data


# ---------------------------------------------------------------- settings and helpers

def test_confidence_default_is_lower():
    """Input: none. Process: read config.yml through the kit. Output: confidence 30."""
    c = RemixNewsConnector(dry_run=True)
    assert c.confidence == 30
    assert "Partisan outlet" in RemixNewsConnector.AUTHOR_DESCRIPTION


def test_helpers():
    """Input: none. Process: id parsing, dates, excerpt. Output: asserts."""
    assert _parse_ids(" 1, 1751 ,x") == {1, 1751} and _parse_ids("") == set()
    assert _published_iso({"date_gmt": "2026-12-04T11:33:42"}) == "2026-12-04T11:33:42+00:00"
    assert _published_iso({"date_gmt": "1970-01-01T00:00:00"}) is None
    assert _description(post(1)) == "Figures & context."


# ---------------------------------------------------------------- scope and promotion

def test_scope_by_category_tag_or_title():
    """Input: none. Process: each scope rule and the all-off case. Output: asserts."""
    c = RemixNewsConnector(dry_run=True)
    assert c.in_scope(post(1, cats=(1, 2), title="Budget vote"))              # crime category
    assert c.in_scope(post(2, tags=(103072,), title="Budget vote"))           # migrant-crime tag
    assert c.in_scope(post(3, title="Poland: Turkish migrant stabbed in Warsaw"))
    assert not c.in_scope(post(4, title="Romania's energy prices rise again"))
    c.category_ids, c.tag_ids, c.title_scope = set(), set(), None
    assert c.in_scope(post(5, title="Romania's energy prices rise again"))    # all rules off


def test_promotion_filter():
    """Input: none. Process: promotion categories and the regex. Output: asserts."""
    c = RemixNewsConnector(dry_run=True)
    assert c.is_promotion(post(1, cats=(1752,)))                              # sponsored-content
    assert c.is_promotion(post(2, cats=(105631,)))                            # featured-video
    assert c.is_promotion(post(3, title="Subscribe to Remix News Premium"))
    assert c.is_promotion(post(4, title="Listen", slug="remix-news-podcast-episode-12"))
    assert not c.is_promotion(post(5))


# ---------------------------------------------------------------- article and skips

def test_build_article():
    """Input: none. Process: build an Article from a post. Output: asserts."""
    c = RemixNewsConnector(dry_run=True)
    a = c.build_article(post(7, title="\u201cShe was massacred\u201d &#8211; arrest"))
    assert a["url"] == "https://rmx.news/germany/post-7/"
    assert a["title"] == "\u201cShe was massacred\u201d \u2013 arrest"
    assert a["html"] == PARA and a["text"].startswith("Police in North")
    assert a["summary"] == "Figures & context." and a["published"].endswith("+00:00")


def test_skip_reasons():
    """Input: none. Process: each skip rule. Output: asserts."""
    c = RemixNewsConnector(dry_run=True)
    assert c.skip_reason(post(1)) is None
    assert c.skip_reason(post(2, title="")) == "no title"
    assert c.skip_reason(post(3, cats=(1752,))) == "publisher promotion"
    assert c.skip_reason(post(4, age_days=30)).startswith("stale")
    empty = dict(post(5, body=""), excerpt={"rendered": ""})
    assert c.skip_reason(empty) == "no body and no excerpt"


# ---------------------------------------------------------------- REST window

def test_fetch_window_pages_and_scope(monkeypatch):
    """Input: none. Process: two listing pages, scope filter. Output: asserts."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setattr(main, "MAX_PER_PAGE", 2)
    c = RemixNewsConnector(dry_run=True)
    calls = []
    pages = {1: [post(1), post(2, title="Hungary's budget passes")], 2: [post(3, cats=(1,), title="Vote")]}

    def fake_get(url, params=None, timeout=None):
        """Input: request. Output: the listing page asked for."""
        calls.append(dict(params or {}))
        return FakeResp(200, pages.get(params["page"], []))

    monkeypatch.setattr(c.session, "get", fake_get)
    items = c.fetch_items(now=NOW)
    assert [p["id"] for p in items] == [1, 3]
    assert calls[0]["order"] == "asc" and "after" in calls[0] and "content" in calls[0]["_fields"]
    assert c.describe_cycle(items) == "3 posts in the 7-day window, 2 in scope (migration and crime)"


def test_fetch_failure_is_none(monkeypatch):
    """Input: none. Process: listing page 1 returns HTTP 503. Output: None."""
    c = RemixNewsConnector(dry_run=True)
    monkeypatch.setattr(c.session, "get", lambda *a, **k: FakeResp(503))
    assert c.fetch_items(now=NOW) is None


# ---------------------------------------------------------------- end to end

def test_one_item_end_to_end(monkeypatch):
    """Input: none. Process: process() over three posts with a fake helper. Output: asserts."""
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = RemixNewsConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    items = [post(1), post(2, age_days=30), post(3, cats=(1752,))]
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id("https://rmx.news/germany/post-1/")
    assert rep["confidence"] == 30
    assert render.call_args.args[0] == PARA
    assert attach[0][2] == "remixnews-post-1.pdf"
