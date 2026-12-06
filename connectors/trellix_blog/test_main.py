"""Offline tests for the Trellix blog connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the sitemap scope, the page parsing, the date rules, the
lastmod window and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import main  # sets sys.path for microservices
from main import (
    TrellixBlogConnector,
    _date_from_dateline,
    _date_from_release_meta,
    lastmod_in_window,
    parse_article_page,
    parse_sitemap,
    published_iso,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.trellix.com/blogs"
BODY_TEXT = " ".join(["The actor used a loader to deploy ransomware on OT networks."] * 8)


def day(age_days):
    """Input: age in days. Output: that date as YYYY-MM-DD."""
    return (NOW - timedelta(days=age_days)).strftime("%Y-%m-%d")


def dateline_date(age_days):
    """Input: age in days. Output: that date as "Month D, YYYY"."""
    d = NOW - timedelta(days=age_days)
    return f"{d.strftime('%B')} {d.day}, {d.year}"


def sitemap(*entries):
    """Input: (url, lastmod) pairs. Output: sitemap XML with the sitemap namespace."""
    urls = "".join(f"<url><loc>{u}</loc><lastmod>{m}</lastmod></url>" for u, m in entries)
    return f'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>'


def page(url, title="OT Playbook", dateline="By A. Writer and B. Analyst - November 18, 2026",
         release="2026-11-18T12:51:00.000Z", body=BODY_TEXT, container=True):
    """Input: page fields. Output: article page HTML shaped like a Trellix blog post."""
    article = (f'<div class="stories-category"><h1 class="h3">{title} heading</h1>'
               f'<p class="dateline">{dateline}</p><p>{body}</p></div>') if container else "<div>nav</div>"
    return (f'<html><head><link rel="canonical" href="{url}"/>'
            f'<meta property="og:title" content="{title}"/>'
            f'<meta name="description" content="Short description."/>'
            f'<meta name="releaseDate" content="{release}"/></head>'
            f'<body><nav>Menu</nav>{article}<footer>Footer</footer></body></html>')


class FakeResp:
    """Minimal curl_cffi response stand-in."""

    def __init__(self, status, text):
        self.status_code, self.text, self.content = status, text, text.encode()


class FakeSession:
    """Serves fixed responses by URL; unknown URLs are 404."""

    def __init__(self, pages):
        self.pages, self.calls = pages, []

    def get(self, url, **kw):
        self.calls.append(url)
        return FakeResp(200, self.pages[url]) if url in self.pages else FakeResp(404, "")


# ---------------------------------------------------------------- parsing

def test_sitemap_scope_and_order():
    xml = sitemap((f"{BASE}/research/older/", "2026-01-01"),
                  (f"{BASE}/platform/newer/", "2026-02-01"),
                  (f"{BASE}/perspectives/corporate/", "2026-03-01"),
                  (f"{BASE}/contributors/someone/", "2026-03-02"),
                  (f"{BASE}/research/", "2026-03-03"),
                  (f"{BASE}/research/older/", "2026-01-01"))
    assert parse_sitemap(xml, ["research", "platform"]) == [
        ("2026-02-01", f"{BASE}/platform/newer/"), ("2026-01-01", f"{BASE}/research/older/")]
    assert len(parse_sitemap(xml, ["research", "platform", "perspectives"])) == 3


def test_dateline_rules():
    assert _date_from_dateline("By A. Writer - November 18, 2026").date().isoformat() == "2026-11-18"
    assert _date_from_dateline("By Team - Aug 24, 2021").date().isoformat() == "2021-08-24"
    assert _date_from_dateline("By Team - NOV 08, 2018").date().isoformat() == "2018-11-08"
    assert _date_from_dateline("August 30, 2022This blog was written by").date().isoformat() == "2022-08-30"
    # An "Updated" date is a revision date; the original date wins.
    assert _date_from_dateline("Updated: March 1, 2024 - January 5, 2023").date().isoformat() == "2023-01-05"
    assert _date_from_dateline("Updated March 1, 2024") is None
    assert _date_from_dateline("Smarch 3, 2020") is None and _date_from_dateline("") is None


def test_release_meta_and_order():
    assert _date_from_release_meta("2026-11-18T12:51:00.000Z").isoformat() == "2026-11-18T12:51:00+00:00"
    assert _date_from_release_meta("garbage") is None and _date_from_release_meta("1999-01-01") is None
    # Dateline beats a migration-stamped releaseDate.
    assert published_iso({"dateline": "By X - May 2, 2019", "release_date": "2022-01-17T00:00:00Z"}) \
        == "2019-05-02T00:00:00+00:00"
    assert published_iso({"dateline": None, "release_date": "2022-01-17T00:00:00Z"}) == "2022-01-17T00:00:00+00:00"
    assert published_iso({}) is None


def test_article_page_parsing():
    url = f"{BASE}/research/ot-playbook/"
    meta = parse_article_page(page(url))
    assert meta["canonical"] == url and meta["title"] == "OT Playbook"
    assert meta["heading"] == "OT Playbook heading" and meta["description"] == "Short description."
    assert meta["body_html"].startswith('<div class="stories-category">')
    assert "Menu" not in meta["text"] and "Footer" not in meta["text"]
    assert "loader to deploy ransomware" in meta["text"]
    assert parse_article_page(page(url, container=False))["body_html"] == ""


def test_lastmod_window():
    assert lastmod_in_window(day(0), NOW) and lastmod_in_window(day(8), NOW)
    assert not lastmod_in_window(day(9), NOW)
    assert lastmod_in_window("", NOW) and lastmod_in_window("not-a-date", NOW)


# ---------------------------------------------------------------- connector

def connector(pages):
    """Input: URL->HTML map. Output: a dry-run connector on a fake session, no sleeping."""
    c = TrellixBlogConnector(dry_run=True)
    c.session = FakeSession(pages)
    c.request_delay = 0
    return c


def test_fetch_loads_only_window_and_handles_failures(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    fresh, old, broken = f"{BASE}/research/fresh/", f"{BASE}/research/old/", f"{BASE}/platform/broken/"
    c = connector({
        c_url: html for c_url, html in [
            ("https://www.trellix.com/en.sitemap.xml",
             sitemap((fresh, day(1)), (old, day(60)), (broken, day(2)))),
            (fresh, page(fresh, dateline=f"By A. Writer - {dateline_date(1)}")),
            (broken, page(broken, container=False)),
        ]})
    items = c.fetch_items()
    assert [i["url"] for i in items] == [fresh, broken, old]
    assert old not in c.session.calls                       # outside the window: never loaded
    assert c.session.calls.count(broken) == c.page_retries  # retried, then given up
    assert c.skip_reason(items[0]) is None
    assert c.skip_reason(items[1]).startswith("article page unavailable")
    assert c.skip_reason(items[2]).startswith("stale")
    assert "3 in-scope posts" in c.describe_cycle(items) and "1 failed" in c.describe_cycle(items)


def test_fetch_failure_is_none():
    assert connector({}).fetch_items() is None
    c = connector({"https://www.trellix.com/en.sitemap.xml": "<not xml"})
    assert c.fetch_items() is None


def test_canonical_url_drives_the_id():
    c = connector({})
    item = {"url": f"{BASE}/research/alias/", "lastmod": day(1),
            "meta": {"canonical": f"{BASE}/research/real/"}}
    assert c.item_url(item) == f"{BASE}/research/real/"
    item["meta"]["canonical"] = "https://www.trellix.com/en-us/home.html"   # not a post URL
    assert c.item_url(item) == f"{BASE}/research/alias/"


def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    fresh, stale = f"{BASE}/research/ot-playbook/", f"{BASE}/research/old-post/"
    c = connector({
        "https://www.trellix.com/en.sitemap.xml": sitemap((fresh, day(1)), (stale, day(3))),
        fresh: page(fresh, dateline=f"By A. Writer - {dateline_date(1)}"),
        # Recently modified, but the dateline says it was published long ago.
        stale: page(stale, dateline="By A. Writer - May 2, 2019"),
    })
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 1
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id(fresh)
    assert rep["name"] == "OT Playbook" and rep["description"] == "Short description."
    assert render.call_args.args[0].startswith('<div class="stories-category">')
    assert attach[0][2] == "trellix-ot-playbook.pdf"
