"""Offline tests for The Diplomat connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py.
"""

import uuid
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import TheDiplomatConnector, _article_url, _strip_html
import microservices.report_connector as kit  # noqa: E402
from microservices.make_pdf import ContentUnavailable  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://thediplomat.com"


def item_xml(slug, title="A Story", age_days=1, slash="/", path="/2026/12/"):
    """Input: fields. Output: one RSS item in the shape the site publishes."""
    return (f"<item><title>{title}</title><link>{BASE}{path}{slug}{slash}</link>"
            f"<description><![CDATA[One sentence excerpt.]]></description>"
            f"<dc:creator><![CDATA[Pat Reporter]]></dc:creator>"
            f"<pubDate><![CDATA[{format_datetime(NOW - timedelta(days=age_days))}]]></pubDate></item>")


def feed(*items):
    """Input: item XML strings. Output: feed bytes."""
    return ('<?xml version="1.0"?><rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<channel><title>t</title>" + "".join(items) + "</channel></rss>").encode()


class FakeResp:
    """Minimal requests.Response stand-in."""

    def __init__(self, content, status=200):
        self.content, self.status_code = content, status

    def raise_for_status(self):
        """Input: none. Output: none; raises on an HTTP error."""
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def connector(monkeypatch, *pages):
    """Input: feed bytes per page. Output: dry-run connector; .calls lists fetched URLs."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = TheDiplomatConnector(dry_run=True)
    c.calls = []

    def _get(url, timeout=None):
        """Input: a URL. Output: the canned page, or a 404."""
        c.calls.append(url)
        n = int(url.split("paged=")[1]) if "paged=" in url else 1
        return FakeResp(pages[n - 1]) if n <= len(pages) else FakeResp(b"", 404)

    c.session.get = _get
    return c


def test_url_and_id_match_earlier_version():
    assert _article_url({"link": f"{BASE}/2026/12/x"}) == f"{BASE}/2026/12/x/"
    assert _article_url({"link": f"{BASE}/2026/12/x/"}) == f"{BASE}/2026/12/x/"
    assert _article_url({}) == ""
    url = f"{BASE}/2026/12/x/"
    assert report_id(url) == "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, url))


def test_strip_html():
    assert _strip_html(None) == "" and _strip_html("<p>a &amp;  b</p>") == "a & b"


def test_walk_stops_at_stale_page(monkeypatch):
    c = connector(monkeypatch, feed(item_xml("a"), item_xml("b", age_days=30)),
                  feed(item_xml("a"), item_xml("c", age_days=2)),
                  feed(item_xml("d", age_days=40)), feed(item_xml("e")))
    items = c.fetch_items()
    assert [c.item_url(i).split("/")[-2] for i in items] == ["a", "b", "c", "d"]
    assert len(c.calls) == 3 and c.describe_cycle(items) == "feed pages: 3"


def test_walk_page_cap_and_failures(monkeypatch):
    pages = [feed(item_xml(f"s{n}")) for n in range(9)]
    c = connector(monkeypatch, *pages)
    assert len(c.fetch_items()) == 5 and len(c.calls) == 5
    c = connector(monkeypatch, feed(item_xml("a")))      # page 2 is a 404
    assert len(c.fetch_items()) == 1
    assert connector(monkeypatch).fetch_items() is None   # page 1 fails


def test_article_fields(monkeypatch):
    c = connector(monkeypatch, feed(item_xml("a", title="India &amp; the Quad")))
    item = c.fetch_items()[0]
    a = c.build_article(item)
    assert a["title"] == "India & the Quad" and a["summary"] == "By Pat Reporter. One sentence excerpt."
    assert a["byline"] == {"author": "Pat Reporter"} and a["selectors"] == "generic"
    assert c.skip_reason(item) is None


def test_skips(monkeypatch):
    c = connector(monkeypatch, feed(
        item_xml("x", path="/category/podcasts/"), item_xml("y", path="/photo-essays/"),
        item_xml("m", title="Inside The Diplomat\u2019s Magazine"),
        item_xml("the-diplomat-magazine-december"), item_xml("w", title="Webinar: ASEAN in 2027"),
        item_xml("old", age_days=20), item_xml("t", title="Why a Diplomat Is Leaving Beijing")))
    r = [c.skip_reason(i) for i in c.fetch_page(1)]
    assert r[:2] == ["podcast, video or photo essay"] * 2
    assert r[2:5] == ["publisher promotion"] * 3
    assert r[5].startswith("stale") and r[6] is None


def test_promo_setting(monkeypatch):
    monkeypatch.setenv("THE_DIPLOMAT_PROMO_EXCLUDE", "off")
    assert TheDiplomatConnector(dry_run=True).promo_re is None
    monkeypatch.setenv("THE_DIPLOMAT_PROMO_EXCLUDE", "([unclosed")
    with pytest.raises(RuntimeError):
        TheDiplomatConnector(dry_run=True)


def test_run(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    c = connector(monkeypatch, feed(item_xml("new", slash=""), item_xml("seen"), item_xml("blocked")))
    c.helper = FakeHelper()
    c.helper.existing = {report_id(f"{BASE}/2026/12/seen/")}
    c.author_id, c.marking_id = "author-1", "tlp-clear"

    def _live(url, *a, **k):
        """Input: a URL. Output: PDF bytes; refuses the "blocked" article."""
        if "blocked" in url:
            raise ContentUnavailable("HTTP 422")
        return b"%PDF"

    with patch.object(kit, "render_live_pdf", side_effect=_live), \
         patch.object(kit, "attach_pdf") as attach:
        counts = c.process()
    assert (counts["created"], counts["present"], counts["refused"]) == (1, 1, 1)
    assert c.helper.created[0]["stix_id"] == report_id(f"{BASE}/2026/12/new/")
    assert attach.call_args.args[2] == "the-diplomat-new.pdf"
