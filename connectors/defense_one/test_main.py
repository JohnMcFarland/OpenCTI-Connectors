"""Offline tests for the Defense One connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py.
"""

import uuid
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from unittest.mock import patch

import feedparser
import pytest

import main  # sets sys.path for microservices
from main import DefenseOneConnector, build_description, clean_body, repair_feed
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.defenseone.com"
WORDS = " ".join(["The service asked for more satellites."] * 10)


def item_xml(path, title="A Story", age_days=1, body=f"<p>{WORDS}</p>", desc="Short summary."):
    """Input: fields. Output: one RSS item whose CDATA wrapper is escaped, as published."""
    esc = body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return (f"<item><title>{title}</title><link>{BASE}{path}</link><description>{desc}</description>"
            f"<dc:creator>Pat Reporter</dc:creator>"
            f"<pubDate>{format_datetime(NOW - timedelta(days=age_days))}</pubDate>"
            f"<category>Threats</category>"
            f"<content:encoded>&lt;![CDATA[{esc}]]&gt;</content:encoded></item>")


def feed(*items):
    """Input: item XML strings. Output: feed bytes."""
    return ('<?xml version="1.0"?><rss version="2.0" '
            'xmlns:content="http://purl.org/rss/1.0/modules/content/" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/"><channel><title>t</title>'
            + "".join(items) + "</channel></rss>").encode()


class FakeResp:
    """Minimal requests.Response stand-in."""

    def __init__(self, content, status=200):
        self.content, self.status_code = content, status

    def raise_for_status(self):
        """Input: none. Output: none; raises on an HTTP error."""
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def connector(monkeypatch, *items):
    """Input: item XML. Output: a dry-run connector reading them, with no sleeping."""
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = DefenseOneConnector(dry_run=True)
    c.session.get = lambda url, timeout=None: FakeResp(feed(*items))
    return c


def test_escaped_cdata_is_repaired(monkeypatch):
    raw = feed(item_xml("/threats/2026/12/a/1/"))
    broken = feedparser.parse(raw).entries[0]
    assert WORDS not in str(broken.get("content"))  # what a parser sees without the repair
    c = connector(monkeypatch, item_xml("/threats/2026/12/a/1/"))
    a = c.build_article(c.fetch_items()[0])
    assert a["text"] == WORDS and "CDATA" not in a["html"]
    proper = b"<content:encoded><![CDATA[<p>x</p>]]></content:encoded>"
    assert repair_feed(proper) == proper and repair_feed(b"") == b""


def test_article_fields(monkeypatch):
    c = connector(monkeypatch, item_xml("/threats/2026/12/a/1/"))
    item = c.fetch_items()[0]
    a = c.build_article(item)
    assert a["url"] == f"{BASE}/threats/2026/12/a/1/"
    assert a["summary"] == "By Pat Reporter. Short summary. [Threats]"
    assert a["byline"] == {"author": "Pat Reporter"}
    assert a["published"].endswith("+00:00") and c.skip_reason(item) is None


def test_description_without_summary_uses_opening():
    d = build_description("", [], "", "word " * 300)
    assert d.startswith("word word") and d.endswith("...") and len(d) < 510


def test_clean_body_drops_embeds():
    out = clean_body('<p>Keep</p><div class="embed-wrapper big"><div>x</div></div><script>y</script>')
    assert out == "<p>Keep</p>" and clean_body("") == ""


def test_skips(monkeypatch):
    c = connector(monkeypatch,
                  item_xml("/sponsors/2026/12/a/1/"),
                  item_xml("/ideas/2026/12/b/2/", title="Webinar: Future of Drones"),
                  item_xml("/ideas/2026/12/register-now-for-summit/3/"),
                  item_xml("/ideas/2026/11/old/4/", age_days=20),
                  item_xml("/policy/2026/12/lawmakers-sponsor-bill/5/", title="Lawmakers Sponsor a Bill"))
    items = c.fetch_items()
    reasons = [c.skip_reason(i) for i in items]
    assert reasons[:3] == ["publisher promotion"] * 3
    assert reasons[3].startswith("stale") and reasons[4] is None
    assert c.describe_cycle(items) == "3 promotion, 0 without a full feed body"


def test_promo_setting(monkeypatch):
    monkeypatch.setenv("DEFENSE_ONE_PROMO_EXCLUDE", "off")
    assert DefenseOneConnector(dry_run=True).promo_re is None
    monkeypatch.setenv("DEFENSE_ONE_PROMO_EXCLUDE", "([unclosed")
    with pytest.raises(RuntimeError):
        DefenseOneConnector(dry_run=True)


def test_fetch_failure(monkeypatch):
    c = connector(monkeypatch)
    c.session.get = lambda url, timeout=None: FakeResp(b"", 503)
    assert c.fetch_items() is None


def test_run_full_and_thin_items(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    full, thin, seen = "/threats/2026/12/full/1/", "/business/2026/12/thin/2/", "/policy/2026/12/seen/3/"
    c = connector(monkeypatch, item_xml(full), item_xml(thin, body="<p>Short.</p>"), item_xml(seen))
    c.helper = FakeHelper()
    c.helper.existing = {report_id(BASE + seen)}
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF") as html_r, \
         patch.object(kit, "render_live_pdf", return_value=b"%PDF") as live_r, \
         patch.object(kit, "attach_pdf") as attach:
        counts = c.process()
    assert counts["created"] == 2 and counts["present"] == 1 and counts["short"] == 0
    assert html_r.call_count == 1 and live_r.call_count == 1
    assert live_r.call_args.args[0] == BASE + thin
    assert live_r.call_args.kwargs["selectors"] == main.LIVE_SELECTORS
    assert c.RENDER_MODE == "html"  # restored after the fallback
    assert attach.call_args_list[0].args[2] == "defense-one-1.pdf"
    # Same id as the earlier version of this connector: uuid5 over the feed link.
    assert c.helper.created[0]["stix_id"] == \
        "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, BASE + full))
