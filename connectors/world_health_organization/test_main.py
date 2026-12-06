"""Offline tests for the World Health Organization connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the OData window, the article page extraction, the skip
rules and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import main  # sets sys.path for microservices
from main import (
    ODATA_PAGE_SIZE,
    WorldHealthOrganizationConnector,
    _extract_article,
    _item_url,
    _published_iso,
    _strip_html,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://www.who.int"
PARA = "<p>" + " ".join(["WHO updated its recommendations for the outbreak response."] * 6) + "</p>"
PAGE = ('<html><head><meta name="description" content="Updated outbreak &amp; response guidance.">'
        '</head><body><nav>menu</nav><article><div class="sf-detail-body-wrapper">' + PARA +
        '<div class="sf-share-block">share</div><script>x()</script></div></article>'
        '<footer>site footer</footer></body></html>')


def item(n, age_days=1, news_type="News release", title="Outbreak &amp; response"):
    """Input: number and fields. Output: a dict shaped like an OData news item."""
    when = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"Title": title, "ItemDefaultUrl": f"/01-12-2026-item-{n}",
            "PublicationDateAndTime": when, "NewsType": news_type}


class FakeResp:
    """Input: status, JSON data, text. Output: a requests-like response."""

    def __init__(self, status, data=None, text=""):
        self.status_code, self._data, self.text = status, data, text

    def json(self):
        return self._data


# ---------------------------------------------------------------- helpers

def test_strip_html_and_url():
    assert _strip_html("<b>Bold &amp; Title</b>") == "Bold & Title"
    assert _strip_html(None) == ""
    assert _item_url(BASE, {"ItemDefaultUrl": "/01-12-2026-x"}) == f"{BASE}/news/item/01-12-2026-x"
    assert _item_url(BASE, {"ItemDefaultUrl": "01-12-2026-x"}) == f"{BASE}/news/item/01-12-2026-x"
    assert _item_url(BASE, {}) == ""


def test_published_iso():
    assert _published_iso({"PublicationDateAndTime": "2026-12-04T23:00:00Z"}) == "2026-12-04T23:00:00+00:00"
    assert _published_iso({"PublicationDateAndTime": "2026-12-04T23:00:00"}) == "2026-12-04T23:00:00+00:00"
    assert _published_iso({"PublicationDateAndTime": "2026-12-05T01:00:00+02:00"}) == "2026-12-04T23:00:00+00:00"
    assert _published_iso({"PublicationDateAndTime": "not a date"}) is None
    assert _published_iso({}) is None


def test_extract_article():
    page = _extract_article(PAGE)
    assert page["text"].startswith("WHO updated its recommendations")
    assert "share" not in page["text"] and "<script" not in page["html"]
    assert "menu" not in page["text"] and "footer" not in page["text"]
    assert page["summary"] == "Updated outbreak & response guidance."
    og = '<meta property="og:description" content="OG text"><main><p>Body</p></main>'
    assert _extract_article(og)["summary"] == "OG text" and _extract_article(og)["text"] == "Body"
    assert _extract_article("<div>no article</div>") is None


# ---------------------------------------------------------------- listing

def test_fetch_reads_the_window_oldest_first_across_pages(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = WorldHealthOrganizationConnector(dry_run=True)
    calls = []
    first = [item(i) for i in range(ODATA_PAGE_SIZE)]

    def fake_get(url, params=None, timeout=None):
        calls.append(dict(params))
        return FakeResp(200, {"value": first if params["$skip"] == "0" else [item(99)]})

    with patch.object(c.session, "get", side_effect=fake_get):
        items = c.fetch_items(now=NOW)
    assert len(items) == ODATA_PAGE_SIZE + 1
    assert calls[0]["$orderby"] == "PublicationDateAndTime asc"
    since = (NOW - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert calls[0]["$filter"] == f"PublicationDateAndTime ge {since}"
    assert calls[1]["$skip"] == str(ODATA_PAGE_SIZE)
    assert "Summary" not in calls[0]["$select"]


def test_fetch_failure_on_first_page_is_none_later_keeps_pages(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = WorldHealthOrganizationConnector(dry_run=True)
    with patch.object(c.session, "get", return_value=FakeResp(400, {"error": {}})):
        assert c.fetch_items(now=NOW) is None
    first = [item(i) for i in range(ODATA_PAGE_SIZE)]
    with patch.object(c.session, "get", side_effect=[FakeResp(200, {"value": first}), FakeResp(503)]):
        assert len(c.fetch_items(now=NOW)) == ODATA_PAGE_SIZE


# ---------------------------------------------------------------- skip rules and articles

def test_skip_rules_and_article():
    c = WorldHealthOrganizationConnector(dry_run=True)
    assert c.skip_reason(item(1, news_type="Employment")) == "excluded news type (Employment)"
    assert c.skip_reason(item(2, age_days=30))
    with patch.object(c.session, "get", return_value=FakeResp(404)):
        assert c.skip_reason(item(3)) == "article page unavailable (HTTP 404)"
    with patch.object(c.session, "get", return_value=FakeResp(200, text="<div>none</div>")):
        assert c.skip_reason(item(4)) == "article page unavailable (no article content container)"
    it = item(5)
    with patch.object(c.session, "get", return_value=FakeResp(200, text=PAGE)) as get:
        assert c.skip_reason(it) is None
        a = c.build_article(it)
    assert get.call_count == 1 and get.call_args.args[0] == f"{BASE}/news/item/01-12-2026-item-5"
    assert a["url"] == f"{BASE}/news/item/01-12-2026-item-5" and a["title"] == "Outbreak & response"
    assert a["summary"] == "Updated outbreak & response guidance."
    assert a["text"].startswith("WHO updated") and "sf-share-block" not in a["html"]
    assert c.describe_cycle([item(1), item(2, news_type="Statement")]) == \
        "news types: {'News release': 1, 'Statement': 1}"


# ---------------------------------------------------------------- end to end

def test_one_run_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = WorldHealthOrganizationConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    c.helper.existing.add(report_id(f"{BASE}/news/item/01-12-2026-item-3"))
    attach = []
    items = [item(1), item(2, age_days=30), item(3), item(4, news_type="Employment")]
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(c.session, "get", return_value=FakeResp(200, text=PAGE)) as get, \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2 and counts["present"] == 1
    assert get.call_count == 1          # the present item's page is never loaded
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id(f"{BASE}/news/item/01-12-2026-item-1")
    assert rep["name"] == "Outbreak & response"
    assert rep["description"] == "Updated outbreak & response guidance."
    assert rep["update"] is False
    html_sent = render.call_args.args[0]
    assert "WHO updated" in html_sent and "sf-share-block" not in html_sent
    assert render.call_args.kwargs["byline"]["publisher"] == "World Health Organization"
    assert attach[0][2] == "who-01-12-2026-item-1.pdf"
