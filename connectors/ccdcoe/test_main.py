"""Offline tests for the NATO CCDCOE connector (no network, no OpenCTI)."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

import main  # sets sys.path for microservices
from main import CcdcoeConnector, _period_end, parse_detail, parse_news, parse_publications, parse_strategies
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc)
BASE = "https://ccdcoe.org"
BODY = "<article class='content-block__wrapper'><p>" + "Defence news text. " * 30 + "</p></article>"
DETAIL = f"<html><body><h1>Detail title</h1>{BODY}</body></html>"


def news(slug, title, date):
    """Input: slug, title, date text. Output: one listing card."""
    return (f'<a class="common-item__link" href="/news/2026/{slug}">'
            f'<h3 class="common-item__title">{title}</h3><time class="common-item__time">{date}</time>'
            f'<div class="common-item__description">Excerpt</div></a>')


def pub(slug, year, pdf=""):
    """Input: slug, year, PDF path. Output: one publication row."""
    link = f'<a class="tag-item tag-item--file" href="{pdf}">Book</a>' if pdf else ""
    return (f'<div class="research-items-item"><div class="research-items-item__year"><h6>{year}</h6></div>'
            f'<a class="research-items-item__link" href="/library/publications/{slug}/">'
            f'<h3 class="research-items-item__title">Pub {slug}</h3>'
            f'<div class="research-items-item__excerpt">About it</div></a>'
            f'<span class="tag-item tag-item--tags"><span>Strategy</span></span>'
            f'<div class="research-items-item__files-list">{link}</div></div>')


STRATEGY = ('<div class="research-items-item research-items-item--strategy-documents">'
            '<h3 class="research-items-item__title">New Land</h3>'
            '<span class="tag-item"><span>NATO</span></span>'
            '<div class="strategy-documents-files__document-item">'
            '<time class="strategy-documents-files__document-year">2014</time>'
            '<p class="strategy-documents-files__document-name">Old plan</p></div>'
            '<div class="strategy-documents-files__document-item">'
            '<time class="strategy-documents-files__document-year">2024</time></div></div>')


@pytest.fixture
def conn():
    """Output: a dry-run connector with no delays."""
    with patch.dict("os.environ", {"CONNECTOR_REQUEST_DELAY": "0"}):
        return CcdcoeConnector(dry_run=True)


def test_news_listing():
    items = parse_news(news("a", "A", "09.12.2026") + news("a", "A", "09.12.2026") + news("b", "B", "")
                       + '<a class="common-item__link" href="/news/2026/">x</a>', BASE)
    assert [i["url"] for i in items] == [f"{BASE}/news/2026/a", f"{BASE}/news/2026/b"]
    assert items[0]["published"] == "2026-12-09T00:00:00+00:00"
    assert items[1]["published"] is None            # never stamped with January 1
    assert items[0]["summary"] == "Excerpt"


def test_publications_listing():
    a, b, c = parse_publications(pub("a", 2026, "/uploads/2026/12/A.pdf") + pub("b", 2025)
                                 + pub("c", 2025, "/uploads/2026/02/C.pdf"), BASE)
    assert a["url"] == f"{BASE}/library/publications/a"     # no trailing slash, as before
    assert a["pdf_url"] == f"{BASE}/uploads/2026/12/A.pdf"
    assert a["published"].startswith("2026-12-01") and a["gate"].day == 31
    assert a["summary"] == "About it\n\nFocus areas: Strategy"
    assert b["published"].startswith("2025-01-01") and b["pdf_url"] is None
    assert b["gate"].date().isoformat() == "2025-12-31"
    assert c["published"].startswith("2026-02-01")           # posted the year after its date


def test_strategies_listing():
    (item,) = parse_strategies(STRATEGY, f"{BASE}/library/strategy-and-governance")
    assert item["url"] == f"{BASE}/library/strategy-and-governance#new-land"
    assert item["title"] == "National Cyber Strategy: New Land"
    assert item["published"].startswith("2024-01-01")
    assert item["summary"] == "Memberships: NATO\n2 strategy and policy documents.\n- Old plan"


def test_period_end_and_detail():
    assert _period_end(2026, 2).day == 28 and _period_end(2026).month == 12
    detail = parse_detail(DETAIL)
    assert detail["title"] == "Detail title" and len(detail["text"]) > 200
    assert parse_detail("<p>x</p>") == {"title": "", "html": "", "text": ""}


def test_report_id_is_unchanged():
    # Value made by the earlier version: uuid5 of the URL without a trailing slash.
    import uuid
    url = parse_news(news("a", "A", "09.12.2026"), BASE)[0]["url"]
    assert report_id(url) == "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, "https://ccdcoe.org/news/2026/a"))


def test_skip_reasons(conn):
    conn._get = MagicMock(return_value=DETAIL)

    def item(title="A real story", gate=NOW, kind="news"):
        return {"kind": kind, "url": f"{BASE}/x", "title": title, "gate": gate, "summary": "",
                "published": "2026-01-01T00:00:00+00:00"}
    for title in ("Applications open for Locked Shields 2027 Partners Run", "CyCon 2027: Call for Workshops",
                  "Registration now open for CyCon 2026", "Executive Cyber Seminar 2026: last call for registration"):
        assert conn.skip_reason(item(title)) == "publisher promotion"
    assert conn.skip_reason(item("Cyber Law Toolkit releases 2026 update and opens call for new scenarios")) is None
    assert conn.skip_reason(item(gate=NOW - timedelta(days=9))).startswith("stale")
    assert conn.skip_reason(item(gate=None)) == "undated"
    # A month-dated publication stays fresh until the month has ended.
    assert conn.skip_reason(item(gate=NOW + timedelta(days=20), kind="publication")) is None
    conn._get = MagicMock(return_value=None)
    assert conn.skip_reason(item()) == "detail page unavailable"


def test_fetch_items_partial_and_none(conn):
    conn._get = lambda url: STRATEGY if "strategy" in url else None
    assert len(conn.fetch_items()) == 1
    conn._get = lambda url: None
    assert conn.fetch_items() is None


def test_download_pdf(conn):
    def resp(content):
        return MagicMock(content=content)
    conn.session.get = MagicMock(side_effect=[main.requests.ConnectionError("x"), resp(b"%PDF-1")])
    assert conn._download_pdf("u") == b"%PDF-1"
    conn.session.get = MagicMock(return_value=resp(b"<html>"))
    assert conn._download_pdf("u") is None and conn.session.get.call_count == 1


def live(existing=()):
    """Input: Report ids already in OpenCTI. Output: a connector on a mocked OpenCTI."""
    with patch.dict("os.environ", {"CONNECTOR_REQUEST_DELAY": "0"}):
        c = CcdcoeConnector(dry_run=True)
    c.helper = MagicMock()
    c.helper.api.report.read.side_effect = lambda id, **kw: {"report_types": []} if id in existing else None
    c.helper.api.report.create.return_value = {"id": "R"}
    c.author_id, c.marking_id = "A", "M"
    this_month = NOW.strftime("%Y/%m")

    def page(url):
        if url.endswith("/library/publications"):
            return pub("p", NOW.year, f"/uploads/{this_month}/P.pdf")
        if url.endswith("governance"):
            return STRATEGY
        return news("n", "N", NOW.strftime("%d.%m.%Y")) if url.endswith(f"/news/{NOW.year}") else DETAIL
    c._get = page
    c._download_pdf = MagicMock(return_value=b"%PDF native")
    return c


def test_run_attaches_publisher_pdf():
    c = live()
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF page"):
        counts = c.process()
    assert counts["created"] == 2 and counts["skipped"] == 1      # 2024 strategy is stale
    files = [k.kwargs["file_name"] for k in c.helper.api.stix_domain_object.add_file.call_args_list]
    assert files == ["nato-ccdcoe-n.pdf", "nato-ccdcoe-p.pdf", "P.pdf"]
    assert all(k.kwargs["fileMarkings"] == ["M"]
               for k in c.helper.api.stix_domain_object.add_file.call_args_list)
    assert all(k.kwargs["update"] is False for k in c.helper.api.report.create.call_args_list)
    assert c.helper.api.report.create.call_args_list[0].kwargs["name"] == "Detail title"


def test_run_present_items_are_not_written_or_read():
    url = f"{BASE}/library/publications/p"
    c = live(existing={report_id(url)})
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF page"):
        counts = c.process()
    assert counts["present"] == 1 and counts["created"] == 1
    c._download_pdf.assert_not_called()


def test_publisher_pdf_replaces_refused_page_and_failure_is_not_fatal():
    c = live()
    with patch.object(kit, "render_html_pdf", side_effect=kit.ContentUnavailable("422")):
        counts = c.process()
    assert counts["created"] == 1 and counts["refused"] == 1
    assert c.helper.api.stix_domain_object.add_file.call_args.kwargs["data"] == b"%PDF native"
    c = live()
    c._download_pdf.return_value = None
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF page"):
        assert c.process()["created"] == 2
    assert c.helper.api.stix_domain_object.add_file.call_count == 2
