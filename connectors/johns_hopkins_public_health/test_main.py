"""Offline tests for the Johns Hopkins Public Health connector (no network, no browser, no OpenCTI)."""

import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

import main  # sets sys.path for microservices
from main import JohnsHopkinsPublicHealthConnector, _parse_date, may_be_fresh, in_scope, parse_page
import browser_fetch
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BASE = "https://publichealth.jhu.edu"
HOST = "publichealth.jhu.edu"
URL = f"{BASE}/{NOW.year}/a-story"
NS = 'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"'
BODY = "Analysis of events and their causes. " * 20


def days_ago(n):
    """Input: days. Output: ISO 8601 time that long ago."""
    return (NOW - timedelta(days=n)).isoformat()


def sitemap(*pairs):
    """Input: (URL, lastmod) pairs. Output: sitemap bytes."""
    rows = "".join(f"<url><loc>{u}</loc><lastmod>{m}</lastmod></url>" for u, m in pairs)
    return f'<?xml version="1.0"?><urlset {NS}>{rows}</urlset>'.encode()


def page(title="A title", published=None, body=BODY, extra=""):
    """Input: title, date, body text, extra HTML. Output: article page HTML."""
    date = f'<meta property="article:published_time" content="{published or days_ago(1)}">'
    return (f'<html><head><meta property="og:title" content="{title}">{date}'
            f'<meta property="og:description" content="Short text"></head>'
            f"<body>{extra}<main><nav>menu</nav><p>{body}</p></main></body></html>")


@pytest.fixture
def conn():
    """Output: a connector on a mocked OpenCTI, no delays."""
    with patch.dict("os.environ", {"CONNECTOR_REQUEST_DELAY": "0"}):
        c = JohnsHopkinsPublicHealthConnector(dry_run=True)
    c.helper = MagicMock()
    c.helper.api.report.read.return_value = None
    c.helper.api.report.create.return_value = {"id": "R"}
    c.author_id, c.marking_id = "A", "M"
    return c


def response(status=200, content=b"", text=None):
    """Input: status, body. Output: a requests-like response."""
    return MagicMock(status_code=status, content=content, text=content.decode() if text is None else text)


def test_dates():
    want = datetime(2026, 12, 5, 15, 0, tzinfo=timezone.utc)
    for raw in ("2026-12-05T10:00:00-05:00", "2026-12-05T10:00:00-0500", "2026-12-05T15:00:00Z",
                "2026-12-05T15:00:00"):
        assert _parse_date(raw) == want
    assert _parse_date("December 5, 2026").date() == want.date()
    assert _parse_date("2026-12-05").day == 5
    assert _parse_date("soon") is None and _parse_date(None) is None


def test_report_id_is_unchanged():
    # Same value as the earlier version: uuid5 of the sitemap URL as listed.
    assert report_id(URL) == "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, URL))


def test_run_writes_one_report(conn):
    conn.session.get = MagicMock(return_value=response(content=sitemap(
        (URL, days_ago(1)), (URL + "-old", days_ago(60)), (f"{BASE}/about/us", days_ago(1)))))
    with patch.object(main, "fetch_pages", return_value=({URL: {"final_url": URL, "html": page()}}, "")) as fetch, \
            patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render:
        counts = conn.process()
    assert fetch.call_args.args[0] == [URL]               # only the fresh, in-scope page is opened
    assert counts["created"] == 1
    made = conn.helper.api.report.create.call_args.kwargs
    assert made["stix_id"] == report_id(URL) and made["name"] == "A title" and made["update"] is False
    assert "menu" not in render.call_args.args[0] and BODY.strip() in render.call_args.args[0]
    upload = conn.helper.api.stix_domain_object.add_file.call_args.kwargs
    assert upload["file_name"] == "jhsph-a-story.pdf" and upload["fileMarkings"] == ["M"]


def test_present_article_is_not_rendered(conn):
    conn.session.get = MagicMock(return_value=response(content=sitemap((URL, days_ago(1)))))
    conn.helper.api.report.read.return_value = {"report_types": ["x"]}
    with patch.object(main, "fetch_pages", return_value=({URL: {"final_url": URL, "html": page()}}, "")), \
            patch.object(kit, "render_html_pdf") as render:
        assert conn.process()["present"] == 1
    render.assert_not_called()


def test_blocked_source_is_a_work_item_in_error(conn):
    conn.session.get = MagicMock(return_value=response(403, text="<title>Just a moment...</title>"))
    with patch.object(main, "fetch_pages", return_value=(
            {f"{BASE}/sitemap.xml": {"error": "blocked"}}, "")) as fetch:
        assert conn.process() is None
    assert fetch.call_count == 1
    args = conn.helper.api.work.to_processed.call_args
    assert "bot protection" in args.args[1] and args.kwargs["in_error"] is True


def test_all_pages_failing_is_an_error(conn):
    conn.session.get = MagicMock(return_value=response(content=sitemap((URL, days_ago(1)))))
    with patch.object(main, "fetch_pages", return_value=({}, "browser process failed: x")):
        assert conn.fetch_items() is None
    assert "none of 1" in conn.fetch_error


def test_empty_sitemap_is_an_error_but_no_new_articles_is_not(conn):
    conn.session.get = MagicMock(return_value=response(content=sitemap()))
    assert conn.fetch_items() is None and "no article URLs" in conn.fetch_error
    conn.session.get = MagicMock(return_value=response(content=sitemap((URL, days_ago(60)))))
    assert conn.fetch_items() == []


def test_sitemap_index_and_bad_xml(conn):
    index = (f"<sitemapindex {NS}><sitemap><loc>{BASE}/sitemap.xml?page=1</loc></sitemap>"
             f"<sitemap><loc>https://elsewhere.example/s.xml</loc></sitemap></sitemapindex>").encode()
    conn.session.get = MagicMock(side_effect=[response(content=index), response(content=sitemap((URL, "x")))])
    assert conn.sitemap_entries(f"{BASE}/sitemap.xml") == [(URL, "x")]
    conn.session.get = MagicMock(return_value=response(content=b"<html><p>"))
    assert conn.sitemap_entries("u") == [] and "not valid XML" in conn.fetch_error


def test_skip_reasons(conn):
    def item(error=None, **kw):
        return {"url": URL, "error": error, "meta": {} if error else parse_page(page(**kw), URL, days_ago(1))}
    assert conn.skip_reason(item()) is None
    assert conn.skip_reason(item(error="HTTP 500")).startswith("page unavailable")
    assert conn.skip_reason(item(title="Save the Date: Convocation 2027")) == "publisher promotion"
    assert conn.skip_reason(item(published=days_ago(20))).startswith("stale")
    assert conn.skip_reason(item(body="")) == "no article content on the page"


def test_off_site_redirect(conn):
    conn.session.get = MagicMock(return_value=response(content=sitemap((URL, days_ago(1)), (URL + "2", days_ago(1)))))
    pages = {URL: {"final_url": "https://elsewhere.example/", "html": page()},
             URL + "2": {"final_url": URL + "2", "html": page()}}
    with patch.object(main, "fetch_pages", return_value=(pages, "")):
        assert [i["error"] for i in conn.fetch_items()] == ["redirected to another site", None]


# --------------------------------------------------------------------------- #
# Browser child process
# --------------------------------------------------------------------------- #

def browser(status=200, title="t", body="b", goto_error=None):
    """Input: what the page answers. Output: a Playwright-like browser mock."""
    b = MagicMock()
    p = b.new_context.return_value.new_page.return_value
    p.goto.return_value = MagicMock(status=status)
    p.goto.return_value.text.return_value = body
    p.goto.side_effect = goto_error
    p.title.return_value, p.inner_text.return_value = title, body
    p.url, p.content.return_value = URL, "<html>"
    return b


JOB = {"nav_timeout_ms": 1, "retries": 2, "delay": 0, "raw": False}


def test_load_page():
    load = browser_fetch.load_page
    assert load(browser(), URL, JOB) == {"final_url": URL, "html": "<html>"}
    assert load(browser(status=403), URL, JOB) == {"error": "blocked"}
    assert load(browser(title="Just a moment..."), URL, JOB) == {"error": "blocked"}
    assert load(browser(status=404), URL, JOB) == {"error": "HTTP 404"}
    assert load(browser(body="<urlset/>"), URL, {**JOB, "raw": True})["html"] == "<urlset/>"
    b = browser(goto_error=TimeoutError("slow"))
    assert "slow" in load(b, URL, JOB)["error"]
    assert b.new_context.return_value.new_page.return_value.goto.call_count == 2
    b.new_context.return_value.close.assert_called_once()


def test_fetch_pages_time_limit_and_failure(tmp_path):
    # A real child process that hangs is ended at the limit.
    script = tmp_path / "hang.py"
    script.write_text("import time; time.sleep(60)")
    with patch.object(browser_fetch, "__file__", str(script)):
        pages, error = browser_fetch.fetch_pages([URL], time_limit=1)
    assert pages == {} and "ended after 1 seconds" in error
    script.write_text("raise SystemExit('no browser here')")
    with patch.object(browser_fetch, "__file__", str(script)):
        assert "no browser here" in browser_fetch.fetch_pages([URL])[1]
    assert browser_fetch.fetch_pages([]) == ({}, "")


def test_fetch_pages_reads_child_output(tmp_path):
    script = tmp_path / "ok.py"
    script.write_text("import json, sys\njob = json.load(open(sys.argv[1]))\n"
                      "out = open(job['out'], 'w')\n"
                      "out.write(json.dumps({'url': job['urls'][0], 'html': 'x'}) + '\\n{half')\n")
    with patch.object(browser_fetch, "__file__", str(script)):
        assert browser_fetch.fetch_pages([URL]) == ({URL: {"html": "x"}}, "")


# --------------------------------------------------------------------------- #
# Site rules
# --------------------------------------------------------------------------- #

def test_scope_and_freshness_window():
    assert in_scope(URL, HOST) and in_scope(f"{BASE}/center-for-x/{NOW.year}/a-story", HOST)
    for path in ("/about/us", "/faculty/1999/x", f"/{NOW.year}/", "/"):
        assert not in_scope(BASE + path, HOST)
    assert not in_scope(f"https://elsewhere.example/{NOW.year}/x", HOST)
    assert may_be_fresh(URL, days_ago(1)) and not may_be_fresh(URL, days_ago(30))
    assert not may_be_fresh(f"{BASE}/2020/x", days_ago(1))     # old article edited recently
    assert not may_be_fresh(URL, "")


def test_parse_page_json_ld():
    ld = ('<script type="application/ld+json">{"@graph": [{"@type": "WebPage"}, {"@type": "NewsArticle",'
          '"headline": "Measles study | Johns Hopkins Bloomberg", "description": "Desc",'
          '"datePublished": "2026-12-05T10:00:00-0500", "about": [{"name": "Vaccines"}]}]}</script>')
    meta = parse_page(page(extra=ld), URL, "")
    assert meta["title"] == "Measles study" and meta["summary"] == "[Vaccines] Desc"
    assert meta["published"] == "2026-12-05T15:00:00+00:00"


def test_undated_page_stays_undated():
    meta = parse_page("<main>" + BODY + "</main>", URL, days_ago(1))
    assert meta["published"] is None and meta["title"] == "a-story"
    field = '<div class="field-name--field-publish-date">December 5, 2026</div>'
    assert parse_page(field, URL, "")["published"].startswith("2026-12-05")


def test_sitemap_falls_back_to_the_browser_once(conn):
    index = (f"<sitemapindex {NS}><sitemap><loc>{BASE}/sitemap.xml?page=1</loc></sitemap></sitemapindex>")
    conn.session.get = MagicMock(return_value=response(403, text="challenge"))

    def fetch(urls, *args, **kw):
        body = sitemap((URL, days_ago(1))).decode() if "page=1" in urls[0] else index
        return {urls[0]: {"final_url": urls[0], "html": body if kw.get("raw") else page()}}, ""
    with patch.object(main, "fetch_pages", side_effect=fetch):
        items = conn.fetch_items()
    assert [i["url"] for i in items] == [URL]
    assert conn.session.get.call_count == 1               # the plain way is not tried again
