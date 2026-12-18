"""Unit tests for the TLP Black connector."""

import io
import json
import urllib.error
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from unittest.mock import MagicMock, patch

import pytest

from main import (
    ContentUnavailable,
    RendererUnavailable,
    TlpBlackConnector,
    _allowed_hosts,
    _host_allowed,
    _parse_rfc2822,
    _report_id,
    _slug_from_url,
)

RECENT_PUB_DATE = format_datetime(
    (datetime.now(timezone.utc) - timedelta(days=1)).replace(microsecond=0),
    usegmt=True,
)


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #

@pytest.fixture
def connector():
    with patch.object(TlpBlackConnector, "__init__", lambda self: None):
        c = TlpBlackConnector()
    c.base_url = "https://tlpblack.net"
    c.rss_url = "https://tlpblack.net/rss.xml"
    c.session = MagicMock()
    c.request_delay = 0
    c.render_retries = 3
    c.allowed_hosts = {"tlpblack.net", "www.tlpblack.net"}
    c.render_timeout = 120
    c.confidence = 50
    c.report_type = "open-source-reporting"
    c.tlp_name = "TLP:CLEAR"
    c.max_reports = 0
    c.author_id = "test-author-id"
    c.author_name = "TLPBLACK"
    c.marking_id = "test-marking-id"
    c.helper = MagicMock()
    c.poll_interval = 0
    return c


def _make_item(title="Test Post", link="https://tlpblack.net/blog/20261001-test-post",
               description="A test blog post.", pub_date=None):
    if pub_date is None:
        pub_date = RECENT_PUB_DATE
    return {
        "title": title,
        "link": link,
        "description": description,
        "pub_date": pub_date,
    }


RSS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>TLPBLACK Blog</title>
    <link>https://tlpblack.net/blog</link>
    <item>
      <title>First Post</title>
      <link>https://tlpblack.net/blog/20260101-first</link>
      <description>Description one</description>
      <pubDate>Thu, 01 Jan 2026 00:00:00 GMT</pubDate>
    </item>
    <item>
      <title>Second Post</title>
      <link>https://tlpblack.net/blog/20260201-second</link>
      <description>Description two</description>
      <pubDate>Sun, 01 Feb 2026 00:00:00 GMT</pubDate>
    </item>
  </channel>
</rss>"""


# --------------------------------------------------------------------------- #
# Pure function tests
# --------------------------------------------------------------------------- #

class TestReportId:
    def test_deterministic(self):
        url = "https://tlpblack.net/blog/20260101-test"
        assert _report_id(url) == _report_id(url)

    def test_starts_with_report(self):
        assert _report_id("https://example.com/post").startswith("report--")

    def test_different_urls_differ(self):
        assert _report_id("https://a.com/1") != _report_id("https://a.com/2")

    def test_format(self):
        rid = _report_id("https://example.com")
        assert rid.startswith("report--")
        parts = rid.split("--")
        assert len(parts) == 2
        assert len(parts[1]) == 36


class TestSlugFromUrl:
    def test_blog_post(self):
        assert _slug_from_url("https://tlpblack.net/blog/20260101-first") == "20260101-first"

    def test_nested_path(self):
        assert _slug_from_url("https://example.com/a/b/c") == "c"

    def test_trailing_slash(self):
        assert _slug_from_url("https://example.com/a/b/") == "b"

    def test_root(self):
        assert _slug_from_url("https://example.com/") == "report"

    def test_bare_domain(self):
        assert _slug_from_url("https://example.com") == "report"


class TestParseRfc2822:
    def test_valid_date(self):
        result = _parse_rfc2822("Thu, 01 Jan 2026 00:00:00 GMT")
        assert result == "2026-01-01T00:00:00+00:00"

    def test_with_offset(self):
        result = _parse_rfc2822("Mon, 17 Mar 2026 12:30:00 +0500")
        assert result == "2026-03-17T07:30:00+00:00"

    def test_none(self):
        assert _parse_rfc2822(None) is None

    def test_empty(self):
        assert _parse_rfc2822("") is None

    def test_garbage(self):
        assert _parse_rfc2822("not a date") is None


# --------------------------------------------------------------------------- #
# _fetch_rss
# --------------------------------------------------------------------------- #

class TestFetchRss:
    def test_parses_items(self, connector):
        resp = MagicMock()
        resp.content = RSS_XML.encode()
        resp.raise_for_status = MagicMock()
        connector.session.get.return_value = resp

        items = connector._fetch_rss()
        assert len(items) == 2
        assert items[0]["title"] == "First Post"
        assert items[0]["link"] == "https://tlpblack.net/blog/20260101-first"
        assert items[0]["description"] == "Description one"
        assert items[0]["pub_date"] == "Thu, 01 Jan 2026 00:00:00 GMT"
        assert items[1]["title"] == "Second Post"

    def test_skips_items_without_link(self, connector):
        xml = """<?xml version="1.0"?>
        <rss version="2.0"><channel>
          <item><title>No Link</title></item>
          <item><title>Has Link</title><link>https://example.com/a</link></item>
        </channel></rss>"""
        resp = MagicMock()
        resp.content = xml.encode()
        resp.raise_for_status = MagicMock()
        connector.session.get.return_value = resp

        items = connector._fetch_rss()
        assert len(items) == 1
        assert items[0]["title"] == "Has Link"

    def test_http_error_returns_none(self, connector):
        connector.session.get.side_effect = Exception("connection refused")
        assert connector._fetch_rss() is None

    def test_malformed_xml_returns_none(self, connector):
        resp = MagicMock()
        resp.content = b"<not>xml<"
        resp.raise_for_status = MagicMock()
        connector.session.get.return_value = resp

        assert connector._fetch_rss() is None

    def test_empty_feed(self, connector):
        xml = '<?xml version="1.0"?><rss version="2.0"><channel></channel></rss>'
        resp = MagicMock()
        resp.content = xml.encode()
        resp.raise_for_status = MagicMock()
        connector.session.get.return_value = resp

        items = connector._fetch_rss()
        assert items == []

    def test_missing_optional_fields(self, connector):
        xml = """<?xml version="1.0"?>
        <rss version="2.0"><channel>
          <item><link>https://example.com/x</link></item>
        </channel></rss>"""
        resp = MagicMock()
        resp.content = xml.encode()
        resp.raise_for_status = MagicMock()
        connector.session.get.return_value = resp

        items = connector._fetch_rss()
        assert len(items) == 1
        assert items[0]["title"] == ""
        assert items[0]["description"] == ""
        assert items[0]["pub_date"] == ""


# --------------------------------------------------------------------------- #
# Host allow-list
# --------------------------------------------------------------------------- #

class TestHostAllowList:
    def test_hosts_from_base_url(self):
        assert _allowed_hosts("https://tlpblack.net") == {"tlpblack.net", "www.tlpblack.net"}

    def test_hosts_from_www_base_url(self):
        assert _allowed_hosts("https://www.tlpblack.net/") == {"tlpblack.net", "www.tlpblack.net"}

    def test_on_site_link_allowed(self):
        allowed = _allowed_hosts("https://tlpblack.net")
        assert _host_allowed("https://tlpblack.net/blog/x", allowed)
        assert _host_allowed("https://WWW.tlpblack.net/blog/x", allowed)

    def test_off_site_link_rejected(self):
        allowed = _allowed_hosts("https://tlpblack.net")
        assert not _host_allowed("https://evil.example/blog/x", allowed)
        assert not _host_allowed("https://tlpblack.net.evil.example/x", allowed)
        assert not _host_allowed("file:///etc/passwd", allowed)


# --------------------------------------------------------------------------- #
# Render request against the shared pdf-renderer contract
# --------------------------------------------------------------------------- #

class _FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TestRenderContract:
    """Drives the real microservices/make_pdf.py client; only urlopen is faked."""

    def test_posts_render_url_on_port_8000(self, connector, monkeypatch):
        monkeypatch.delenv("PDF_RENDERER_URL", raising=False)
        seen = {}

        def fake_urlopen(req, timeout):
            seen["url"] = req.full_url
            seen["body"] = json.loads(req.data.decode("utf-8"))
            seen["timeout"] = timeout
            return _FakeResponse(b"%PDF-1.7 raw bytes")

        with patch("urllib.request.urlopen", fake_urlopen):
            pdf = connector._render_live(_make_item(), "2026-12-17T00:00:00+00:00")

        assert pdf == b"%PDF-1.7 raw bytes"
        assert seen["url"] == "http://pdf-renderer:8000/render/url"
        assert seen["body"]["url"] == "https://tlpblack.net/blog/20261001-test-post"
        assert seen["body"]["title"] == "Test Post"
        assert seen["body"]["selectors"] == ["article"]
        assert seen["body"]["timeout"] == 120
        assert seen["body"]["byline"]["published"] == "2026-12-17"
        assert seen["timeout"] == 150

    def test_renderer_url_env_override(self, connector, monkeypatch):
        monkeypatch.setenv("PDF_RENDERER_URL", "http://renderer.test:9000/")
        seen = {}

        def fake_urlopen(req, timeout):
            seen["url"] = req.full_url
            return _FakeResponse(b"%PDF-1.7")

        with patch("urllib.request.urlopen", fake_urlopen):
            connector._render_live(_make_item(), "2026-12-17T00:00:00+00:00")
        assert seen["url"] == "http://renderer.test:9000/render/url"

    def test_422_is_content_unavailable(self, connector):
        def fake_urlopen(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 422, "x", {}, io.BytesIO(b"no article"))

        with patch("urllib.request.urlopen", fake_urlopen):
            with pytest.raises(ContentUnavailable):
                connector._render_live(_make_item(), "2026-12-17T00:00:00+00:00")

    def test_503_is_renderer_unavailable(self, connector):
        def fake_urlopen(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 503, "x", {}, io.BytesIO(b"busy"))

        with patch("urllib.request.urlopen", fake_urlopen):
            with pytest.raises(RendererUnavailable):
                connector._render_live(_make_item(), "2026-12-17T00:00:00+00:00")


# --------------------------------------------------------------------------- #
# _render_with_retry
# --------------------------------------------------------------------------- #

class TestRenderWithRetry:
    def test_success_first_try(self, connector):
        connector._render_live = MagicMock(return_value=b"%PDF-1")
        assert connector._render_with_retry(_make_item(), "2026-12-17") == b"%PDF-1"
        assert connector._render_live.call_count == 1

    def test_retry_on_renderer_unavailable(self, connector):
        connector._render_live = MagicMock(
            side_effect=[RendererUnavailable("x"), RendererUnavailable("x"), b"%PDF-1"]
        )
        assert connector._render_with_retry(_make_item(), "2026-12-17") == b"%PDF-1"
        assert connector._render_live.call_count == 3

    def test_all_retries_exhausted_raises(self, connector):
        connector._render_live = MagicMock(side_effect=RendererUnavailable("down"))
        with pytest.raises(RendererUnavailable):
            connector._render_with_retry(_make_item(), "2026-12-17")
        assert connector._render_live.call_count == 3

    def test_non_pdf_payload_retried(self, connector):
        connector._render_live = MagicMock(side_effect=[b"{json}", b"%PDF-1"])
        assert connector._render_with_retry(_make_item(), "2026-12-17") == b"%PDF-1"

    def test_content_unavailable_returns_none(self, connector):
        connector._render_live = MagicMock(side_effect=ContentUnavailable("422"))
        assert connector._render_with_retry(_make_item(), "2026-12-17") is None
        assert connector._render_live.call_count == 1
        connector.helper.log_warning.assert_called()


class TestFetchHtml:
    def test_returns_bytes(self, connector):
        resp = MagicMock()
        resp.content = b"<html></html>"
        connector.session.get.return_value = resp
        assert connector._fetch_html("https://tlpblack.net/blog/x") == b"<html></html>"

    def test_failure_returns_none(self, connector):
        connector.session.get.side_effect = Exception("boom")
        assert connector._fetch_html("https://tlpblack.net/blog/x") is None


# --------------------------------------------------------------------------- #
# _create_report
# --------------------------------------------------------------------------- #

class TestCreateReport:
    def test_creates_report_with_pdf_and_html(self, connector):
        item = _make_item()
        connector._create_report(item, "2026-10-01T00:00:00+00:00", b"pdf", b"html")

        connector.helper.api.external_reference.create.assert_called_once()
        connector.helper.api.report.create.assert_called_once()
        assert connector.helper.api.stix_domain_object.add_file.call_count == 2

    def test_skips_html_when_none(self, connector):
        item = _make_item()
        connector._create_report(item, "2026-10-01T00:00:00+00:00", b"pdf", None)

        assert connector.helper.api.stix_domain_object.add_file.call_count == 1

    def test_skips_html_when_empty(self, connector):
        item = _make_item()
        connector._create_report(item, "2026-10-01T00:00:00+00:00", b"pdf", b"")

        assert connector.helper.api.stix_domain_object.add_file.call_count == 1

    def test_report_params(self, connector):
        ext_ref = {"id": "ext-ref-123"}
        connector.helper.api.external_reference.create.return_value = ext_ref
        report_obj = {"id": "report-456"}
        connector.helper.api.report.create.return_value = report_obj

        item = _make_item(title="My Title", description="My Desc")
        connector._create_report(item, "2026-10-01T00:00:00+00:00", b"pdf", b"html")

        call_kwargs = connector.helper.api.report.create.call_args
        assert call_kwargs.kwargs["name"] == "My Title"
        assert call_kwargs.kwargs["description"] == "My Desc"
        assert call_kwargs.kwargs["published"] == "2026-10-01T00:00:00+00:00"
        assert call_kwargs.kwargs["report_types"] == ["open-source-reporting"]
        assert call_kwargs.kwargs["confidence"] == 50
        assert call_kwargs.kwargs["createdBy"] == "test-author-id"
        assert call_kwargs.kwargs["objectMarking"] == ["test-marking-id"]
        assert call_kwargs.kwargs["externalReferences"] == ["ext-ref-123"]
        assert call_kwargs.kwargs["update"] is True

    def test_uses_url_as_name_when_title_empty(self, connector):
        connector.helper.api.external_reference.create.return_value = {"id": "x"}
        connector.helper.api.report.create.return_value = {"id": "r"}

        item = _make_item(title="")
        connector._create_report(item, "2026-10-01T00:00:00+00:00", b"pdf", b"html")

        call_kwargs = connector.helper.api.report.create.call_args
        assert call_kwargs.kwargs["name"] == item["link"]

    def test_pdf_filename(self, connector):
        connector.helper.api.external_reference.create.return_value = {"id": "x"}
        connector.helper.api.report.create.return_value = {"id": "r"}

        item = _make_item(link="https://tlpblack.net/blog/20260101-first")
        connector._create_report(item, "2026-10-01T00:00:00+00:00", b"pdf", b"html")

        pdf_call = connector.helper.api.stix_domain_object.add_file.call_args_list[0]
        assert pdf_call.kwargs["file_name"] == "tlpblack-20260101-first.pdf"

    def test_files_are_marked(self, connector):
        connector.helper.api.external_reference.create.return_value = {"id": "x"}
        connector.helper.api.report.create.return_value = {"id": "r"}

        connector._create_report(_make_item(), "2026-10-01T00:00:00+00:00", b"pdf", b"html")

        for call in connector.helper.api.stix_domain_object.add_file.call_args_list:
            assert call.kwargs["fileMarkings"] == ["test-marking-id"]

    def test_no_pdf_still_attaches_html(self, connector):
        connector.helper.api.external_reference.create.return_value = {"id": "x"}
        connector.helper.api.report.create.return_value = {"id": "r"}

        connector._create_report(_make_item(), "2026-10-01T00:00:00+00:00", None, b"html")

        connector.helper.api.report.create.assert_called_once()
        calls = connector.helper.api.stix_domain_object.add_file.call_args_list
        assert len(calls) == 1
        assert calls[0].kwargs["mime_type"] == "text/html"

    def test_html_filename(self, connector):
        connector.helper.api.external_reference.create.return_value = {"id": "x"}
        connector.helper.api.report.create.return_value = {"id": "r"}

        item = _make_item(link="https://tlpblack.net/blog/20260101-first")
        connector._create_report(item, "2026-10-01T00:00:00+00:00", b"pdf", b"html")

        html_call = connector.helper.api.stix_domain_object.add_file.call_args_list[1]
        assert html_call.kwargs["file_name"] == "tlpblack-raw-20260101-first.html"


# --------------------------------------------------------------------------- #
# _ingest_item
# --------------------------------------------------------------------------- #

class TestIngestItem:
    def test_skips_existing_report(self, connector):
        connector.helper.api.report.read.return_value = {"id": "exists"}
        assert connector._ingest_item(_make_item()) == "skipped"

    def test_creates_new_report(self, connector):
        connector.helper.api.report.read.return_value = None
        connector._render_with_retry = MagicMock(return_value=b"%PDF-1")
        connector._fetch_html = MagicMock(return_value=b"html")
        connector._create_report = MagicMock()

        assert connector._ingest_item(_make_item()) == "created"
        args = connector._create_report.call_args.args
        assert args[2] == b"%PDF-1"
        assert args[3] == b"html"
        assert args[1] == _parse_rfc2822(RECENT_PUB_DATE)

    def test_renderer_down_is_failed_and_nothing_written(self, connector):
        connector.helper.api.report.read.return_value = None
        connector._render_with_retry = MagicMock(side_effect=RendererUnavailable("down"))
        connector._create_report = MagicMock()

        assert connector._ingest_item(_make_item()) == "failed"
        connector._create_report.assert_not_called()

    def test_content_unavailable_creates_without_pdf(self, connector):
        connector.helper.api.report.read.return_value = None
        connector._render_with_retry = MagicMock(return_value=None)
        connector._fetch_html = MagicMock(return_value=b"html")
        connector._create_report = MagicMock()

        assert connector._ingest_item(_make_item()) == "created"
        assert connector._create_report.call_args.args[2] is None

    def test_undated_post_skipped_not_stamped(self, connector):
        connector._create_report = MagicMock()
        assert connector._ingest_item(_make_item(pub_date="garbage")) == "out_of_scope"
        assert connector._ingest_item(_make_item(pub_date="")) == "out_of_scope"
        connector._create_report.assert_not_called()
        connector.helper.api.report.read.assert_not_called()

    def test_stale_post_skipped(self, connector):
        connector._create_report = MagicMock()
        item = _make_item(pub_date="Thu, 01 Jan 2015 00:00:00 GMT")
        assert connector._ingest_item(item) == "out_of_scope"
        connector._create_report.assert_not_called()

    def test_max_age_env_widens_window(self, connector, monkeypatch):
        monkeypatch.setenv("CONNECTOR_MAX_AGE_DAYS", "100000")
        connector.helper.api.report.read.return_value = None
        connector._render_with_retry = MagicMock(return_value=b"%PDF-1")
        connector._fetch_html = MagicMock(return_value=None)
        connector._create_report = MagicMock()
        item = _make_item(pub_date="Thu, 01 Jan 2015 00:00:00 GMT")
        assert connector._ingest_item(item) == "created"

    def test_off_site_link_skipped(self, connector):
        connector._create_report = MagicMock()
        item = _make_item(link="https://other.example/blog/x")
        assert connector._ingest_item(item) == "out_of_scope"
        connector._create_report.assert_not_called()
        connector.helper.api.report.read.assert_not_called()


# --------------------------------------------------------------------------- #
# _resolve_graph_references
# --------------------------------------------------------------------------- #

class TestResolveGraphReferences:
    def test_resolves_all(self, connector):
        connector.helper.api.identity.create.return_value = {"id": "author-123"}
        connector.helper.api.marking_definition.read.return_value = {"id": "marking-456"}

        connector._resolve_graph_references()

        assert connector.author_id == "author-123"
        assert connector.marking_id == "marking-456"
        connector.helper.api.vocabulary.create.assert_called_once()

    def test_raises_on_missing_marking(self, connector):
        connector.helper.api.identity.create.return_value = {"id": "a"}
        connector.helper.api.marking_definition.read.return_value = None

        with pytest.raises(RuntimeError, match="Could not resolve marking"):
            connector._resolve_graph_references()

    def test_vocabulary_failure_is_warning(self, connector):
        connector.helper.api.identity.create.return_value = {"id": "a"}
        connector.helper.api.marking_definition.read.return_value = {"id": "m"}
        connector.helper.api.vocabulary.create.side_effect = Exception("conflict")

        connector._resolve_graph_references()
        connector.helper.log_warning.assert_called()


# --------------------------------------------------------------------------- #
# _process
# --------------------------------------------------------------------------- #

class TestProcess:
    def test_full_cycle(self, connector):
        connector.helper.api.work.initiate_work.return_value = "work-1"
        connector._fetch_rss = MagicMock(return_value=[_make_item(), _make_item(
            link="https://tlpblack.net/blog/20260201-second"
        )])
        connector._ingest_item = MagicMock(return_value="created")

        connector._process()

        assert connector._ingest_item.call_count == 2
        connector.helper.api.work.to_processed.assert_called_once()

    def test_rss_failure(self, connector):
        connector.helper.api.work.initiate_work.return_value = "work-1"
        connector._fetch_rss = MagicMock(return_value=None)

        connector._process()

        call_args = connector.helper.api.work.to_processed.call_args
        assert call_args.kwargs.get("in_error") is True or call_args[1].get("in_error") is True

    def test_max_reports_limit(self, connector):
        connector.max_reports = 1
        connector.helper.api.work.initiate_work.return_value = "work-1"
        connector._fetch_rss = MagicMock(return_value=[
            _make_item(), _make_item(link="https://tlpblack.net/blog/second")
        ])
        connector._ingest_item = MagicMock(return_value="created")

        connector._process()

        assert connector._ingest_item.call_count == 1

    def test_counts_outcomes(self, connector):
        connector.helper.api.work.initiate_work.return_value = "work-1"
        connector._fetch_rss = MagicMock(return_value=[
            _make_item(link="https://tlpblack.net/blog/a"),
            _make_item(link="https://tlpblack.net/blog/b"),
            _make_item(link="https://tlpblack.net/blog/c"),
        ])
        connector._ingest_item = MagicMock(side_effect=["created", "skipped", "out_of_scope"])

        connector._process()

        msg = connector.helper.api.work.to_processed.call_args[0][1]
        assert "1 created" in msg
        assert "1 already present" in msg
        assert "1 out of scope" in msg
        assert "0 failed" in msg

    def test_stops_at_renderer_failure(self, connector):
        connector.helper.api.work.initiate_work.return_value = "work-1"
        connector._fetch_rss = MagicMock(return_value=[
            _make_item(link="https://tlpblack.net/blog/a"),
            _make_item(link="https://tlpblack.net/blog/b"),
        ])
        connector._ingest_item = MagicMock(side_effect=["failed", "created"])

        connector._process()

        assert connector._ingest_item.call_count == 1
        msg = connector.helper.api.work.to_processed.call_args[0][1]
        assert "1 failed" in msg

    def test_end_to_end_with_real_client(self, connector, monkeypatch):
        """One run through the real render client and freshness gate."""
        monkeypatch.delenv("PDF_RENDERER_URL", raising=False)
        connector._fetch_rss = MagicMock(return_value=[_make_item()])
        connector.helper.api.report.read.return_value = None
        connector.helper.api.external_reference.create.return_value = {"id": "ext"}
        connector.helper.api.report.create.return_value = {"id": "rep"}
        html_resp = MagicMock()
        html_resp.content = b"<html>post</html>"
        connector.session.get.return_value = html_resp

        with patch("urllib.request.urlopen",
                   lambda req, timeout: _FakeResponse(b"%PDF-1.7 body")):
            connector._process()

        calls = connector.helper.api.stix_domain_object.add_file.call_args_list
        assert [c.kwargs["data"] for c in calls] == [b"%PDF-1.7 body", b"<html>post</html>"]
        assert all(c.kwargs["fileMarkings"] == ["test-marking-id"] for c in calls)
        msg = connector.helper.api.work.to_processed.call_args[0][1]
        assert "1 created" in msg
