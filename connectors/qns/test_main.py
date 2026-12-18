"""Unit tests for the QNS connector."""

import io
import json
import urllib.error
from unittest.mock import MagicMock, patch

import pytest

import main
from main import (
    ContentUnavailable,
    QnsConnector,
    RendererUnavailable,
    _report_id,
    _slug_from_url,
    _strip_html,
    _window_start,
)


class _FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #

@pytest.fixture
def connector():
    with patch.object(QnsConnector, "__init__", lambda self: None):
        c = QnsConnector()
    c.base_url = "https://qns.com"
    c.api_url = f"{c.base_url}/wp-json/wp/v2/posts"
    c.per_page = 100
    c.session = MagicMock()
    c.request_delay = 0
    c.render_retries = 3
    c.render_timeout = 120
    c.confidence = 50
    c.report_type = "open-source-reporting"
    c.tlp_name = "TLP:CLEAR"
    c.max_reports = 0
    c.author_id = "test-author-id"
    c.author_name = "QNS"
    c.marking_id = "test-marking-id"
    c.helper = MagicMock()
    c.poll_interval = 0
    c._wp_authors = {1: "Shane O'Brien", 2: "The Old Timer"}
    c._wp_categories = {31: "News", 116: "Neighborhoods", 247: "Jamaica"}
    return c


def _make_post(post_id=1, date="2026-10-03T09:33:51", title="Test Article",
               excerpt="A test article.", link="https://qns.com/2026/10/test-article/",
               author=1, categories=None):
    return {
        "id": post_id,
        "date": date,
        "date_gmt": date,
        "modified_gmt": date,
        "link": link,
        "title": {"rendered": title},
        "excerpt": {"rendered": f"<p>{excerpt}</p>"},
        "author": author,
        "categories": categories or [31, 247],
    }


# --------------------------------------------------------------------------- #
# Pure function tests
# --------------------------------------------------------------------------- #

class TestStripHtml:
    def test_none(self):
        assert _strip_html(None) == ""

    def test_empty(self):
        assert _strip_html("") == ""

    def test_plain_text(self):
        assert _strip_html("hello world") == "hello world"

    def test_strips_tags(self):
        assert _strip_html("<p>hello <b>world</b></p>") == "hello world"

    def test_decodes_entities(self):
        assert _strip_html("a &amp; b &lt; c") == "a & b < c"

    def test_strips_whitespace(self):
        assert _strip_html("  <p> spaced </p>  ") == "spaced"

    def test_nested_tags(self):
        assert _strip_html("<div><span>deep</span></div>") == "deep"

    def test_unicode_entities(self):
        assert _strip_html("don&#8217;t") == "don’t"


class TestReportId:
    def test_deterministic(self):
        url = "https://qns.com/2026/10/test/"
        assert _report_id(url) == _report_id(url)

    def test_starts_with_report_prefix(self):
        assert _report_id("https://qns.com/a/").startswith("report--")

    def test_different_urls_differ(self):
        assert _report_id("https://qns.com/1/") != _report_id("https://qns.com/2/")

    def test_trailing_slash_matters(self):
        assert _report_id("https://qns.com/x") != _report_id("https://qns.com/x/")


class TestSlugFromUrl:
    def test_trailing_slash(self):
        assert _slug_from_url(
            "https://qns.com/2026/10/my-article/"
        ) == "my-article"

    def test_no_trailing_slash(self):
        assert _slug_from_url(
            "https://qns.com/2026/10/my-article"
        ) == "my-article"

    def test_root_url(self):
        assert _slug_from_url("https://qns.com/") == "article"

    def test_empty_string(self):
        assert _slug_from_url("") == "article"


# --------------------------------------------------------------------------- #
# Static method tests
# --------------------------------------------------------------------------- #

class TestPublishedIso:
    def test_normal_date_gmt(self):
        post = {"date_gmt": "2026-10-03T09:33:51", "modified_gmt": "2026-10-03T10:00:00"}
        assert QnsConnector._published_iso(post) == "2026-10-03T09:33:51+00:00"

    def test_falls_back_to_modified_gmt(self):
        post = {"date_gmt": "", "modified_gmt": "2025-12-01T09:00:00"}
        assert QnsConnector._published_iso(post) == "2025-12-01T09:00:00+00:00"

    def test_both_missing(self):
        assert QnsConnector._published_iso({}) is None
        assert QnsConnector._published_iso({"date_gmt": None, "modified_gmt": None}) is None

    def test_year_below_2000_rejected(self):
        post = {"date_gmt": "1999-01-01T00:00:00", "modified_gmt": "1998-06-15T00:00:00"}
        assert QnsConnector._published_iso(post) is None

    def test_malformed_date(self):
        post = {"date_gmt": "not-a-date", "modified_gmt": "also-bad"}
        assert QnsConnector._published_iso(post) is None

    def test_prefers_date_over_modified(self):
        post = {"date_gmt": "2020-01-01T00:00:00", "modified_gmt": "2026-06-01T00:00:00"}
        assert QnsConnector._published_iso(post) == "2020-01-01T00:00:00+00:00"


class TestPostTitle:
    def test_normal(self):
        post = {"title": {"rendered": "Hello World"}}
        assert QnsConnector._post_title(post) == "Hello World"

    def test_html_entities(self):
        post = {"title": {"rendered": "Arts &amp; Entertainment"}}
        assert QnsConnector._post_title(post) == "Arts & Entertainment"

    def test_missing_title(self):
        assert QnsConnector._post_title({}) == ""
        assert QnsConnector._post_title({"title": None}) == ""

    def test_html_tags_stripped(self):
        post = {"title": {"rendered": "<em>Bold</em> Move"}}
        assert QnsConnector._post_title(post) == "Bold Move"


# --------------------------------------------------------------------------- #
# Instance method tests
# --------------------------------------------------------------------------- #

class TestScopeSig:
    def test_names_date_order(self, connector):
        assert connector._scope_sig() == "all-date-asc"


class TestSaveCursor:
    def test_persists_state(self, connector):
        connector._save_cursor(3, 7)
        connector.helper.set_state.assert_called_once_with(
            {"page": 3, "index": 7, "window_after": None, "scope_sig": "all-date-asc"}
        )

    def test_with_window_after(self, connector):
        connector._save_cursor(1, 0, "2026-10-01T00:00:00")
        connector.helper.set_state.assert_called_once_with({
            "page": 1, "index": 0,
            "window_after": "2026-10-01T00:00:00", "scope_sig": "all-date-asc",
        })


class TestAuthorByline:
    def test_known_author(self, connector):
        post = {"author": 1}
        assert connector._author_byline(post) == "Shane O'Brien"

    def test_unknown_author(self, connector):
        post = {"author": 999}
        assert connector._author_byline(post) == ""

    def test_no_author_field(self, connector):
        assert connector._author_byline({}) == ""


class TestCategoryNames:
    def test_known_categories(self, connector):
        post = {"categories": [31, 247]}
        assert connector._category_names(post) == ["News", "Jamaica"]

    def test_unknown_category_shows_id(self, connector):
        post = {"categories": [31, 99999]}
        assert connector._category_names(post) == ["News", "99999"]

    def test_empty_categories(self, connector):
        assert connector._category_names({"categories": []}) == []
        assert connector._category_names({}) == []


class TestFetchPage:
    def test_success(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = [{"id": 1}, {"id": 2}]
        connector.session.get.return_value = mock_resp

        result = connector._fetch_page(1)
        assert result == [{"id": 1}, {"id": 2}]

    def test_http_400_returns_empty(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 400
        connector.session.get.return_value = mock_resp

        assert connector._fetch_page(99) == []

    def test_http_500_returns_none(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 500
        connector.session.get.return_value = mock_resp

        assert connector._fetch_page(1) is None
        connector.helper.log_error.assert_called()

    def test_network_error_returns_none(self, connector):
        connector.session.get.side_effect = ConnectionError("timeout")

        assert connector._fetch_page(1) is None
        connector.helper.log_error.assert_called()

    def test_non_json_returns_none(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.side_effect = ValueError("not json")
        connector.session.get.return_value = mock_resp

        assert connector._fetch_page(1) is None

    def test_non_list_json_returns_none(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"error": "something"}
        connector.session.get.return_value = mock_resp

        assert connector._fetch_page(1) is None

    def test_passes_window_after(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = []
        connector.session.get.return_value = mock_resp

        connector._fetch_page(1, window_after="2026-01-01T00:00:00")
        call_kwargs = connector.session.get.call_args
        params = call_kwargs.kwargs.get("params") or call_kwargs[1].get("params")
        assert params["after"] == "2026-01-01T00:00:00"

    def test_orders_by_date_ascending(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = []
        connector.session.get.return_value = mock_resp

        connector._fetch_page(1, window_after="2026-01-01T00:00:00")
        params = connector.session.get.call_args.kwargs["params"]
        assert params["orderby"] == "date"
        assert params["order"] == "asc"
        assert "date" in params["_fields"].split(",")

    def test_no_window_after_omits_param(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = []
        connector.session.get.return_value = mock_resp

        connector._fetch_page(1)
        call_kwargs = connector.session.get.call_args
        params = call_kwargs.kwargs.get("params") or call_kwargs[1].get("params")
        assert "after" not in params


class TestWindowStart:
    def test_subtracts_one_second(self):
        assert _window_start("2026-10-03T09:33:51") == "2026-10-03T09:33:50"

    def test_day_boundary(self):
        assert _window_start("2026-10-03T00:00:00") == "2026-10-02T23:59:59"

    def test_missing_or_bad(self):
        assert _window_start(None) is None
        assert _window_start("") is None
        assert _window_start("garbage") is None


class TestRenderContract:
    """Drives the real microservices/make_pdf.py client; only urlopen is faked."""

    def test_posts_render_url_on_port_8000(self, connector, monkeypatch):
        monkeypatch.delenv("PDF_RENDERER_URL", raising=False)
        seen = {}

        def fake_urlopen(req, timeout):
            seen["url"] = req.full_url
            seen["body"] = json.loads(req.data.decode("utf-8"))
            seen["timeout"] = timeout
            return _FakeResponse(b"%PDF-1.7 raw")

        post = _make_post(title="Queens Story")
        with patch("urllib.request.urlopen", fake_urlopen):
            pdf = connector._render_live(post, "2026-10-03T09:33:51+00:00")

        assert pdf == b"%PDF-1.7 raw"
        assert seen["url"] == "http://pdf-renderer:8000/render/url"
        assert seen["body"]["url"] == post["link"]
        assert seen["body"]["title"] == "Queens Story"
        assert seen["body"]["selectors"] == ["article"]
        assert ".addthis_inline_share_toolbox" in seen["body"]["strip"]
        assert seen["body"]["byline"] == {
            "publisher": "QNS", "published": "2026-10-03", "author": "Shane O'Brien",
        }
        assert seen["body"]["timeout"] == 120
        assert seen["timeout"] == 150

    def test_422_is_content_unavailable(self, connector):
        def fake_urlopen(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 422, "x", {}, io.BytesIO(b"none"))

        with patch("urllib.request.urlopen", fake_urlopen):
            with pytest.raises(ContentUnavailable):
                connector._render_live(_make_post(), "2026-10-03T09:33:51+00:00")

    def test_connection_refused_is_renderer_unavailable(self, connector):
        def fake_urlopen(req, timeout):
            raise urllib.error.URLError("refused")

        with patch("urllib.request.urlopen", fake_urlopen):
            with pytest.raises(RendererUnavailable):
                connector._render_live(_make_post(), "2026-10-03T09:33:51+00:00")


class TestRenderWithRetry:
    def test_success_first_try(self, connector):
        connector._render_live = MagicMock(return_value=b"%PDF-1")
        assert connector._render_with_retry(_make_post(), "2026-10-03") == b"%PDF-1"
        assert connector._render_live.call_count == 1

    def test_retries_on_renderer_unavailable(self, connector):
        connector._render_live = MagicMock(
            side_effect=[RendererUnavailable("busy"), b"%PDF-1"]
        )
        assert connector._render_with_retry(_make_post(), "2026-10-03") == b"%PDF-1"
        assert connector._render_live.call_count == 2

    def test_exhausts_retries_and_raises(self, connector):
        connector._render_live = MagicMock(side_effect=RendererUnavailable("down"))
        with pytest.raises(RendererUnavailable):
            connector._render_with_retry(_make_post(), "2026-10-03")
        assert connector._render_live.call_count == 3

    def test_non_pdf_payload_retried(self, connector):
        connector._render_live = MagicMock(side_effect=[b"{}", b"%PDF-1"])
        assert connector._render_with_retry(_make_post(), "2026-10-03") == b"%PDF-1"

    def test_content_unavailable_returns_none(self, connector):
        connector._render_live = MagicMock(side_effect=ContentUnavailable("422"))
        assert connector._render_with_retry(_make_post(), "2026-10-03") is None
        assert connector._render_live.call_count == 1


class TestFetchHtml:
    def test_returns_bytes(self, connector):
        resp = MagicMock()
        resp.content = b"<html/>"
        connector.session.get.return_value = resp
        assert connector._fetch_html("https://qns.com/x/") == b"<html/>"

    def test_failure_returns_none(self, connector):
        connector.session.get.side_effect = Exception("boom")
        assert connector._fetch_html("https://qns.com/x/") is None
        connector.helper.log_warning.assert_called()


class TestCreateReport:
    def test_creates_all_graph_objects(self, connector):
        post = _make_post(title="Queens Murder", excerpt="A man was stabbed.")
        connector.helper.api.external_reference.create.return_value = {"id": "ref-1"}
        connector.helper.api.report.create.return_value = {"id": "report-1"}

        connector._create_report(
            post, "2026-10-03T09:33:51+00:00", b"pdf-bytes", b"html-bytes"
        )

        connector.helper.api.external_reference.create.assert_called_once()
        ext_ref_call = connector.helper.api.external_reference.create.call_args
        assert ext_ref_call.kwargs["source_name"] == "QNS"
        assert ext_ref_call.kwargs["url"] == post["link"]

        connector.helper.api.report.create.assert_called_once()
        report_call = connector.helper.api.report.create.call_args
        assert report_call.kwargs["name"] == "Queens Murder"
        assert "A man was stabbed." in report_call.kwargs["description"]
        assert "Shane O'Brien" in report_call.kwargs["description"]
        assert "[News, Jamaica]" in report_call.kwargs["description"]
        assert report_call.kwargs["confidence"] == 50
        assert report_call.kwargs["createdBy"] == "test-author-id"
        assert report_call.kwargs["objectMarking"] == ["test-marking-id"]
        assert report_call.kwargs["update"] is True

        assert connector.helper.api.stix_domain_object.add_file.call_count == 2

    def test_pdf_filename(self, connector):
        post = _make_post(link="https://qns.com/2026/10/my-article/")
        connector.helper.api.external_reference.create.return_value = {"id": "ref-1"}
        connector.helper.api.report.create.return_value = {"id": "report-1"}

        connector._create_report(post, "2026-10-03T09:33:51+00:00", b"pdf", b"html")

        file_calls = connector.helper.api.stix_domain_object.add_file.call_args_list
        assert file_calls[0].kwargs["file_name"] == "qns-my-article.pdf"
        assert file_calls[1].kwargs["file_name"] == "qns-raw-my-article.html"

    def test_files_are_marked(self, connector):
        connector.helper.api.external_reference.create.return_value = {"id": "ref-1"}
        connector.helper.api.report.create.return_value = {"id": "report-1"}

        connector._create_report(_make_post(), "2026-10-03T09:33:51+00:00", b"pdf", b"html")

        for call in connector.helper.api.stix_domain_object.add_file.call_args_list:
            assert call.kwargs["fileMarkings"] == ["test-marking-id"]

    def test_no_pdf_still_creates_report(self, connector):
        connector.helper.api.external_reference.create.return_value = {"id": "ref-1"}
        connector.helper.api.report.create.return_value = {"id": "report-1"}

        connector._create_report(_make_post(), "2026-10-03T09:33:51+00:00", None, b"html")

        connector.helper.api.report.create.assert_called_once()
        calls = connector.helper.api.stix_domain_object.add_file.call_args_list
        assert len(calls) == 1
        assert calls[0].kwargs["mime_type"] == "text/html"

    def test_no_html_skips_second_attachment(self, connector):
        post = _make_post()
        connector.helper.api.external_reference.create.return_value = {"id": "ref-1"}
        connector.helper.api.report.create.return_value = {"id": "report-1"}

        connector._create_report(post, "2026-10-03T09:33:51+00:00", b"pdf", None)

        assert connector.helper.api.stix_domain_object.add_file.call_count == 1

    def test_falls_back_to_url_as_name(self, connector):
        post = _make_post(title="")
        connector.helper.api.external_reference.create.return_value = {"id": "ref-1"}
        connector.helper.api.report.create.return_value = {"id": "report-1"}

        connector._create_report(post, "2026-10-03T09:33:51+00:00", b"pdf", None)

        report_call = connector.helper.api.report.create.call_args
        assert report_call.kwargs["name"] == post["link"]

    def test_no_byline_no_excerpt_uses_categories(self, connector):
        post = _make_post(excerpt="", author=999)
        connector.helper.api.external_reference.create.return_value = {"id": "ref-1"}
        connector.helper.api.report.create.return_value = {"id": "report-1"}

        connector._create_report(post, "2026-10-03T09:33:51+00:00", b"pdf", None)

        report_call = connector.helper.api.report.create.call_args
        assert report_call.kwargs["description"] == "[News, Jamaica]"


class TestPaginateWpEndpoint:
    def test_single_page(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = [
            {"id": 1, "name": "News"},
            {"id": 2, "name": "Arts &amp; Entertainment"},
        ]
        connector.session.get.return_value = mock_resp

        result = connector._paginate_wp_endpoint("categories")
        assert result == {1: "News", 2: "Arts & Entertainment"}

    def test_html_entities_unescaped(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = [
            {"id": 1, "name": "Dining &amp; Nightlife"},
        ]
        connector.session.get.return_value = mock_resp

        result = connector._paginate_wp_endpoint("categories")
        assert result[1] == "Dining & Nightlife"

    def test_400_stops_pagination(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 400
        connector.session.get.return_value = mock_resp

        result = connector._paginate_wp_endpoint("users")
        assert result == {}

    def test_network_error_stops(self, connector):
        connector.session.get.side_effect = ConnectionError("fail")

        result = connector._paginate_wp_endpoint("users")
        assert result == {}
        connector.helper.log_warning.assert_called()


class TestResolveGraphReferences:
    def test_happy_path(self, connector):
        connector.helper.api.identity.create.return_value = {"id": "author-1"}
        connector.helper.api.marking_definition.read.return_value = {"id": "mark-1"}
        connector._paginate_wp_endpoint = MagicMock(return_value={})
        connector._probe_total = MagicMock(return_value=163121)

        connector._resolve_graph_references()

        assert connector.author_id == "author-1"
        assert connector.marking_id == "mark-1"
        connector.helper.api.vocabulary.create.assert_called_once()

    def test_missing_marking_raises(self, connector):
        connector.helper.api.identity.create.return_value = {"id": "author-1"}
        connector.helper.api.marking_definition.read.return_value = None

        with pytest.raises(RuntimeError, match="Could not resolve marking"):
            connector._resolve_graph_references()

    def test_vocabulary_failure_continues(self, connector):
        connector.helper.api.identity.create.return_value = {"id": "author-1"}
        connector.helper.api.marking_definition.read.return_value = {"id": "mark-1"}
        connector.helper.api.vocabulary.create.side_effect = RuntimeError("conflict")
        connector._paginate_wp_endpoint = MagicMock(return_value={})
        connector._probe_total = MagicMock(return_value=100)

        connector._resolve_graph_references()

        connector.helper.log_warning.assert_called()
        assert connector.marking_id == "mark-1"

    def test_probe_total_none_logs_error(self, connector):
        connector.helper.api.identity.create.return_value = {"id": "author-1"}
        connector.helper.api.marking_definition.read.return_value = {"id": "mark-1"}
        connector._paginate_wp_endpoint = MagicMock(return_value={})
        connector._probe_total = MagicMock(return_value=None)

        connector._resolve_graph_references()

        error_calls = [
            str(c) for c in connector.helper.log_error.call_args_list
        ]
        assert any("unreachable" in c for c in error_calls)


class TestProbeTotal:
    def test_returns_total_from_header(self, connector):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {"X-WP-Total": "163121"}
        mock_resp.raise_for_status = MagicMock()
        connector.session.get.return_value = mock_resp

        assert connector._probe_total() == 163121

    def test_returns_none_on_network_error(self, connector):
        connector.session.get.side_effect = ConnectionError()
        assert connector._probe_total() is None


# --------------------------------------------------------------------------- #
# Run loop
# --------------------------------------------------------------------------- #

def _posts(n, start_id=1, day="2026-10-03"):
    return [
        _make_post(
            post_id=start_id + i,
            date=f"{day}T09:{i // 60:02d}:{i % 60:02d}",
            link=f"https://qns.com/2026/10/post-{start_id + i}/",
        )
        for i in range(n)
    ]


class TestProcess:
    def _setup(self, connector, state=None):
        connector.helper.get_state.return_value = state
        connector.helper.api.work.initiate_work.return_value = "work-1"
        connector.helper.api.report.read.return_value = None
        connector._render_with_retry = MagicMock(return_value=b"%PDF-1")
        connector._fetch_html = MagicMock(return_value=b"html")
        connector._create_report = MagicMock()

    def _last_state(self, connector):
        return connector.helper.set_state.call_args.args[0]

    def test_short_page_creates_all_and_parks_cursor(self, connector):
        self._setup(connector)
        connector._fetch_page = MagicMock(return_value=_posts(3))

        connector._process()

        assert connector._create_report.call_count == 3
        assert self._last_state(connector)["page"] == 1
        assert self._last_state(connector)["index"] == 3
        msg = connector.helper.api.work.to_processed.call_args.args[1]
        assert "3 created" in msg

    def test_renderer_down_keeps_cursor_on_post(self, connector):
        self._setup(connector)
        connector._fetch_page = MagicMock(return_value=_posts(3))
        connector._render_with_retry = MagicMock(
            side_effect=[b"%PDF-1", RendererUnavailable("down"), b"%PDF-1"]
        )

        connector._process()

        assert connector._create_report.call_count == 1
        state = self._last_state(connector)
        assert (state["page"], state["index"]) == (1, 1)
        msg = connector.helper.api.work.to_processed.call_args.args[1]
        assert "1 failed" in msg

    def test_retry_next_poll_resumes_on_failed_post(self, connector):
        self._setup(connector, state={
            "page": 1, "index": 1, "window_after": None, "scope_sig": "all-date-asc",
        })
        posts = _posts(3)
        connector._fetch_page = MagicMock(return_value=posts)

        connector._process()

        rendered = [c.args[0]["link"] for c in connector._render_with_retry.call_args_list]
        assert rendered == [posts[1]["link"], posts[2]["link"]]

    def test_content_unavailable_creates_report_without_pdf(self, connector):
        self._setup(connector)
        connector._fetch_page = MagicMock(return_value=_posts(1))
        connector._render_with_retry = MagicMock(return_value=None)

        connector._process()

        assert connector._create_report.call_args.args[2] is None

    def test_undated_post_skipped_not_stamped(self, connector):
        self._setup(connector)
        posts = _posts(2)
        posts[0]["date_gmt"] = None
        posts[0]["modified_gmt"] = None
        connector._fetch_page = MagicMock(return_value=posts)

        connector._process()

        assert connector._create_report.call_count == 1
        assert connector._create_report.call_args.args[0]["id"] == posts[1]["id"]
        msg = connector.helper.api.work.to_processed.call_args.args[1]
        assert "1 undated" in msg

    def test_existing_report_skipped(self, connector):
        self._setup(connector)
        connector._fetch_page = MagicMock(return_value=_posts(2))
        connector.helper.api.report.read.side_effect = [{"id": "x"}, None]

        connector._process()

        assert connector._create_report.call_count == 1

    def test_old_scope_signature_resets_cursor(self, connector):
        self._setup(connector, state={"page": 50, "index": 7, "scope_sig": "all"})
        connector._fetch_page = MagicMock(return_value=[])

        connector._process()

        assert connector._fetch_page.call_args.args[0] == 1

    def test_window_slides_on_post_date_at_page_limit(self, connector, monkeypatch):
        monkeypatch.setattr(main, "MAX_WP_PAGES", 2)
        connector.per_page = 2
        self._setup(connector)
        connector.helper.api.report.read.return_value = {"id": "exists"}
        pages = {
            (1, None): _posts(2, 1),
            (2, None): _posts(2, 3, day="2026-10-04"),
            (1, "2026-10-04T09:00:00"): _posts(1, 5, day="2026-10-05"),
        }
        connector._fetch_page = MagicMock(
            side_effect=lambda page, window_after=None: pages[(page, window_after)]
        )

        connector._process()

        calls = [c.args for c in connector._fetch_page.call_args_list]
        assert calls == [(1, None), (2, None), (1, "2026-10-04T09:00:00")]
        state = self._last_state(connector)
        assert state["window_after"] == "2026-10-04T09:00:00"
        assert (state["page"], state["index"]) == (1, 1)

    def test_end_to_end_with_real_client(self, connector, monkeypatch):
        """One run through the real render client; HTTP and OpenCTI are mocked."""
        monkeypatch.delenv("PDF_RENDERER_URL", raising=False)
        connector.helper.get_state.return_value = None
        connector.helper.api.work.initiate_work.return_value = "work-1"
        connector.helper.api.report.read.return_value = None
        connector.helper.api.external_reference.create.return_value = {"id": "ext"}
        connector.helper.api.report.create.return_value = {"id": "rep"}
        connector._fetch_page = MagicMock(return_value=_posts(1))
        html_resp = MagicMock()
        html_resp.content = b"<html>article</html>"
        connector.session.get.return_value = html_resp

        with patch("urllib.request.urlopen",
                   lambda req, timeout: _FakeResponse(b"%PDF-1.7 body")):
            connector._process()

        calls = connector.helper.api.stix_domain_object.add_file.call_args_list
        assert [c.kwargs["data"] for c in calls] == [b"%PDF-1.7 body", b"<html>article</html>"]
        assert all(c.kwargs["fileMarkings"] == ["test-marking-id"] for c in calls)
