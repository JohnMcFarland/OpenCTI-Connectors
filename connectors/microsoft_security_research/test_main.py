"""Offline tests for the Microsoft Security Research connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the REST parsing, the window fetch, the article fields and
one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import main  # sets sys.path for microservices
from main import (
    BROWSER_UA,
    CONTENT_SELECTORS,
    STRIP_SELECTORS,
    MicrosoftSecurityResearchConnector,
    _plain_text,
    _post_description,
    _post_title,
    _published_iso,
    _strip_html,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BLOG = "https://www.microsoft.com/en-us/security/blog"
BODY = "<p>" + " ".join(["Threat actors abused signed installers."] * 12) + "</p>"


def post(pid, title="Unpacking an attack chain", age_days=1, excerpt="A test &amp; more.", body=BODY):
    """
    Input:  id and fields.
    Process: build a dict shaped like the WordPress REST payload.
    Output: REST post dict.
    """
    when = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S")
    return {"id": pid, "date_gmt": when, "modified_gmt": when,
            "link": f"{BLOG}/2026/12/01/post-{pid}/",
            "title": {"rendered": title}, "excerpt": {"rendered": f"<p>{excerpt}</p>"},
            "content": {"rendered": body}}


class FakeResp:
    """Minimal requests.Response stand-in: status, JSON body, X-WP-Total."""

    def __init__(self, status, data=None, total=None, bad_json=False):
        """Input: status, body, total, bad_json. Output: a fake response."""
        self.status_code, self._data, self._bad = status, data, bad_json
        self.headers = {"X-WP-Total": str(total)} if total is not None else {}

    def json(self):
        """Input: none. Output: the body, or ValueError when bad_json."""
        if self._bad:
            raise ValueError("not json")
        return self._data


@pytest.fixture
def conn(monkeypatch):
    """Input: none. Output: a dry-run connector with sleeps disabled."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    return MicrosoftSecurityResearchConnector(dry_run=True)


# ---------------------------------------------------------------- helpers

def test_strip_html():
    assert _strip_html(None) == "" and _strip_html("") == ""
    assert _strip_html("<p>hello <b>world</b></p>") == "hello world"
    assert _strip_html("a &amp; b &lt; c") == "a & b < c"
    assert _strip_html("  <p> padded </p>\n") == "padded"
    assert _plain_text("<p>one</p><p>two&nbsp;three</p>") == "one two three"
    assert _plain_text(None) == ""


def test_published_iso():
    assert _published_iso({"date_gmt": "2026-01-15T12:00:00"}) == "2026-01-15T12:00:00+00:00"
    assert _published_iso({"date_gmt": "", "modified_gmt": "2026-01-16T08:00:00"}) == "2026-01-16T08:00:00+00:00"
    assert _published_iso({"date_gmt": "1999-12-31T00:00:00"}) is None
    assert _published_iso({"date_gmt": "garbage"}) is None
    assert _published_iso({}) is None
    assert _published_iso({"date_gmt": "2026-01-15T12:00:00",
                           "modified_gmt": "2026-02-01T00:00:00"}).startswith("2026-01-15")


def test_title_and_description():
    assert _post_title({"title": {"rendered": "Storm-0501 &#8211; update"}}) == "Storm-0501 " + chr(0x2013) + " update"
    assert _post_title({}) == ""
    assert _post_description({"excerpt": {"rendered": "<p>Short &amp; clear.</p>"}}) == "Short & clear."
    assert _post_description({}) == ""


def test_settings_defaults(conn):
    assert conn.api_url == f"{BLOG}/wp-json/wp/v2/posts"
    assert conn.content_type_id == 3663 and conn.per_page == 100
    assert conn.author_name == "Microsoft Security Research"
    assert conn.session.headers["User-Agent"] == BROWSER_UA


def test_per_page_is_clamped(monkeypatch):
    monkeypatch.setenv("MICROSOFT_SECURITY_RESEARCH_PER_PAGE", "500")
    assert MicrosoftSecurityResearchConnector(dry_run=True).per_page == 100


# ---------------------------------------------------------------- REST window

def test_fetch_reads_the_window_oldest_first_across_pages(conn):
    conn.per_page = 2
    calls = []

    def fake_get(url, params=None, timeout=None):
        calls.append(dict(params))
        return FakeResp(200, {1: [post(1), post(2)], 2: [post(3)]}[params["page"]])

    conn.session.get = fake_get
    now = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)
    items = conn.fetch_items(now=now)
    assert [p["id"] for p in items] == [1, 2, 3]
    assert [p["page"] for p in calls] == [1, 2]
    # 7-day gate window plus one day of margin.
    assert calls[0]["after"] == "2026-11-27T12:00:00"
    assert calls[0]["content-type"] == 3663
    assert calls[0]["orderby"] == "date" and calls[0]["order"] == "asc"
    assert "content" in calls[0]["_fields"].split(",")


def test_fetch_failures(conn):
    conn.per_page = 1
    for resp in (FakeResp(500), FakeResp(200, {"not": "a list"}), FakeResp(200, bad_json=True)):
        conn.session.get = lambda url, params=None, timeout=None, r=resp: r
        assert conn.fetch_items() is None

    def boom(url, params=None, timeout=None):
        raise ConnectionError("down")

    conn.session.get = boom
    assert conn.fetch_items() is None
    conn.session.get = lambda url, params=None, timeout=None: (
        FakeResp(200, [post(1)]) if params["page"] == 1 else FakeResp(503))
    assert [p["id"] for p in conn.fetch_items()] == [1]


def test_past_last_page_400_is_empty(conn):
    conn.per_page = 1
    conn.session.get = lambda url, params=None, timeout=None: (
        FakeResp(200, [post(1)]) if params["page"] == 1 else FakeResp(400))
    assert [p["id"] for p in conn.fetch_items()] == [1]


def test_startup_check_logs_total(conn, capsys):
    conn.session.get = lambda url, params=None, timeout=None: FakeResp(200, [{"id": 1}], total=524)
    conn.startup_check()
    assert "524 research posts" in capsys.readouterr().out
    conn.session.get = lambda url, params=None, timeout=None: FakeResp(503)
    conn.startup_check()
    assert "unreachable at startup" in capsys.readouterr().out


# ---------------------------------------------------------------- article

def test_article_fields(conn):
    a = conn.build_article(post(7))
    assert a["url"] == f"{BLOG}/2026/12/01/post-7/" and a["title"] == "Unpacking an attack chain"
    assert a["summary"] == "A test & more." and a["published"].endswith("+00:00")
    assert a["text"].startswith("Threat actors abused") and a["html"] == ""
    assert a["selectors"] == CONTENT_SELECTORS and a["strip"] == STRIP_SELECTORS
    assert a["headers"] == {"User-Agent": BROWSER_UA}
    # An empty title falls back to the URL.
    assert conn.build_article(post(8, title=""))["title"] == f"{BLOG}/2026/12/01/post-8/"


def test_skip_reasons(conn):
    assert conn.skip_reason(post(1)) is None
    assert conn.skip_reason(post(2, age_days=30)).startswith("stale")
    undated = post(3)
    undated["date_gmt"] = undated["modified_gmt"] = ""
    assert conn.skip_reason(undated) == "undated"
    nolink = post(4)
    nolink["link"] = ""
    assert conn.skip_reason(nolink) == "no url"


# ---------------------------------------------------------------- one run

def test_run_writes_new_post_with_live_render(conn):
    from microservices.test_report_connector import FakeHelper, FakeQueue
    conn.helper = FakeHelper()
    conn.author_id, conn.marking_id = "author-1", "tlp-clear"
    conn.queue = FakeQueue()
    present = post(2)
    conn.helper.existing.add(report_id(present["link"]))
    attach = []
    items = [post(1), present, post(3, age_days=30)]
    with patch.object(conn, "fetch_items", return_value=items), \
         patch.object(kit, "render_live_pdf", return_value=b"%PDF") as live, \
         patch.object(kit, "render_html_pdf") as html_render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = conn.process()
    assert conn.RENDER_MODE == "url"
    assert counts["created"] == 1 and counts["present"] == 1 and counts["skipped"] == 1
    html_render.assert_not_called()
    assert live.call_count == 1
    assert live.call_args.args[0] == f"{BLOG}/2026/12/01/post-1/"
    assert live.call_args.args[2] == "Microsoft Security Research"
    assert live.call_args.kwargs["selectors"] == CONTENT_SELECTORS
    assert live.call_args.kwargs["strip"] == STRIP_SELECTORS
    assert live.call_args.kwargs["headers"] == {"User-Agent": BROWSER_UA}
    rep = conn.helper.created[0]
    assert rep["stix_id"] == report_id(f"{BLOG}/2026/12/01/post-1/")
    assert rep["name"] == "Unpacking an attack chain" and rep["description"] == "A test & more."
    assert rep["report_types"] == ["open-source-reporting"] and rep["update"] is False
    assert rep["createdBy"] == "author-1" and rep["objectMarking"] == ["tlp-clear"]
    assert attach[0][2] == "msft-research-post-1.pdf" and attach[0][4] == "tlp-clear"
    assert conn.queue.added[0] == rep["stix_id"]
