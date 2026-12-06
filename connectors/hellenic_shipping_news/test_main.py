"""Offline tests for the Hellenic Shipping News connector (no network, no OpenCTI)."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import main
from main import (
    MAX_DESCRIPTION_CHARS,
    HellenicShippingNewsConnector,
    _build_description,
    _original_source,
    _pdf_body,
    _published_iso,
    _report_id,
    _strip_urls,
)
from microservices.make_pdf import ContentUnavailable, RendererUnavailable

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BODY = "<p>" + " ".join(["Tanker rates rose on the Gulf route."] * 12) + "</p><p>Source: Platts</p>"


def post(pid, title="Tanker rates rise", body=BODY, age_days=1, excerpt="<p>Rates rose. See https://x.example/y</p>"):
    """Input: id and fields. Output: a REST post dict shaped like the WordPress API."""
    when = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S")
    return {"id": pid, "date_gmt": when, "modified_gmt": when,
            "link": f"https://www.hellenicshippingnews.com/post-{pid}/",
            "title": {"rendered": title}, "excerpt": {"rendered": excerpt},
            "content": {"rendered": body}, "categories": [103]}


class FakeHelper:
    """Records OpenCTI calls; report.read finds ids in `existing`."""

    def __init__(self, existing=()):
        h = self
        self.state, self.created, self.refs, self.logs = {}, [], [], []
        self.existing = set(existing)
        self.connect_id = "conn-1"

        class _Report:
            def read(self, id=None):
                return {"id": id} if id in h.existing else None

            def create(self, **kw):
                h.created.append(kw)
                return {"id": "internal-%d" % len(h.created)}

        class _Ref:
            def create(self, **kw):
                h.refs.append(kw)
                return {"id": "ext-%d" % len(h.refs)}

        class _Work:
            def initiate_work(self, *a):
                return "work-1"

            def to_processed(self, *a, **k):
                h.processed = a

        class _Api:
            report = _Report()
            external_reference = _Ref()
            work = _Work()

        self.api = _Api()

    def get_state(self):
        return dict(self.state)

    def set_state(self, s):
        self.state = dict(s)

    def log_info(self, m):
        self.logs.append(("info", m))

    def log_warning(self, m):
        self.logs.append(("warning", m))

    def log_error(self, m):
        self.logs.append(("error", m))


class FakeQueue:
    def __init__(self):
        self.jobs_added = []

    def enqueue(self, *a):
        self.jobs_added.append(a)
        return True

    def jobs(self):
        return []


@pytest.fixture
def conn(monkeypatch):
    """A connector wired to fakes: helper, queue, no sleeping."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = HellenicShippingNewsConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    c.queue = FakeQueue()
    c.per_page = 100
    return c


def run_with(c, posts, render=None):
    """Input: connector, one page of posts, optional render side effect. Output: (attach calls, render calls)."""
    attach, renders = [], []

    def fake_render(html, title, url, connector, byline=None, min_chars=0, timeout=120):
        renders.append({"html": html, "title": title, "url": url, "byline": byline})
        if render:
            return render(url)
        return b"%PDF-1.7 article"

    with patch.object(c, "_fetch_page", side_effect=lambda p: posts if p == 1 else []), \
         patch.object(main, "render_html_pdf", side_effect=fake_render), \
         patch.object(main, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        c._process()
    return attach, renders


# ---------------------------------------------------------------- helpers

def test_strip_urls_and_description():
    assert _strip_urls("See https://a.b/c and www.d.e/f now") == "See and now"
    d = _build_description("Rates rose. See https://x.example/y", "Platts")
    assert d == "Original source: Platts. Rates rose. See"
    assert _build_description("x" * 5000, None) == "x" * MAX_DESCRIPTION_CHARS


def test_original_source():
    assert _original_source("... body text. Source: Platts") == "Platts"
    assert _original_source("... body text. Source: Reuters.") == "Reuters"
    assert _original_source("Source: Platts appears early, then more text follows here.") is None
    assert _original_source("") is None
    # Live examples (2026-12-04): URLs inside the source line are removed.
    assert _original_source("text. Source: By Tuhin Roy, ENGINE, https://www.engine.online/news/") == "By Tuhin Roy, ENGINE"
    assert _original_source("text. Source: Tradeviews ( https://tradeviews.net/a-b/ )") == "Tradeviews"
    assert _original_source("text. Source: Maritime Pilots Association (IMPA)") == "Maritime Pilots Association (IMPA)"


def test_pdf_body_short_falls_back_to_excerpt():
    html, short = _pdf_body(BODY, main._strip_html(BODY), "Ex")
    assert html == BODY and short is False
    html, short = _pdf_body("<p>tiny</p>", "tiny", "Rates <up>")
    assert short is True and "Rates &lt;up&gt;" in html and "Article body not available from source" in html


def test_published_iso_placeholder_is_none():
    assert _published_iso({"date_gmt": "-0001-11-30T00:00:00", "modified_gmt": ""}) is None
    assert _published_iso({"date_gmt": "2026-12-01T08:00:00"}) == "2026-12-01T08:00:00+00:00"


# ---------------------------------------------------------------- one run

def test_new_post_is_written_rendered_marked_and_queued(conn):
    attach, renders = run_with(conn, [post(1)])
    rep = conn.helper.created[0]
    assert rep["stix_id"] == _report_id("https://www.hellenicshippingnews.com/post-1/")
    assert rep["update"] is False and rep["report_types"] == ["open-source-reporting"]
    assert rep["description"] == "Original source: Platts. Rates rose. See"
    assert rep["objectMarking"] == ["tlp-clear"] and rep["createdBy"] == "author-1"
    assert renders[0]["html"] == BODY and renders[0]["byline"]["publisher"] == "Hellenic Shipping News"
    _helper, rid, fname, pdf, marking = attach[0]
    assert rid == "internal-1" and fname == "hellenic-post-1.pdf" and marking == "tlp-clear"
    queued = conn.queue.jobs_added[0]
    assert queued[0] == rep["stix_id"] and "Tanker rates rose" in queued[4]
    assert conn.helper.state["page"] == 1 and conn.helper.state["index"] == 1


def test_existing_stale_and_excluded_posts_are_not_rendered(conn):
    conn.helper.existing.add(_report_id("https://www.hellenicshippingnews.com/post-1/"))
    posts = [post(1), post(2, age_days=30), post(3, title="Baltic Dry Index climbs")]
    attach, renders = run_with(conn, posts)
    assert renders == [] and attach == [] and conn.helper.created == []
    assert conn.helper.state["index"] == 3


def test_renderer_down_stops_without_moving_past_the_post(conn):
    def down(url):
        raise RendererUnavailable("503 busy")
    attach, _ = run_with(conn, [post(1), post(2)], render=down)
    assert conn.helper.created == [] and attach == []
    assert conn.helper.state == {}          # cursor never advanced past post 1


def test_renderer_refusal_skips_and_moves_on(conn):
    def refuse(url):
        if url.endswith("post-1/"):
            raise ContentUnavailable("HTTP 422")
        return b"%PDF ok"
    run_with(conn, [post(1), post(2)], render=refuse)
    assert [r["name"] for r in conn.helper.created] == ["Tanker rates rise"]
    assert conn.helper.state["index"] == 2


def test_short_body_uses_excerpt_note(conn):
    _attach, renders = run_with(conn, [post(1, body="<p>Video only</p>")])
    assert "Article body not available from source" in renders[0]["html"]
    assert len(conn.helper.created) == 1


def test_max_reports_caps_the_run(conn):
    conn.max_reports = 1
    run_with(conn, [post(1), post(2), post(3)])
    assert len(conn.helper.created) == 1


# ---------------------------------------------------------------- dry run

def test_dry_run_writes_nothing(monkeypatch, capsys):
    c = HellenicShippingNewsConnector(dry_run=True)
    assert c.helper is None
    with patch.object(c, "_fetch_newest", return_value=[post(1), post(2, age_days=30)]), \
         patch.object(main, "render_html_pdf") as render:
        totals = c.dry_run()
    assert totals == {"would-write": 1, "stale": 1}
    render.assert_not_called()
    out = capsys.readouterr().out
    assert "WOULD WRITE" in out and "source=Platts" in out
