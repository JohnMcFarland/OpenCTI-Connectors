"""Offline tests for the shared connector kit (no network, no OpenCTI)."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import microservices.report_connector as kit
from microservices.make_pdf import ContentUnavailable, RendererUnavailable
from microservices.report_connector import Article, ReportConnector, pdf_body, report_id

NOW = datetime.now(timezone.utc).replace(microsecond=0)
BODY = "<p>" + " ".join(["Moscow expanded its presence in the region."] * 10) + "</p>"
TEXT = " ".join(["Moscow expanded its presence in the region."] * 10)


def item(n, age_days=1, body=BODY, text=TEXT, url=None):
    """Input: number and fields. Output: a raw item for the test connector."""
    return {"url": url if url is not None else f"https://example.org/a-{n}/", "title": f"Title {n}",
            "published": (NOW - timedelta(days=age_days)).isoformat() if age_days is not None else None,
            "html": body, "text": text}


class Demo(ReportConnector):
    """Minimal connector: items are given in a list."""

    NAME = "Demo Publisher"
    FILE_PREFIX = "demo"

    def setup(self, config):
        self.items = []

    def fetch_items(self):
        return self.items

    def item_url(self, it):
        return it["url"]

    def item_published(self, it):
        return it["published"]

    def build_article(self, it):
        return Article(url=it["url"], title=it["title"], published=it["published"],
                       summary="Short summary.", html=it["html"], text=it["text"])


class FakeHelper:
    """Records OpenCTI calls; report.read finds ids in `existing` (each with a
    PDF, except the ids in `nopdf`)."""

    def __init__(self):
        h = self
        self.created, self.logs, self.existing, self.types = [], [], set(), {}
        self.nopdf, self.reads = set(), []
        self.connect_id = "conn-1"

        class _Report:
            def read(self, id=None, **kw):
                h.reads.append(kw)
                if id not in h.existing:
                    return None
                files = [] if id in h.nopdf else [{"id": "file-1", "name": "demo-x.pdf"}]
                return {"id": id, "report_types": h.types.get(id, ["open-source-reporting"]),
                        "importFiles": files}

            def create(self, **kw):
                h.created.append(kw)
                return {"id": "internal-%d" % len(h.created)}

        class _Ref:
            def create(self, **kw):
                return {"id": "ext-" + kw["url"]}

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

    def log_info(self, m):
        self.logs.append(("info", m))

    def log_warning(self, m):
        self.logs.append(("warning", m))

    def log_error(self, m):
        self.logs.append(("error", m))


class FakeQueue:
    """Records enqueue calls like ClassifyQueue.enqueue."""

    def __init__(self):
        self.added = []

    def enqueue(self, stix_id, url, title, description, content):
        self.added.append(stix_id)
        return True


@pytest.fixture
def conn(monkeypatch, tmp_path):
    """A Demo connector wired to a fake helper; no sleeping; refusals file in tmp_path."""
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = Demo(dry_run=True)
    c.refusals_path = str(tmp_path / "render-refusals.json")
    c.refused = {}
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    return c


def run(c, items, render=None, live=None):
    """Input: connector, items, optional render side effects. Output: (attach calls, renders)."""
    attach, renders = [], []

    def fake_html(html, title, url, connector, byline=None, min_chars=0, timeout=120):
        renders.append({"mode": "html", "html": html, "url": url, "byline": byline, "connector": connector})
        return render(url) if render else b"%PDF-1.7"

    def fake_url(url, title, connector, byline=None, selectors="generic", strip=None, timeout=120, headers=None):
        renders.append({"mode": "url", "url": url, "selectors": selectors, "headers": headers})
        return live(url) if live else b"%PDF-1.7 live"

    c.items = items
    with patch.object(kit, "render_html_pdf", side_effect=fake_html), \
         patch.object(kit, "render_live_pdf", side_effect=fake_url), \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    return attach, renders, counts


def test_pdf_body_fallback():
    assert pdf_body(BODY, TEXT, "s") == (BODY, False)
    out, short = pdf_body("<p>x</p>", "x", "A <b>")
    assert short and "A &lt;b&gt;" in out and "Article body not available" in out


def test_new_item_written_once_marked_default_type_not_updated(conn):
    attach, renders, counts = run(conn, [item(1)])
    rep = conn.helper.created[0]
    assert rep["stix_id"] == report_id("https://example.org/a-1/")
    assert rep["update"] is False and rep["objectMarking"] == ["tlp-clear"]
    assert rep["report_types"] == ["open-source-reporting"]
    assert rep["externalReferences"] == ["ext-https://example.org/a-1/"]
    assert renders[0]["html"] == BODY and renders[0]["byline"]["publisher"] == "Demo Publisher"
    _h, rid, fname, _pdf, marking = attach[0]
    assert rid == "internal-1" and fname == "demo-a-1.pdf" and marking == "tlp-clear"
    assert counts["created"] == 1


def test_present_stale_undated_and_urlless_items_are_not_rendered(conn):
    conn.helper.existing.add(report_id("https://example.org/a-1/"))
    _a, renders, counts = run(conn, [item(1), item(2, age_days=30), item(3, age_days=None), item(4, url="")])
    assert renders == [] and conn.helper.created == []
    assert counts["present"] == 1 and counts["skipped"] == 3


def test_renderer_down_stops_the_run(conn):
    def down(url):
        raise RendererUnavailable("503")
    _a, renders, _c = run(conn, [item(1), item(2)], render=down)
    assert len(renders) == 1 and conn.helper.created == []


def test_renderer_refusal_skips_one_item(conn):
    def refuse(url):
        if url.endswith("a-1/"):
            raise ContentUnavailable("HTTP 422")
        return b"%PDF ok"
    _a, _r, counts = run(conn, [item(1), item(2)], render=refuse)
    assert [r["name"] for r in conn.helper.created] == ["Title 2"] and counts["refused"] == 1


def test_short_body_uses_summary_fallback(conn):
    _a, renders, counts = run(conn, [item(1, body="", text="")])
    assert "Article body not available from source" in renders[0]["html"] and counts["short"] == 1


def test_cap_ends_the_run(conn):
    conn.max_reports = 1
    run(conn, [item(1), item(2), item(3)])
    assert len(conn.helper.created) == 1


def test_fetch_failure_skips_the_cycle(conn):
    conn.fetch_items = lambda: None
    assert conn.process() is None and conn.helper.created == []


def test_new_report_is_queued_for_classification(conn):
    conn.queue = FakeQueue()
    run(conn, [item(1)])
    assert conn.queue.added == [report_id("https://example.org/a-1/")]


def test_first_run_requeues_default_typed_present_reports_once(conn):
    conn.queue = FakeQueue()
    r1, r2 = report_id("https://example.org/a-1/"), report_id("https://example.org/a-2/")
    conn.helper.existing.update({r1, r2})
    conn.helper.types[r2] = ["policy-analysis"]
    _a, _r, counts = run(conn, [item(1), item(2)])
    assert conn.queue.added == [r1] and counts["requeued"] == 1
    run(conn, [item(1), item(2)])
    assert conn.queue.added == [r1]


def test_url_render_mode_posts_the_page(conn):
    conn.RENDER_MODE = "url"
    _a, renders, _c = run(conn, [item(1)])
    assert renders[0]["mode"] == "url" and renders[0]["selectors"] == "generic"


def test_extra_refs_are_added(conn):
    conn.build_article = lambda it: Article(url=it["url"], title="T", published=it["published"],
                                            html=BODY, text=TEXT,
                                            extra_refs=[("Paper", "https://example.org/p.pdf", "Paper PDF")])
    run(conn, [item(1)])
    assert conn.helper.created[0]["externalReferences"] == [
        "ext-https://example.org/a-1/", "ext-https://example.org/p.pdf"]


def test_dry_run_writes_nothing(capsys):
    c = Demo(dry_run=True)
    c.items = [item(1), item(2, age_days=30)]
    with patch.object(kit, "render_html_pdf") as render:
        totals = c.dry_run()
    assert totals == {"would-write": 1, "skip": 1}
    render.assert_not_called()
    assert "WOULD WRITE" in capsys.readouterr().out


# -- PDF missing after a failed upload ---------------------------------------- #

def test_present_report_without_pdf_gets_its_pdf_and_no_new_report(conn):
    rid = report_id("https://example.org/a-1/")
    conn.helper.existing.add(rid)
    conn.helper.nopdf.add(rid)
    conn.queue = FakeQueue()
    attach, renders, counts = run(conn, [item(1)])
    assert conn.helper.created == [] and len(renders) == 1
    _h, target, fname, _pdf, marking = attach[0]
    assert target == rid and fname == "demo-a-1.pdf" and marking == "tlp-clear"
    assert counts["repaired"] == 1 and counts["created"] == 0 and counts["present"] == 0
    assert conn.queue.added == [rid]
    assert "missing PDF attached" in conn.helper.processed[1]


def test_present_report_with_pdf_is_not_rendered_again(conn):
    conn.helper.existing.add(report_id("https://example.org/a-1/"))
    attach, renders, counts = run(conn, [item(1)])
    assert attach == [] and renders == [] and counts["present"] == 1 and counts["repaired"] == 0
    assert "importFiles" in conn.helper.reads[0]["customAttributes"]


def test_failed_upload_is_repaired_on_the_next_run(conn):
    def broken(*a):
        raise RuntimeError("upload failed")
    conn.items = [item(1)]
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF"), \
         patch.object(kit, "attach_pdf", side_effect=broken):
        with pytest.raises(RuntimeError):
            conn.process()
    rid = report_id("https://example.org/a-1/")
    assert len(conn.helper.created) == 1
    conn.helper.existing.add(rid)
    conn.helper.nopdf.add(rid)
    attach, _r, counts = run(conn, [item(1)])
    assert len(conn.helper.created) == 1 and counts["repaired"] == 1 and attach[0][1] == rid


def test_has_pdf():
    assert kit.has_pdf({"importFiles": [{"name": "a.PDF"}]})
    assert not kit.has_pdf({"importFiles": [{"name": "a.html"}]})
    assert not kit.has_pdf({"importFiles": []}) and not kit.has_pdf({"importFiles": None})
    assert kit.has_pdf({"report_types": ["x"]})


# -- Renderer refusals are remembered ---------------------------------------- #

def _refuse_all(url):
    raise ContentUnavailable("HTTP 422: no article")


def test_refusal_is_not_rendered_again_in_the_same_process(conn):
    _a, renders, counts = run(conn, [item(1)], render=_refuse_all)
    assert len(renders) == 1 and counts["refused"] == 1
    _a, renders, counts = run(conn, [item(1)], render=_refuse_all)
    assert renders == [] and counts["refused"] == 0 and counts["refused_before"] == 1
    assert "1 refused earlier (not retried)" in conn.helper.processed[1]


def test_refusal_survives_a_restart(conn, tmp_path):
    run(conn, [item(1)], render=_refuse_all)
    assert (tmp_path / "render-refusals.json").is_file()
    fresh = Demo(dry_run=True)
    fresh.refusals_path = conn.refusals_path
    fresh.refused = fresh.load_refusals()
    assert report_id("https://example.org/a-1/") in fresh.refused


def test_old_refusals_are_dropped_on_load(conn, tmp_path):
    old = (datetime.now(timezone.utc) - timedelta(days=kit.REFUSAL_KEEP_DAYS + 1)).isoformat()
    new = datetime.now(timezone.utc).isoformat()
    (tmp_path / "render-refusals.json").write_text(
        '{"report--old": {"at": "%s"}, "report--new": {"at": "%s"}, "report--bad": {}}' % (old, new),
        encoding="utf-8")
    assert list(conn.load_refusals()) == ["report--new"]


def test_refusals_file_is_not_written_without_its_folder(conn, tmp_path):
    conn.refusals_path = str(tmp_path / "missing" / "render-refusals.json")
    run(conn, [item(1)], render=_refuse_all)
    assert not (tmp_path / "missing").exists()
    assert report_id("https://example.org/a-1/") in conn.refused


def test_unreadable_refusals_file_counts_as_empty(conn, tmp_path):
    (tmp_path / "render-refusals.json").write_text("not json", encoding="utf-8")
    assert conn.load_refusals() == {}


def test_refusals_file_sits_next_to_the_classify_queue():
    c = Demo(dry_run=True)
    assert c.refusals_path.replace("\\", "/") == "/state/render-refusals.json"


# -- Max age setting ------------------------------------------------------------ #

def test_max_age_zero_means_the_default(monkeypatch):
    monkeypatch.setenv("CONNECTOR_MAX_AGE_DAYS", "0")
    assert Demo(dry_run=True).max_age_days == 7


def test_max_age_default_is_seven(monkeypatch):
    monkeypatch.delenv("CONNECTOR_MAX_AGE_DAYS", raising=False)
    assert Demo(dry_run=True).max_age_days == 7


def test_max_age_from_config_yml(monkeypatch):
    monkeypatch.delenv("CONNECTOR_MAX_AGE_DAYS", raising=False)
    monkeypatch.setattr(kit, "load_config", lambda f: {"report": {"max_age_days": 30}})
    assert Demo(dry_run=True).max_age_days == 30


def test_max_age_environment_wins_and_bad_values_fall_back(monkeypatch):
    monkeypatch.setattr(kit, "load_config", lambda f: {"report": {"max_age_days": 30}})
    monkeypatch.setenv("CONNECTOR_MAX_AGE_DAYS", "14")
    assert Demo(dry_run=True).max_age_days == 14
    monkeypatch.setenv("CONNECTOR_MAX_AGE_DAYS", "-3")
    assert Demo(dry_run=True).max_age_days == 7
    monkeypatch.setenv("CONNECTOR_MAX_AGE_DAYS", "abc")
    assert Demo(dry_run=True).max_age_days == 7


def test_freshness_gate_values(monkeypatch):
    from microservices import freshness
    old = (NOW - timedelta(days=400)).isoformat()
    assert freshness.is_fresh(old, max_age_days=0)[0] is False
    assert freshness.is_fresh(None, max_age_days=30) == (False, "undated")
    assert freshness.is_fresh(old, max_age_days=30)[0] is False
    assert freshness.is_fresh(old, max_age_days=500) == (True, "fresh")
    monkeypatch.setenv("CONNECTOR_MAX_AGE_DAYS", "0")
    assert freshness.is_fresh((NOW - timedelta(days=8)).isoformat())[0] is False
    monkeypatch.setenv("CONNECTOR_MAX_AGE_DAYS", "-1")
    assert freshness.is_fresh((NOW - timedelta(days=8)).isoformat())[0] is False
    monkeypatch.delenv("CONNECTOR_MAX_AGE_DAYS")
    assert freshness.is_fresh((NOW - timedelta(days=6)).isoformat()) == (True, "fresh")
    assert freshness.parse_max_age_days(True) == 7 and freshness.parse_max_age_days("") == 7


# -- Skip buckets in the run summary -------------------------------------------- #

def test_skip_reasons_are_counted_in_their_own_buckets(conn):
    reasons = {"a-1": "publisher promotion", "a-2": "article page unavailable (HTTP 500)",
               "a-3": "podcast", "a-4": "report lookup failed (timeout)"}

    def skip(it):
        for key, why in reasons.items():
            if key + "/" in it["url"]:
                return why
        return ReportConnector.skip_reason(conn, it)

    conn.skip_reason = skip
    _a, _r, counts = run(conn, [item(1), item(2), item(3), item(4), item(5, age_days=30), item(6)])
    assert counts["promotion"] == 1 and counts["error"] == 2 and counts["filtered"] == 1
    assert counts["stale"] == 1 and counts["skipped"] == 5 and counts["created"] == 1
    message = conn.helper.processed[1]
    assert "1 stale/undated, 1 promotion, 2 page or lookup error, 1 filtered" in message


def test_skip_bucket():
    assert kit.skip_bucket("undated") == "stale"
    assert kit.skip_bucket("stale (published 2026-01-01, older than 7 days)") == "stale"
    assert kit.skip_bucket("publisher promotion or sponsored") == "promotion"
    assert kit.skip_bucket("detail page unavailable") == "error"
    assert kit.skip_bucket("no url") == "filtered"
