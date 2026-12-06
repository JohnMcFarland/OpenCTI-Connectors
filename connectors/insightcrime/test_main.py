"""Offline tests for the InSight Crime connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the REST window, the name lookups, the scope filters, the
body cleaning, the description and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from main import (  # sets sys.path for microservices
    InsightCrimeConnector,
    _clean_body,
    _is_job_listing,
    _published_iso,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import MAX_DESCRIPTION_CHARS, report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
PARA = "<p>" + " ".join(["The cartel expanded its cocaine routes through the port."] * 8) + "</p>"
BODY = PARA + ('<div class="wp-block-newspack-blocks-donate"><p>Support our work</p></div>'
               '<nav><a href="/">Home</a></nav>')
CATEGORIES = [{"id": 741, "name": "News"}, {"id": 4542, "name": "InSight Crime Podcast"},
              {"id": 4516, "name": "Audio"}, {"id": 4554, "name": "Q&amp;A"}]
TAGS = [{"id": 10, "name": "Sinaloa Cartel"}]
USERS = [{"id": 7, "name": "Staff Writer"}]


def post(pid, title="Cartel &#8216;Boss&#8217; Arrested", body=BODY, age_days=1,
         categories=(741,), link=None):
    """Input: id and fields. Output: a REST post dict shaped like the WordPress API."""
    when = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S")
    return {"id": pid, "date_gmt": when, "modified_gmt": when,
            "link": link or f"https://insightcrime.org/news/post-{pid}/",
            "title": {"rendered": title}, "excerpt": {"rendered": "<p>Short &amp; clear excerpt.</p>"},
            "content": {"rendered": body}, "author": 7, "categories": list(categories), "tags": [10, 99]}


class FakeResp:
    """Minimal requests.Response stand-in."""

    def __init__(self, status, data=None, total=None):
        self.status_code, self._data = status, data
        self.headers = {"X-WP-Total": str(total)} if total is not None else {}

    def json(self):
        return self._data


def fake_site(posts, fail=()):
    """
    Input:  the posts the posts endpoint returns; endpoint names that fail.
    Output: a session.get replacement that records the params of each call.
    """
    calls = []

    def get(url, params=None, timeout=None):
        calls.append((url, dict(params or {})))
        for kind, rows in (("users", USERS), ("categories", CATEGORIES), ("tags", TAGS), ("posts", posts)):
            if url.endswith("/" + kind):
                if kind in fail:
                    return FakeResp(500)
                return FakeResp(200, rows, total=len(rows))
        return FakeResp(404)
    get.calls = calls
    return get


def make(posts, fail=()):
    """Input: posts, failing endpoints. Output: a dry-run connector on a fake site."""
    c = InsightCrimeConnector(dry_run=True)
    c.request_delay = 0
    c.session.get = fake_site(posts, fail)
    return c


# ---------------------------------------------------------------- helpers

def test_dates():
    assert _published_iso({"date_gmt": "2026-12-04T10:00:00"}) == "2026-12-04T10:00:00+00:00"
    assert _published_iso({"date_gmt": "bad", "modified_gmt": "2026-12-01T00:00:00"}).startswith("2026-12-01")
    assert _published_iso({"date_gmt": "1970-01-01T00:00:00"}) is None
    assert _published_iso({}) is None


def test_clean_body_strips_widgets():
    out = _clean_body(BODY)
    assert "Support our work" not in out and "<nav" not in out
    assert out.startswith("<p>The cartel expanded")
    assert "<html" not in out and "<body" not in out
    assert _clean_body("") == ""


def test_job_listing_rule():
    assert _is_job_listing("https://insightcrime.org/work-with-us-in/webmaster/")
    assert not _is_job_listing("https://insightcrime.org/news/work-with-us-is-a-title/")
    assert not _is_job_listing("")


# ---------------------------------------------------------------- fetch

def test_fetch_window_and_lookups():
    c = make([post(1)])
    items = c.fetch_items(now=NOW)
    assert len(items) == 1
    url, params = c.session.get.calls[-1]
    assert url == "https://insightcrime.org/wp-json/wp/v2/posts"
    assert params["orderby"] == "date" and params["order"] == "asc"
    assert params["after"] == (NOW - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S")
    assert c.skip_category_ids == {4542, 4516}
    assert c.wp_categories[4554] == "Q&A" and c.wp_authors[7] == "Staff Writer"


def test_fetch_fails_without_category_names():
    assert make([post(1)], fail=("categories",)).fetch_items(now=NOW) is None


def test_fetch_fails_on_first_post_page():
    assert make([post(1)], fail=("posts",)).fetch_items(now=NOW) is None


def test_fetch_keeps_working_without_authors_or_tags():
    c = make([post(1)], fail=("users", "tags"))
    assert len(c.fetch_items(now=NOW)) == 1
    assert c.build_description(post(1)).startswith("Categories: News. Tags: 10, 99.")


# ---------------------------------------------------------------- items

def test_skip_rules():
    c = make([])
    c.fetch_items(now=NOW)
    assert c.skip_reason(post(1, categories=(741, 4542))) == "podcast/audio"
    assert c.skip_reason(post(2, categories=(4516,))) == "podcast/audio"
    assert c.skip_reason(post(3, link="https://insightcrime.org/work-with-us-in/job/")) == "job listing"
    assert c.skip_reason(post(4, age_days=30)).startswith("stale")
    assert c.skip_reason(post(5)) is None


def test_article_and_description():
    c = make([])
    c.fetch_items(now=NOW)
    a = c.build_article(post(1))
    assert a["url"] == "https://insightcrime.org/news/post-1/"
    assert a["title"] == "Cartel " + chr(0x2018) + "Boss" + chr(0x2019) + " Arrested"
    assert a["summary"] == ("By Staff Writer. Categories: News. Tags: Sinaloa Cartel, 99. "
                            "Short & clear excerpt.")
    assert a["text"].startswith("The cartel expanded") and "Support our work" not in a["text"]
    assert a["byline"] == {"author": "Staff Writer"} and a["published"].endswith("+00:00")
    long_post = post(2)
    long_post["excerpt"] = {"rendered": "x" * 5000}
    assert len(c.build_description(long_post)) == MAX_DESCRIPTION_CHARS


def test_one_run_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = make([post(1), post(2, categories=(4542,)), post(3, age_days=30)])
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    with patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id("https://insightcrime.org/news/post-1/")
    assert rep["description"].startswith("By Staff Writer.")
    assert render.call_args.args[0].startswith("<p>The cartel expanded")
    assert "Support our work" not in render.call_args.args[0]
    assert render.call_args.kwargs["byline"]["author"] == "Staff Writer"
    assert attach[0][2] == "insightcrime-post-1.pdf"
