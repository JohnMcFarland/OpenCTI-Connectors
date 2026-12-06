"""Offline tests for the Mixed Migration Centre connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the REST window over the post types, the promotion filter,
the body and description, the skip reasons and one run end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import main  # sets sys.path for microservices
from main import (
    MixedMigrationCentreConnector,
    _description,
    _is_challenge,
    _parse_post_types,
    _published_iso,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
PARA = "<p>" + " ".join(["Smugglers moved people along the Central Mediterranean route."] * 8) + "</p>"


def item(iid, kind="article", age_days=1, title="Abuse on the &#8216;Eastern Route&#8217;",
         body=PARA, slug=None):
    """Input: id and fields. Output: a dict shaped like a REST listing item."""
    when = (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S")
    slug = slug or f"item-{iid}"
    base = {"article": "articles", "resource": "resources"}.get(kind, "publications/mmr/2026")
    return {"id": iid, "type": kind, "date_gmt": when, "modified_gmt": when,
            "link": f"https://mixedmigration.org/{base}/{slug}/", "slug": slug,
            "title": {"rendered": title},
            "excerpt": {"rendered": "<p>Survey of 3,203 people &amp; their journeys.</p>\n"},
            "content": {"rendered": body}}


class FakeResp:
    """Input: status, JSON data, X-WP-Total, body text. Output: a minimal requests.Response stand-in."""

    def __init__(self, status, data=None, total=None, text="", headers=None):
        self.status_code, self._data, self.text = status, data, text
        self.headers = dict(headers or {})
        if total is not None:
            self.headers["X-WP-Total"] = str(total)

    def json(self):
        """Input: none. Output: the JSON data, or ValueError when there is none."""
        if self._data is None:
            raise ValueError("no json")
        return self._data


# ---------------------------------------------------------------- helpers

def test_post_types_setting():
    """Input: none. Process: parse the post type list. Output: asserts."""
    assert _parse_post_types("article, resource,ARTICLE,bad type,mmr-article") == \
        ["article", "resource", "mmr-article"]
    assert _parse_post_types("") == []
    c = MixedMigrationCentreConnector(dry_run=True)
    assert c.post_types == ["article", "resource", "mmr-article"]


def test_dates_description_and_challenge():
    """Input: none. Process: date parsing, excerpt, challenge detection. Output: asserts."""
    assert _published_iso({"date_gmt": "2026-12-02T05:00:00"}) == "2026-12-02T05:00:00+00:00"
    assert _published_iso({"date_gmt": "1970-01-01T00:00:00"}) is None
    assert _published_iso({}) is None
    assert _description(item(1)) == "Survey of 3,203 people & their journeys."
    assert _description({"yoast_head_json": {"description": "SEO text."}}) == "SEO text."
    assert _is_challenge(FakeResp(403, text="<title>Just a moment...</title>"))
    assert _is_challenge(FakeResp(200, headers={"cf-mitigated": "challenge"}))
    assert not _is_challenge(FakeResp(403, text="Forbidden"))


def test_promotion_filter():
    """Input: none. Process: promotion regex on title and slug. Output: asserts."""
    c = MixedMigrationCentreConnector(dry_run=True)
    assert c.is_promotion(item(1, title="Terms of Reference: 4Mi data consultant"))
    assert c.is_promotion(item(2, title="Join us", slug="webinar-mixed-migration-review"))
    assert c.is_promotion(item(3, title="Vacancy: Regional Coordinator"))
    assert not c.is_promotion(item(4, title="Smuggling and abuse on the Eastern Route"))
    c.promo_re = None
    assert not c.is_promotion(item(5, title="Webinar"))


def test_build_article():
    """Input: none. Process: build an Article from a REST item. Output: asserts."""
    c = MixedMigrationCentreConnector(dry_run=True)
    a = c.build_article(item(7, kind="resource"))
    assert a["url"] == "https://mixedmigration.org/resources/item-7/"
    assert a["title"] == "Abuse on the \u2018Eastern Route\u2019"
    assert a["html"] == PARA and a["text"].startswith("Smugglers moved")
    assert a["summary"] == "Survey of 3,203 people & their journeys."
    assert a["published"].endswith("+00:00")
    thin = c.build_article(item(8, body=""))
    assert thin["text"] == thin["summary"]       # kit renders the summary fallback


def test_skip_reasons():
    """Input: none. Process: each skip rule. Output: asserts."""
    c = MixedMigrationCentreConnector(dry_run=True)
    assert c.skip_reason(item(1)) is None
    assert c.skip_reason(item(2, title="")) == "no title"
    assert c.skip_reason(item(3, title="Newsletter November")) == "publisher promotion"
    assert c.skip_reason(item(4, age_days=30)).startswith("stale")
    assert c.skip_reason(dict(item(5), link="")) == "no url"
    empty = dict(item(6, body=""), excerpt={"rendered": ""})
    assert c.skip_reason(empty) == "no body and no excerpt"


# ---------------------------------------------------------------- REST window

def test_fetch_reads_each_post_type(monkeypatch):
    """Input: none. Process: window listing per type, a failed type, paging. Output: asserts."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setattr(main, "MAX_PER_PAGE", 2)
    c = MixedMigrationCentreConnector(dry_run=True)
    calls = []
    pages = {("article", 1): [item(1), item(2)], ("article", 2): [item(3)],
             ("resource", 1): [item(4, kind="resource")]}

    def fake_get(url, params=None, timeout=None):
        """Input: request. Output: the page for (type, page); mmr-article is challenged."""
        kind = url.rsplit("/", 1)[-1]
        calls.append((kind, dict(params or {})))
        if kind == "mmr-article":
            return FakeResp(403, text="<title>Just a moment...</title>")
        return FakeResp(200, pages.get((kind, params["page"]), []))

    monkeypatch.setattr(c.session, "get", fake_get)
    items = c.fetch_items(now=NOW)
    assert [i["id"] for i in items] == [1, 2, 3, 4]
    first = calls[0][1]
    assert first["orderby"] == "date" and first["order"] == "asc" and "after" in first
    assert "content" in first["_fields"]
    assert c.describe_cycle(items) == "7-day window (article: 3, resource: 1, mmr-article: failed)"


def test_fetch_all_types_failing_is_none(monkeypatch):
    """Input: none. Process: every type returns HTTP 503. Output: None."""
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = MixedMigrationCentreConnector(dry_run=True)
    monkeypatch.setattr(c.session, "get", lambda *a, **k: FakeResp(503, text="down"))
    assert c.fetch_items(now=NOW) is None


# ---------------------------------------------------------------- end to end

def test_one_item_end_to_end(monkeypatch):
    """Input: none. Process: process() over three items with a fake helper. Output: asserts."""
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = MixedMigrationCentreConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    items = [item(1), item(2, age_days=30), item(3, title="Podcast episode 4")]
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id("https://mixedmigration.org/articles/item-1/")
    assert rep["description"] == "Survey of 3,203 people & their journeys."
    assert render.call_args.args[0] == PARA
    assert attach[0][2] == "mixedmigration-item-1.pdf"
