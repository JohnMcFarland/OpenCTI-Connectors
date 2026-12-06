"""Offline tests for The Texas Tribune connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the REST query and paging, the body cleaning, the
promotion rule, the article and one item end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from main import (  # sets sys.path for microservices
    PER_PAGE,
    TexasTribuneConnector,
    _parse_ids,
    _published_iso,
    clean_body,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
PARA = "<p class=\"wp-block-paragraph\">" + " ".join(["Federal officers shot a man in San Antonio."] * 10) + "</p>"
AUDIO = ('<div class="wp-block-custom-everlit-iframe-embed"><iframe src="https://everlit.audio/x"></iframe></div>'
         '<style>.x{}</style><div class="everlit-disclaimer">Audio recording is automated.</div>')
RELATED = '<div class="wp-block-group inline-related-story"><p>Related: another story</p></div>'
BODY = AUDIO + PARA + RELATED + "<!-- /wp:post-content -->"


def post(n, age_days=1, title="ICE shooting in San Antonio", slug=None, sponsor=None, body=BODY):
    """Input: number and fields. Output: a dict shaped like a REST post."""
    return {"id": n, "date_gmt": (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S"),
            "link": f"https://www.texastribune.org/2026/12/05/story-{n}/", "slug": slug or f"story-{n}",
            "title": {"rendered": title}, "content": {"rendered": body},
            "excerpt": {"rendered": "<p>A Honduran man was shot.</p>"}, "author_name": "Jane Reporter",
            "categories": [14], "tags": [1779], "newspack_spnsrs_tax": sponsor or []}


def test_helpers():
    assert _parse_ids("14, 23,x,") == ["14", "23"] and _parse_ids("") == []
    assert _published_iso({"date_gmt": "2026-12-05T18:53:44"}) == "2026-12-05T18:53:44+00:00"
    assert _published_iso({"date_gmt": "1970-01-01T00:00:00"}) is None
    assert _published_iso({}) is None


def test_query_scope_is_categories_or_tags():
    c = TexasTribuneConnector(dry_run=True)
    p = c.query_params("2026-12-01T00:00:00", 1)
    assert p["categories"] == "14" and p["tags"] == "1779,1780,1812,1838" and p["tax_relation"] == "OR"
    assert p["after"] == "2026-12-01T00:00:00" and p["per_page"] == PER_PAGE
    c.tag_ids = []
    assert "tax_relation" not in c.query_params("x", 1) and "tags" not in c.query_params("x", 1)


def test_empty_scope_refuses_to_start(monkeypatch):
    monkeypatch.setenv("TEXAS_TRIBUNE_CATEGORY_IDS", "none")
    monkeypatch.setenv("TEXAS_TRIBUNE_TAG_IDS", "none")
    with pytest.raises(RuntimeError):
        TexasTribuneConnector(dry_run=True)


def test_fetch_items_paging_and_failure(monkeypatch):
    monkeypatch.setattr("main.time.sleep", lambda s: None)
    c = TexasTribuneConnector(dry_run=True)
    full = [post(i) for i in range(PER_PAGE)]
    pages = [MagicMock(status_code=200, json=MagicMock(return_value=full)),
             MagicMock(status_code=200, json=MagicMock(return_value=[post(999)]))]
    with patch.object(c.session, "get", side_effect=pages) as get:
        items = c.fetch_items()
    assert len(items) == PER_PAGE + 1 and get.call_count == 2
    with patch.object(c.session, "get", side_effect=OSError("down")):
        assert c.fetch_items() is None


def test_clean_body_removes_extras():
    out = clean_body(BODY)
    assert "Federal officers shot" in out
    for gone in ("everlit", "Audio recording", "Related: another story", "wp:post-content", "<style"):
        assert gone not in out, gone
    assert clean_body("") == ""


def test_promotion_rule():
    c = TexasTribuneConnector(dry_run=True)
    assert c.skip_reason(post(1)) is None
    assert c.skip_reason(post(2, sponsor=[55])) == "publisher promotion or sponsored"
    assert c.skip_reason(post(3, title="TribFest 2027 tickets on sale")) == "publisher promotion or sponsored"
    assert c.skip_reason(post(4, slug="sign-up-for-our-border-newsletter")) == "publisher promotion or sponsored"
    assert c.skip_reason(post(5, age_days=30)).startswith("stale")


def test_build_article():
    c = TexasTribuneConnector(dry_run=True)
    a = c.build_article(post(1, title="ICE &amp; police"))
    assert a["title"] == "ICE & police" and a["published"].endswith("+00:00")
    assert a["text"].startswith("Federal officers shot") and len(a["text"]) > 200
    assert a["summary"] == "By Jane Reporter. A Honduran man was shot."
    assert a["byline"] == {"author": "Jane Reporter"}


def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = TexasTribuneConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    items = [post(1), post(2, age_days=30), post(3, sponsor=[1])]
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    rep = c.helper.created[0]
    assert rep["stix_id"] == report_id("https://www.texastribune.org/2026/12/05/story-1/")
    assert render.call_args.args[0] == clean_body(BODY)
    assert attach[0][2] == "texas-tribune-story-1.pdf"
