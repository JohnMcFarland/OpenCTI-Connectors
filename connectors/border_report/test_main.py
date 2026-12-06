"""Offline tests for the Border Report connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover the REST paging, the body cleaning, the promotion and
video-only rules, the article and one item end to end.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from main import (  # sets sys.path for microservices
    PER_PAGE,
    BorderReportConnector,
    _byline,
    _published_iso,
    clean_body,
    is_video_only,
)
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
PARA = "<p>" + " ".join(["Agents arrested four men near the El Paso crossing."] * 10) + "</p>"
PROMO = ('<div class="nlp-ignore-block article-content rich-text"><aside class="promo-link">'
         '<a class="promo-link__link" href="https://example.org/x">Other headline</a></aside></div>')
VIDEO = ('<figure class="wp-block-nexstar-video"><div class="nexstar-video"><video class="video-js"></video>'
         '<div class="video-float-bar"><span class="video-float-title">Now playing</span></div></div></figure>')
BODY = PARA + PROMO + VIDEO


def post(n, age_days=1, title="Gang unit arrests four", slug=None, sponsored=False, body=BODY):
    """Input: number and fields. Output: a dict shaped like a REST post."""
    return {"id": n, "date_gmt": (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%S"),
            "link": f"https://www.borderreport.com/border-report-tour/border-crime/story-{n}/",
            "slug": slug or f"story-{n}", "title": {"rendered": title}, "content": {"rendered": body},
            "excerpt": {"rendered": "<p>Excerpt text.</p>"},
            "subheadline": {"rendered": "<p>El Paso police and federal agencies arrested four.</p>"},
            "byline": [{"type": "text", "text": "Jane Reporter"}, {"type": "text", "text": "Sam Writer"}],
            "nexstar_sponsored_effective": sponsored}


def test_helpers():
    assert _published_iso({"date_gmt": "2026-12-05T22:50:07"}) == "2026-12-05T22:50:07+00:00"
    assert _published_iso({"date_gmt": "bad"}) is None and _published_iso({}) is None
    assert _byline(post(1)) == "Jane Reporter, Sam Writer" and _byline({}) == ""


def test_fetch_items_paging_and_failure(monkeypatch):
    monkeypatch.setattr("main.time.sleep", lambda s: None)
    c = BorderReportConnector(dry_run=True)
    full = [post(i) for i in range(PER_PAGE)]
    pages = [MagicMock(status_code=200, json=MagicMock(return_value=full)),
             MagicMock(status_code=400)]
    with patch.object(c.session, "get", side_effect=pages) as get:
        items = c.fetch_items()
    assert len(items) == PER_PAGE and get.call_count == 2
    assert get.call_args_list[0].kwargs["params"]["after"]
    with patch.object(c.session, "get", side_effect=OSError("down")):
        assert c.fetch_items() is None


def test_clean_body_removes_promo_links_and_player():
    out = clean_body(BODY)
    assert "Agents arrested four men" in out
    for gone in ("Other headline", "promo-link", "video-float", "Now playing", "nlp-ignore-block"):
        assert gone not in out, gone


def test_promotion_and_video_rules():
    c = BorderReportConnector(dry_run=True)
    assert c.skip_reason(post(1)) is None
    assert c.skip_reason(post(2, sponsored=True)) == "publisher promotion or sponsored"
    assert c.skip_reason(post(3, title="Enter our holiday sweepstakes")) == "publisher promotion or sponsored"
    assert c.skip_reason(post(4, slug="download-the-app-for-alerts")) == "publisher promotion or sponsored"
    assert is_video_only(post(5, body="<p>Watch:</p>" + VIDEO))
    assert c.skip_reason(post(5, body="<p>Watch:</p>" + VIDEO)) == "video-only post"
    assert not is_video_only(post(6))
    assert c.skip_reason(post(7, age_days=30)).startswith("stale")
    assert c.describe_cycle([post(1), post(2, sponsored=True), post(5, body=VIDEO)]).endswith(
        "1 promotion/sponsored, 1 video-only")


def test_build_article():
    c = BorderReportConnector(dry_run=True)
    a = c.build_article(post(1))
    assert a["title"] == "Gang unit arrests four"
    assert a["summary"] == "By Jane Reporter, Sam Writer. El Paso police and federal agencies arrested four."
    assert a["text"].startswith("Agents arrested") and "Other headline" not in a["text"]
    p = post(2)
    p["subheadline"] = ""
    assert c.build_article(p)["summary"].endswith("Excerpt text.")


def test_one_item_end_to_end(monkeypatch):
    from microservices.test_report_connector import FakeHelper
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    c = BorderReportConnector(dry_run=True)
    c.helper = FakeHelper()
    c.author_id, c.marking_id = "author-1", "tlp-clear"
    attach = []
    items = [post(1), post(2, age_days=30), post(3, sponsored=True)]
    with patch.object(c, "fetch_items", return_value=items), \
         patch.object(kit, "render_html_pdf", return_value=b"%PDF") as render, \
         patch.object(kit, "attach_pdf", side_effect=lambda *a: attach.append(a)):
        counts = c.process()
    assert counts["created"] == 1 and counts["skipped"] == 2
    url = "https://www.borderreport.com/border-report-tour/border-crime/story-1/"
    assert c.helper.created[0]["stix_id"] == report_id(url)
    assert render.call_args.args[0] == clean_body(BODY)
    assert attach[0][2] == "border-report-story-1.pdf"
