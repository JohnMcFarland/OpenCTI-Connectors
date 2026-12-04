"""Unit tests: URL canonicalisation, meta and team parsing, dates, paper rule."""

from datetime import datetime, timezone

from conftest import article

from anthropic_conn import dates, papers, parse


def test_canonical_url_strips_utm_fragment_and_index():
    assert parse.canonical_url("http://WWW.anthropic.com/research/x?utm_source=r&a=1#top") == \
        "https://www.anthropic.com/research/x?a=1"
    assert parse.canonical_url("https://alignment.anthropic.com/2024/rogue-eval/index.html") == \
        "https://alignment.anthropic.com/2024/rogue-eval/"


def test_meta_and_team_research_and_science():
    page = article("Wellbeing and AI use", "2026-12-02T00:00:00.000Z",
                   team_href="/research/team/societal-impacts", team="Societal Impacts")
    m = parse.meta(page)
    assert m["og_title"] == "Wellbeing and AI use"
    assert m["og_type"] == "article"
    assert m["published_time"] == "2026-12-02T00:00:00.000Z"
    assert parse.team(page) == "Societal Impacts"
    assert parse.team(article("Black holes", team_href="/science", team="Science")) == "Science"
    assert parse.team(article("No team")) is None


def test_plain_description_removes_links_and_caps():
    text = "See <b>this</b> https://example.com/x now. " + "word " * 600
    out = parse.plain_description(text, 200)
    assert "http" not in out and "<b>" not in out
    assert len(out) <= 203 and out.endswith("...")


def test_page_date_chain():
    m = {"published_time": "2026-02-05T00:00:00.000Z"}
    assert dates.page_date(m, "t") == (datetime(2026, 2, 5, tzinfo=timezone.utc), "day")
    # Alignment blog: no meta; the author block carries data-published.
    page = '<div class="section-authors" data-author="A" data-published="April 23, 2025">'
    assert dates.page_date(parse.meta(page), "Post") == (datetime(2025, 4, 23, tzinfo=timezone.utc), "day")
    # Threat report page: month in the title only.
    assert dates.page_date({}, "Countering misuse of AI: September 2026") == \
        (datetime(2026, 9, 1, tzinfo=timezone.utc), "month")
    # A date in the body ("Update (July 2026)") is never used.
    assert dates.page_date({"data_published": ""}, "Fellows program") == (None, None)


def test_paper_rule_call_to_action_only():
    links = [
        ("https://assets.anthropic.com/syscard.pdf", "system card"),
        ("https://arxiv.org/abs/2401.05566", "Sleeper Agents paper"),
        ("https://assets.anthropic.com/abc.pdf#page=21", "A1"),
        ("https://assets.anthropic.com/abc.pdf", "Full post and appendices"),
    ]
    assert papers.find_paper(links) == "https://assets.anthropic.com/abc.pdf"
    assert papers.find_paper([("https://x/y.pdf", "Download report")]) == "https://x/y.pdf"
    assert papers.find_paper([("https://arxiv.org/abs/1", "a citation")]) is None


def test_paper_targets():
    assert papers.classify_paper("https://assets.anthropic.com/a.pdf") == ("pdf", "https://assets.anthropic.com/a.pdf")
    assert papers.classify_paper("https://arxiv.org/abs/2601.19062") == ("arxiv", "https://arxiv.org/pdf/2601.19062")
    assert papers.classify_paper("https://arxiv.org/abs/2601.19062v2")[1] == "https://arxiv.org/pdf/2601.19062v2"
    assert papers.classify_paper("https://transformer-circuits.pub/2026/x/index.html")[0] == "html"
    assert papers.classify_paper("https://www.nber.org/w.pdf")[0] == "other"


def test_alignment_byline_row_date():
    page = ('<div class="section-authors"><div class="byline-row"><span>A, B</span>'
            '<span>November 23, 2026</span></div></div><p>Update (July 2026)</p>')
    assert dates.page_date(parse.meta(page), "Post") == (datetime(2026, 11, 23, tzinfo=timezone.utc), "day")
