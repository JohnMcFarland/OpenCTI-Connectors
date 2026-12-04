"""Discovery per surface and the connector's per-item behaviour (offline)."""

from datetime import datetime, timezone

from conftest import PDF, FakeApi, FakeFetcher, article

from anthropic_conn import surfaces
from anthropic_conn.config import Settings
from anthropic_conn.connector import AnthropicConnector, RendererDown
from anthropic_conn.report import report_id
from anthropic_conn.surfaces import Discovery, Item

S = "https://www.anthropic.com"
HTML = "text/html"


def listing(*hrefs):
    return "<html><body>" + "".join(f'<a href="{h}">x</a>' for h in hrefs) + "</body></html>"


def sitemap(*paths):
    locs = "".join(f"<url><loc>{S}{p}</loc></url>" for p in paths)
    return f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{locs}</urlset>'


# ------------------------------------------------------------------ discovery

def test_research_links_exclude_team_pages_and_dedup(log):
    pages = {u: (u, HTML, listing("/research/a", "/research/team/alignment", "/research/b"))
             for u in surfaces.RESEARCH_LISTINGS}
    ctx = Discovery(FakeFetcher(pages), log)
    urls = [i.url for i in surfaces.discover_research(ctx)]
    assert urls == [S + "/research/a", S + "/research/b"]


def test_research_backfill_adds_sitemap(log):
    pages = {u: (u, HTML, listing("/research/a")) for u in surfaces.RESEARCH_LISTINGS}
    pages[S + "/sitemap.xml"] = (S + "/sitemap.xml", "application/xml",
                                 sitemap("/research/a", "/research/old", "/news/x"))
    ctx = Discovery(FakeFetcher(pages), log, backfill=True)
    assert [i.url for i in surfaces.discover_research(ctx)] == [S + "/research/a", S + "/research/old"]


def test_news_skips_category_pages(log):
    pages = {S + "/news": (S + "/news", HTML, listing("/news/announcements", "/news/features",
                                                       "/news/AI-enabled-cyber-threats-mitre-attack"))}
    urls = [i.url for i in surfaces.discover_news(Discovery(FakeFetcher(pages), log))]
    assert urls == [S + "/news/AI-enabled-cyber-threats-mitre-attack"]


def test_threat_hub_links(log):
    hub = listing("/news/disrupting-AI-espionage", "/threat-intelligence-report-september-2026",
                  "/news/security", "/careers", "https://assets.anthropic.com/r.pdf")
    pages = {S + "/threat-intelligence": (S + "/threat-intelligence", HTML, hub)}
    urls = [i.url for i in surfaces.discover_threat_intelligence(Discovery(FakeFetcher(pages), log))]
    assert urls == [S + "/news/disrupting-AI-espionage", S + "/threat-intelligence-report-september-2026"]


def test_system_cards_and_slug(log):
    page = listing("https://anthropic.com/model-opus-5-system-card",
                   "https://assets.anthropic.com/07b2.pdf", "/careers")
    pages = {S + "/system-cards": (S + "/system-cards", HTML, page)}
    items = surfaces.discover_system_cards(Discovery(FakeFetcher(pages), log))
    assert [(i.kind, i.announce_slug) for i in items] == [("pdf", "model-opus-5"), ("pdf", None)]


def test_alignment_index_html_normalised(log):
    page = listing("2024/rogue-eval/index.html", "2025/automated-auditing/", "/anthropic-serve/style.css")
    pages = {"https://alignment.anthropic.com/": ("https://alignment.anthropic.com/", HTML, page)}
    urls = [i.url for i in surfaces.discover_alignment(Discovery(FakeFetcher(pages), log))]
    assert urls == ["https://alignment.anthropic.com/2024/rogue-eval/",
                    "https://alignment.anthropic.com/2025/automated-auditing/"]


def test_governance_skips_redlines_and_labels_versions(log):
    rsp = ('<html><head><title>Responsible Scaling Policy</title></head><body><h1>Responsible Scaling Policy</h1>'
           '<a href="https://assets.anthropic.com/v34.pdf">Version 3.4</a>'
           '<a href="https://assets.anthropic.com/v34-diff.pdf">redline</a></body></html>')
    pages = {S + "/responsible-scaling-policy": (S + "/responsible-scaling-policy", HTML, rsp),
             S + "/transparency": (S + "/transparency", HTML, listing("/transparency/model-report"))}
    items = surfaces.discover_governance(Discovery(FakeFetcher(pages), log))
    assert [(i.kind, i.title) for i in items if i.kind == "pdf"] == [("pdf", "Responsible Scaling Policy: Version 3.4")]
    assert any(i.url == S + "/transparency/model-report" for i in items)


# ------------------------------------------------------------------ connector

def make(pages, log, existing=(), renderer=None, fresh=None, dry=False):
    s = Settings()
    s.dry_run = dry
    api = FakeApi(existing)
    conn = AnthropicConnector(
        s, FakeFetcher(pages), log, api=api,
        renderer=renderer or (lambda url, title, byline: PDF),
        enqueue=lambda *a: api.queued.append(a),
        fresh=fresh or (lambda dt: (True, "fresh")),
        author_id="author-1", marking_id="tlp-clear")
    return conn, api


def ctx_for(conn, log):
    return Discovery(conn.fetch, log)


def test_page_with_paper_writes_two_refs_two_files(log):
    url = S + "/research/agents-judgment-calls"
    page = article("How AI agents shape judgment calls", "2026-10-27T00:00:00.000Z",
                   team_href="/research/team/alignment", team="Alignment",
                   links=[("https://arxiv.org/abs/2501.16946", "disempowerment"),
                          ("https://assets.anthropic.com/519c.pdf", "Read the paper")])
    pages = {url: (url, HTML, page),
             "https://assets.anthropic.com/519c.pdf": ("https://assets.anthropic.com/519c.pdf", "application/pdf", PDF)}
    conn, api = make(pages, log)
    out = conn.process(Item(url=url, surface="research"), ctx_for(conn, log), False, {url})
    assert out == "written"
    rep = api.reports[0]
    assert rep["stix_id"] == report_id(url)
    assert rep["createdBy"] == "author-1" and rep["objectMarking"] == ["tlp-clear"]
    assert rep["published"] == "2026-10-27T00:00:00.000Z" and rep["update"] is False
    assert rep["description"].startswith("Team: Alignment.")
    assert [r["url"] for r in api.refs] == [url, "https://assets.anthropic.com/519c.pdf"]
    assert [f.name for f in rep["files"]] == ["anthropic-agents-judgment-calls.pdf",
                                              "anthropic-agents-judgment-calls-paper.pdf"]
    assert rep["filesMarkings"] == [["tlp-clear"], ["tlp-clear"]]
    assert "labels" not in rep and "objects" not in rep
    # async classify: default type now, one job queued for this Report
    assert rep["report_types"] == ["open-source-reporting"]
    assert [q[:2] for q in api.queued] == [(report_id(url), url)]
    assert api.queued[0][2] == rep["name"]


def test_existing_report_queues_nothing(log):
    url = S + "/research/x"
    conn, api = make({}, log, existing={report_id(url)})
    conn.process(Item(url=url, surface="research"), ctx_for(conn, log), False, {url})
    assert api.queued == []


def test_queue_failure_never_undoes_the_write(log, logs):
    url = S + "/research/agents-judgment-calls"
    page = article("T", "2026-10-27T00:00:00.000Z")
    conn, api = make({url: (url, HTML, page)}, log)

    def broken(*a):
        raise OSError("disk full")
    conn.enqueue = broken
    assert conn.process(Item(url=url, surface="research"), ctx_for(conn, log), False, {url}) == "written"
    assert len(api.reports) == 1
    assert any("could not queue" in m for _l, m in logs)


def test_existing_report_is_skipped_by_id(log):
    url = S + "/research/x"
    conn, api = make({}, log, existing={report_id(url)})
    assert conn.process(Item(url=url, surface="research"), ctx_for(conn, log), False, {url}) == "exists"
    assert api.reports == []


def test_undated_and_stale_and_backfill(log):
    url = S + "/research/x"
    undated = {url: (url, HTML, article("Undated piece"))}
    conn, api = make(undated, log)
    assert conn.process(Item(url=url, surface="research"), ctx_for(conn, log), False, {url}) == "undated"
    old = {url: (url, HTML, article("Old", "2022-11-04T00:00:00.000Z"))}
    conn, api = make(old, log, fresh=lambda dt: (False, "stale"))
    assert conn.process(Item(url=url, surface="research"), ctx_for(conn, log), False, {url}) == "stale"
    conn, api = make(old, log, fresh=lambda dt: (False, "stale"))
    assert conn.process(Item(url=url, surface="research"), ctx_for(conn, log), True, {url}) == "written"


def test_hub_page_is_not_an_article(log):
    url = S + "/news/security"
    pages = {url: (url, HTML, article("Security", "2026-05-22T00:00:00.000Z", og_type="website"))}
    conn, api = make(pages, log)
    assert conn.process(Item(url=url, surface="threat_intelligence"), ctx_for(conn, log), False, {url}) == "not-article"


def test_red_redirect_lands_on_research_once(log):
    red = "https://red.anthropic.com/2026/zero-days/"
    final = S + "/research/zero-days"
    pages = {red: (final, HTML, article("Zero days", "2026-02-05T00:00:00.000Z"))}
    conn, api = make(pages, log)
    assert conn.process(Item(url=red, surface="research"), ctx_for(conn, log), False, {red, final}) == "duplicate"


def test_renderer_down_leaves_item_for_next_poll(log):
    url = S + "/research/x"
    pages = {url: (url, HTML, article("X", "2026-11-01T00:00:00.000Z"))}

    def down(*a):
        raise RendererDown("refused")
    conn, api = make(pages, log, renderer=down)
    assert conn.process(Item(url=url, surface="research"), ctx_for(conn, log), False, {url}) == "renderer-down"
    assert api.reports == []


def test_system_card_dated_by_announcing_page(log):
    card = "https://anthropic.com/model-opus-5-system-card"
    pdf_url = "https://assets.anthropic.com/ceaf.pdf"
    news = S + "/news/model-opus-5"
    pages = {card: (pdf_url, "application/pdf", PDF),
             S + "/sitemap.xml": (S + "/sitemap.xml", "application/xml", sitemap("/news/model-opus-5")),
             news: (news, HTML, article("Introducing Model Opus 5", "2026-06-10T00:00:00.000Z"))}
    conn, api = make(pages, log)
    item = Item(url=card, surface="system_cards", kind="pdf", title="System card",
                source_page=S + "/system-cards", announce_slug="model-opus-5")
    assert conn.process(item, ctx_for(conn, log), True, {card}) == "written"
    rep = api.reports[0]
    assert rep["stix_id"] == report_id(pdf_url)
    assert rep["published"] == "2026-06-10T00:00:00.000Z"
    assert [r["url"] for r in api.refs] == [pdf_url, card, S + "/system-cards"]


def test_document_without_any_date_is_skipped(log):
    pdf_url = "https://assets.anthropic.com/nodate.pdf"
    pages = {pdf_url: (pdf_url, "application/pdf", PDF)}
    conn, api = make(pages, log)
    item = Item(url=pdf_url, surface="governance", kind="pdf", title="Policy: X")
    assert conn.process(item, ctx_for(conn, log), True, {pdf_url}) == "undated"


def test_month_only_date_is_stated_in_description(log):
    url = S + "/threat-intelligence-report-september-2026"
    pages = {url: (url, HTML, article("Countering misuse of AI: September 2026"))}
    conn, api = make(pages, log)
    assert conn.process(Item(url=url, surface="threat_intelligence"), ctx_for(conn, log), True, {url}) == "written"
    rep = api.reports[0]
    assert rep["published"] == "2026-09-01T00:00:00.000Z"
    assert "Date: month only (September 2026)" in rep["description"]


def test_threat_report_page_typed_website_is_kept(log):
    url = S + "/threat-intelligence-report-september-2026"
    pages = {url: (url, HTML, article("Countering misuse of AI: September 2026", og_type="website"))}
    conn, api = make(pages, log)
    assert conn.process(Item(url=url, surface="threat_intelligence"), ctx_for(conn, log), True, {url}) == "written"


def test_dead_document_link_is_not_rekeyed(log):
    old = "https://assets.anthropic.com/m/x/original/Old-RSP.pdf"
    pages = {old: (S + "/", HTML, "<html>home</html>")}
    conn, api = make(pages, log)
    item = Item(url=old, surface="governance", kind="pdf", title="RSP: Version 2.0")
    assert conn.process(item, ctx_for(conn, log), True, {old}) == "dead-link"
    assert api.reports == []


def test_feed_paper_is_rendered_without_download(log):
    url = "https://transformer-circuits.pub/2026/emotions/"
    conn, api = make({}, log)  # any fetch would raise: nothing is served
    item = Item(url=url, surface="transformer_circuits", title="Emotions",
                published=datetime(2026, 4, 2, tzinfo=timezone.utc), precision="day",
                summary="Feed summary.")
    assert conn.process(item, ctx_for(conn, log), True, {url}) == "written"
    assert api.reports[0]["description"] == "Feed summary."


def test_alignment_index_month_is_fallback_date(log):
    index = ('<div class="date">August 2026</div><a href="2026/reward-seeker/" class="paper">x</a>'
             '<div class="date">July 2026</div><a href="2026/other/">y</a>')
    home = "https://alignment.anthropic.com/"
    url = home + "2026/reward-seeker/"
    pages = {home: (home, HTML, index), url: (url, HTML, "<html><h1>Reward Seeker</h1></html>")}
    conn, api = make(pages, log)
    items = surfaces.discover_alignment(Discovery(conn.fetch, log))
    assert [i.extra["index_month"] for i in items] == ["August 2026", "July 2026"]
    assert conn.process(items[0], ctx_for(conn, log), True, {url}) == "written"
    rep = api.reports[0]
    assert rep["published"] == "2026-08-01T00:00:00.000Z"
    assert "Date: month only (August 2026)" in rep["description"]


def test_pdf_dated_by_page_that_linked_it(log):
    news = S + "/news/model-3-5-haiku"
    pdf_url = "https://assets.anthropic.com/c782.pdf"
    pages = {news: (news, HTML, article("Model 3.5 Haiku", "2024-10-22T00:00:00.000Z",
                                        links=[(pdf_url, "model card addendum")])),
             pdf_url: (pdf_url, "application/pdf", PDF)}
    conn, api = make(pages, log)
    ctx = ctx_for(conn, log)
    assert conn.process(Item(url=news, surface="news"), ctx, True, {news}) == "written"
    card = Item(url=pdf_url, surface="system_cards", kind="pdf", title="Read system card")
    assert conn.process(card, ctx, True, {pdf_url}) == "written"
    assert api.reports[1]["published"] == "2024-10-22T00:00:00.000Z"
