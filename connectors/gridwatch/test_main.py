"""Offline tests for the Gridwatch connector (no network, no OpenCTI).

The shared write pipeline is tested in microservices/test_report_connector.py;
these tests cover profile loading, every discovery parser with small saved
fixtures, the keyword filter, the publisher-PDF rules, the per-profile author
and one end-to-end process() run.
"""

import gzip
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

import main
from main import GridwatchConnector, PdfRejected, safe_slug  # sets sys.path for microservices
import microservices.report_connector as kit  # noqa: E402
from microservices.report_connector import report_id  # noqa: E402
from microservices.test_report_connector import FakeHelper  # noqa: E402
from sources import (  # noqa: E402
    ProfileError,
    extract_page,
    find_dates,
    fold,
    host_allowed,
    load_profiles,
    matches_filter,
    pdf_link_title,
    parse_date_text,
    parse_feed,
    parse_listing,
    parse_pdf_links,
    parse_sitemap,
    parse_datagouv,
    parse_watched_page,
    datagouv_api_url,
    validate_profile,
)

HERE = os.path.dirname(os.path.abspath(__file__))
NOW = datetime.now(timezone.utc).replace(microsecond=0)
DAY = (NOW - timedelta(days=1)).strftime("%Y-%m-%d")
OLD = (NOW - timedelta(days=60)).strftime("%Y-%m-%d")
PDF = b"%PDF-1.7\n" + b"0" * 100


def prof(**over):
    """Input: profile overrides. Output: a validated feed profile."""
    raw = {"name": "Example Agency", "kind": "feed", "urls": ["https://ex.org/feed"],
           "allowed_hosts": ["ex.org"]}
    raw.update(over)
    return validate_profile(over.pop("id", "ex"), raw)


# --------------------------------------------------------------------------- #
# Fixtures (minimal copies of the live page shapes)
# --------------------------------------------------------------------------- #

RSS = f"""<?xml version="1.0"?><rss version="2.0"><channel><title>News</title>
<item><title>Migrant smugglers arrested</title><link>https://ex.org/news/a</link>
<description>&lt;p&gt;Network smuggling migrants&lt;/p&gt;</description>
<pubDate>{datetime.strptime(DAY, "%Y-%m-%d").strftime("%a, %d %b %Y")} 10:00:00 +0000</pubDate></item>
<item><title>Cargo theft</title><link>https://ex.org/news/b</link><description>Freight</description></item>
</channel></rss>""".encode()

ATOM = f"""<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom">
<title>Stats</title><entry><title>Immigration system statistics</title>
<link href="https://ex.org/stats/q3"/><updated>{DAY}T09:30:00Z</updated>
<summary>Quarterly release</summary></entry></feed>""".encode()

# Statistics Denmark listing shape.
DST_LISTING = f"""<html><body>
<div class="row release-row"><div class="rel-type-date">Nyt fra Danmarks Statistik / 5.10.2026</div>
<div class="flash-link"><a href="/nyt/54739">St\u00f8rst tilbagefald ved overtr\u00e6delse af straffeloven</a></div>
<div class="flash-text">Tilbagefald efter dom.</div></div>
<div class="row release-row"><div class="rel-type-date">Analyse / 2.10.2025</div>
<div class="flash-link"><a href="/analyser/56586-x">V\u00e6rnepligt</a></div></div>
</body></html>"""

# CBP listing shape: the <time datetime> is wrong, the visible text is right.
CBP_LISTING = """<ul><li class="usa-collection__item">
<time datetime="2020-09-30T12:00:00+01:00"><span>Dec 04</span> <span>2026</span></time>
<div class="usa-collection__calendar-date">Dec 04 2026</div>
<div class="usa-collection__heading"><a href="/newsroom/national-media-release/x">CBP monthly update</a></div>
<div class="views-pages-body-padding">WASHINGTON - encounters fell.</div></li></ul>"""

LOOSE_LISTING = """<div><ul>
<li><span>12 novembre 2026</span> <a href="/Interstats/Actualites/Insecurite-2026">Ins\u00e9curit\u00e9 2026</a></li>
<li><a href="/Interstats/Actualites/(offset)/20">Suivant</a></li>
<li><a href="/autre">Autre</a></li></ul></div>"""

SITEMAP_INDEX = b"""<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap><loc>https://bra.se/sitemap1.xml.gz</loc></sitemap></sitemapindex>"""

SITEMAP = b"""<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>https://bra.se/rapporter/arkiv/2025-05-16-migration-och-brott</loc><lastmod>2026-01-01T00:00:00+01:00</lastmod></url>
<url><loc>https://bra.se/download/18.1/x.xls</loc></url>
<url><loc>https://bra.se/nyheter/arkiv/2026-11-23-fordjupade-granskningar</loc></url></urlset>"""

PDF_PAGE = """<html><head><title>Illegal Reentry | USSC</title></head><body><h1>Illegal Reentry</h1>
<a href="/sites/default/files/pdf/quick-facts/Illegal_Reentry_FY25.pdf">Download the PDF</a>
<a href="/sites/default/files/pdf/quick-facts/Illegal_Reentry_FY25.pdf"></a>
<a href="/sites/default/files/pdf/about/policy.pdf">Policy</a></body></html>"""

TEXAS = """<html><head><title>Texas Data | DPS</title></head><body><main><article>
<p>Over 487,000 criminal noncitizens were booked between June 1, 2011, and November 30, 2026.</p>
<p>Between June 1, 2011 and November 30 , 2026, these individuals were charged.</p>
<p>Earlier note: between June 1, 2011, and October 31, 2026.</p></article></main></body></html>"""

EUROPOL_PAGE = """<html><head>
<script type="application/ld+json">{"@type":"NewsArticle","datePublished":"2026-12-04T15:00:29+00:00"}</script>
<meta property="og:title" content="English Channel migrant smugglers"/>
<script>window.SERVER_DATA={"title":"x","body":"<p>This operation is the outcome of close cooperation.<\\/p><p>Long boats emerged.<\\/p>"}</script>
</head><body><div id="root"></div></body></html>"""

DST_PAGE = """<html><head><meta property="og:title" content="St\u00f8rst tilbagefald"/>
<meta property="og:description" content="Tilbagefald."/>
<meta property="cludo:DstPubReleaseDateTime" content="05-10-2026 08:00"/></head>
<body><form><header>menu</header><main><p>Body text of the release.</p>
<a href="/nytpdf/54739">Hent som PDF</a></main></form></body></html>"""


# --------------------------------------------------------------------------- #
# Profiles
# --------------------------------------------------------------------------- #

def test_repo_sources_file_loads_all_profiles():
    with open(os.path.join(HERE, "sources.yml"), encoding="utf-8") as fh:
        profiles, errors = load_profiles(fh.read())
    assert errors == []
    assert len(profiles) == 11
    kinds = {p.kind for p in profiles}
    assert kinds == {"feed", "listing", "sitemap", "pdf_on_page", "watched_page", "datagouv"}
    for p in profiles:
        assert p.name and p["description"] and p["allowed_hosts"] and p["language"]


def test_invalid_profiles_are_reported_and_others_kept():
    text = """
profiles:
  good: {name: A, kind: feed, urls: [https://a.org/f], allowed_hosts: [a.org]}
  badkind: {name: B, kind: magic, urls: [https://b.org/], allowed_hosts: [b.org]}
  offhost: {name: C, kind: feed, urls: [https://c.org/f], allowed_hosts: [other.org]}
  nore: {name: D, kind: pdf_on_page, urls: [https://d.org/], allowed_hosts: [d.org]}
  badre: {name: E, kind: sitemap, urls: [https://e.org/], allowed_hosts: [e.org], link_re: '('}
  typo: {name: F, kind: feed, urls: [https://f.org/], allowed_hosts: [f.org], inclde: [x]}
  nogroup: {name: G, kind: watched_page, urls: [https://g.org/], allowed_hosts: [g.org], update_date_re: 'x'}
  disabled: {name: H, kind: feed, urls: [https://h.org/f], allowed_hosts: [h.org], enabled: false}
  Bad-Id: {name: I, kind: feed, urls: [https://i.org/f], allowed_hosts: [i.org]}
"""
    profiles, errors = load_profiles(text)
    assert [p.id for p in profiles] == ["good"]
    bad = sorted(e.split(":")[0] for e in errors)
    assert bad == ["Bad-Id", "badkind", "badre", "nogroup", "nore", "offhost", "typo"]
    only, _ = load_profiles(text, only={"disabled", "good"})
    assert [p.id for p in only] == ["good"]          # disabled stays out even when named
    with pytest.raises(ProfileError):
        load_profiles("other: 1")


# --------------------------------------------------------------------------- #
# Text, filter, dates
# --------------------------------------------------------------------------- #

def test_fold_and_keyword_filter():
    assert fold("Stra\u00dfe M\u00e4rz \u00d8resund \u00c6r\u00f8 v\u00e5ld") == "strasse marz oresund aero vald"
    p = prof(include=["invandr", "utland", "zuwanderung"], exclude=["rekrytering"])
    assert matches_filter(p, "Brottslighet bland personer f\u00f6dda i utlandet")
    assert matches_filter(p, "Kriminalit\u00e4t im Kontext von Zuwanderung")
    assert matches_filter(p, "", "", "https://bra.se/rapporter/arkiv/2026-01-01-invandrare")
    assert not matches_filter(p, "V\u00e5ld i n\u00e4ra relationer")
    assert not matches_filter(p, "Invandrare", "rekrytering")
    assert matches_filter(prof(), "anything")       # no include terms = keep all


def test_dates_in_all_forms():
    assert parse_date_text("Nyt fra Danmarks Statistik / 5.10.2026") == "2026-10-05T00:00:00+00:00"
    assert parse_date_text("Dec 04 2026") == "2026-12-04T00:00:00+00:00"
    assert parse_date_text("4. Dezember 2026") == "2026-12-04T00:00:00+00:00"
    assert parse_date_text("1er d\u00e9cembre 2026") == "2026-12-01T00:00:00+00:00"
    assert parse_date_text("17 m\u00e4rz 2025") == "2025-03-17T00:00:00+00:00"
    assert parse_date_text("3 maart 2026") == "2026-03-03T00:00:00+00:00"
    assert parse_date_text("12 maj 2026") == "2026-05-12T00:00:00+00:00"
    assert parse_date_text("2026-12-04T15:00:29+01:00") == "2026-12-04T14:00:29+00:00"
    assert parse_date_text("no date") is None
    assert find_dates("June 1, 2011, and November 30 , 2026")[-1] == "2026-11-30T00:00:00+00:00"


def test_host_allow_list():
    assert host_allowed("https://www.dst.dk/nytpdf/1", ["www.dst.dk", "dst.dk"])
    assert host_allowed("https://DST.dk/x.pdf", ["dst.dk"])
    assert not host_allowed("https://evil.dst.dk.example.com/x.pdf", ["dst.dk"])
    assert not host_allowed("ftp://dst.dk/x.pdf", ["dst.dk"])
    assert not host_allowed("file:///etc/passwd", ["dst.dk"])


# --------------------------------------------------------------------------- #
# Discovery parsers
# --------------------------------------------------------------------------- #

def test_parse_rss_and_atom():
    p = prof()
    items = parse_feed(p, RSS)
    assert [i["url"] for i in items] == ["https://ex.org/news/a", "https://ex.org/news/b"]
    assert items[0]["published"].startswith(DAY) and items[0]["summary"] == "Network smuggling migrants"
    assert items[1]["published"] is None             # undated feed item (Europol shape)
    atom = parse_feed(p, ATOM)
    assert atom[0]["url"] == "https://ex.org/stats/q3" and atom[0]["published"] == f"{DAY}T09:30:00+00:00"


def test_parse_listing_with_item_selector():
    p = prof(kind="listing", urls=["https://www.dst.dk/da/x"], allowed_hosts=["www.dst.dk"],
             item_selector="div.release-row", link_selector=".flash-link a",
             date_selector=".rel-type-date", summary_selector=".flash-text")
    items = parse_listing(p, DST_LISTING, "https://www.dst.dk/da/Statistik/udgivelser")
    assert items[0]["url"] == "https://www.dst.dk/nyt/54739"
    assert items[0]["published"] == "2026-10-05T00:00:00+00:00"
    assert items[0]["title"].startswith("St\u00f8rst") and items[0]["summary"] == "Tilbagefald efter dom."
    cbp = prof(kind="listing", urls=["https://www.cbp.gov/n"], allowed_hosts=["www.cbp.gov"],
               item_selector="li.usa-collection__item", link_selector=".usa-collection__heading a",
               date_selector=".usa-collection__calendar-date", summary_selector=".views-pages-body-padding")
    item = parse_listing(cbp, CBP_LISTING, "https://www.cbp.gov/newsroom/national-media-release")[0]
    assert item["published"] == "2026-12-04T00:00:00+00:00"
    assert item["url"] == "https://www.cbp.gov/newsroom/national-media-release/x"


def test_parse_listing_by_link_regex():
    p = prof(kind="listing", urls=["https://www.interieur.gouv.fr/I"], allowed_hosts=["www.interieur.gouv.fr"],
             link_re="/Interstats/Actualites/[A-Za-z0-9]")
    items = parse_listing(p, LOOSE_LISTING, "https://www.interieur.gouv.fr/Interstats/Actualites")
    assert [i["url"] for i in items] == ["https://www.interieur.gouv.fr/Interstats/Actualites/Insecurite-2026"]
    assert items[0]["published"] == "2026-11-12T00:00:00+00:00"


def test_parse_sitemap_index_and_gzip_urlset():
    p = prof(kind="sitemap", urls=["https://bra.se/sitemapindex.xml"], allowed_hosts=["bra.se"],
             link_re=r"^https://bra\.se/(rapporter|nyheter)/arkiv/", url_date_re=r"/arkiv/(\d{4}-\d{2}-\d{2})-")
    items, children = parse_sitemap(p, SITEMAP_INDEX)
    assert items == [] and children == ["https://bra.se/sitemap1.xml.gz"]
    items, children = parse_sitemap(p, gzip.compress(SITEMAP))
    assert children == [] and len(items) == 2
    assert items[0]["published"] == "2025-05-16T00:00:00+00:00"     # URL date wins over lastmod
    assert items[0]["title"] == "migration och brott"


def test_parse_pdf_links():
    p = prof(kind="pdf_on_page", urls=["https://www.ussc.gov/q"], allowed_hosts=["www.ussc.gov"],
             pdf_link_re=r"/quick-facts/[^/]+\.pdf$")
    items = parse_pdf_links(p, PDF_PAGE, "https://www.ussc.gov/research/quick-facts/illegal-reentry")
    assert len(items) == 1
    url = "https://www.ussc.gov/sites/default/files/pdf/quick-facts/Illegal_Reentry_FY25.pdf"
    assert items[0]["url"] == url and items[0]["pdf_url"] == url
    assert items[0]["title"] == "Illegal Reentry (FY25)"
    assert items[0]["published"] is None             # dated later from Last-Modified



def test_pdf_link_title():
    assert pdf_link_title("Alien Smuggling", "Alien_Smuggling_FY25.pdf") == "Alien Smuggling (FY25)"
    assert pdf_link_title("Lagebild", "Lagebild_2024.pdf") == "Lagebild (2024)"
    assert pdf_link_title("Quick Facts", "summary.pdf") == "Quick Facts - summary"
    assert pdf_link_title("", "Non-Citizen_FY25.pdf") == "Non-Citizen FY25"


def test_live_filters_drop_off_topic_items():
    with open(os.path.join(HERE, "sources.yml"), encoding="utf-8") as fh:
        profiles = {p.id: p for p in load_profiles(fh.read())[0]}
    fx, ho, cbs = profiles["frontex"], profiles["uk_home_office"], profiles["cbs"]
    assert not matches_filter(fx, "Ketamine among more than 12 kg of drugs seized at Madrid airport")
    assert not matches_filter(fx, "More than 156 tonnes of drugs seized and dozens of criminal networks dismantled")
    assert matches_filter(fx, "Frontex: Irregular border crossings into the EU down 13% in first 8 months")
    assert matches_filter(fx, "Operation targets migrant smuggling networks")
    assert not matches_filter(ho, "Visa holder earnings, employment and Income Tax statistics")
    assert not matches_filter(ho, "Statistical compliance for Migration transparency data")
    assert matches_filter(ho, "Immigration system statistics, year ending September 2026")
    assert not matches_filter(cbs, "Emancipatiemonitor 2026", "vrouwen met een migratieachtergrond")
    assert matches_filter(cbs, "Asiel en integratie 2026")


def test_watched_page_update_id():
    p = prof(kind="watched_page", urls=["https://www.dps.texas.gov/d"], allowed_hosts=["www.dps.texas.gov"],
             update_date_re=r"June 1, 2011,?\s+and\s+(\w+\.?\s+\d{1,2}\s*,?\s*\d{4})", title="Texas Data")
    url = "https://www.dps.texas.gov/section/crime-records/data"
    item = parse_watched_page(p, TEXAS, url)[0]
    assert item["url"] == url + "#2026-11-30"
    assert item["published"] == "2026-11-30T00:00:00+00:00"
    assert item["title"] == "Texas Data (data as of 2026-11-30)"
    updated = parse_watched_page(p, TEXAS.replace("November 30", "December 31"), url)[0]
    assert report_id(updated["url"]) != report_id(item["url"])
    assert report_id(parse_watched_page(p, TEXAS, url)[0]["url"]) == report_id(item["url"])
    assert parse_watched_page(p, "<p>no dates</p>", url) == []
    assert safe_slug(item["url"]) == "data-2026-11-30"
    assert safe_slug("https://www.bka.de/a/Lagebild_2024.pdf?__blob=publicationFile&v=4") == "Lagebild_2024"


def test_extract_page_json_body_and_pdf_link():
    europol = prof(body_json_key="body")
    info = extract_page(europol, EUROPOL_PAGE, "https://ex.org/a")
    assert info["published"] == "2026-12-04T15:00:29+00:00"
    assert info["text"].startswith("This operation is the outcome") and "Long boats" in info["text"]
    dst = prof(pdf_link_selector='a[href^="/nytpdf/"]')
    info = extract_page(dst, DST_PAGE, "https://www.dst.dk/nyt/54739")
    assert info["pdf_url"] == "https://www.dst.dk/nytpdf/54739"
    assert info["published"] == "2026-10-05T08:00:00+00:00"
    assert "Body text of the release." in info["text"] and "menu" not in info["text"]


# --------------------------------------------------------------------------- #
# Connector: publisher PDFs, authors, end to end
# --------------------------------------------------------------------------- #

class FakeResponse:
    """Input: status, headers, body. Output: an object shaped like a streamed requests.Response."""

    def __init__(self, status=200, headers=None, body=b"", content_type="application/pdf"):
        self.status_code, self.headers, self.body = status, dict(headers or {}), body
        self.headers.setdefault("Content-Type", content_type)
        self.is_redirect = status in (301, 302, 303, 307, 308)
        self.ok = status < 400
        self.content = body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def iter_content(self, size):
        for n in range(0, len(self.body), size):
            yield self.body[n:n + size]

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(f"{self.status_code}")


class FakeSession:
    """Input: dict url -> FakeResponse (or exception). Output: get()/head() like requests.Session."""

    def __init__(self, routes):
        self.routes, self.calls, self.headers = routes, [], {}

    def get(self, url, **kw):
        self.calls.append(url)
        r = self.routes.get(url)
        if r is None:
            import requests
            raise requests.ConnectionError(f"no route {url}")
        if isinstance(r, Exception):
            raise r
        return r

    def head(self, url, **kw):
        r = self.routes.get("HEAD " + url)
        return r or FakeResponse(404)


def write_sources(tmp_path, monkeypatch, body):
    """Input: a profiles YAML body. Process: write it and point GRIDWATCH_SOURCES_FILE at it. Output: path."""
    path = tmp_path / "sources.yml"
    path.write_text("profiles:\n" + body, encoding="utf-8")
    monkeypatch.setenv("GRIDWATCH_SOURCES_FILE", str(path))
    return path


def test_download_pdf_allow_list_redirects_and_size_cap(tmp_path, monkeypatch):
    monkeypatch.setenv("GRIDWATCH_PDF_MAX_MB", "0.001")          # about 1 KB
    write_sources(tmp_path, monkeypatch, "")
    c = GridwatchConnector(dry_run=True)
    hosts = ["a.org", "cdn.a.org"]
    c.session = FakeSession({
        "https://a.org/ok.pdf": FakeResponse(body=PDF),
        "https://a.org/hop.pdf": FakeResponse(302, {"Location": "https://cdn.a.org/ok.pdf"}),
        "https://cdn.a.org/ok.pdf": FakeResponse(body=PDF),
        "https://a.org/away.pdf": FakeResponse(302, {"Location": "https://evil.org/x.pdf"}),
        "https://a.org/big.pdf": FakeResponse(headers={"Content-Length": "999999"}, body=PDF),
        "https://a.org/stream.pdf": FakeResponse(body=PDF + b"1" * 5000),
        "https://a.org/html.pdf": FakeResponse(body=b"<html>login</html>"),
        "https://a.org/gone.pdf": FakeResponse(404),
    })
    assert c.download_pdf("https://a.org/ok.pdf", hosts) == PDF
    assert c.download_pdf("https://a.org/hop.pdf", hosts) == PDF
    for url, why in [("https://a.org/away.pdf", "host not allowed"), ("https://a.org/big.pdf", "too large"),
                     ("https://a.org/stream.pdf", "too large"), ("https://a.org/html.pdf", "not a PDF"),
                     ("https://a.org/gone.pdf", "HTTP 404"), ("https://evil.org/x.pdf", "host not allowed"),
                     ("http://a.org:8080" + "@" + "evil.org/x.pdf", "host not allowed")]:
        with pytest.raises(PdfRejected, match=why):
            c.download_pdf(url, hosts)
    assert "https://evil.org/x.pdf" not in c.session.calls


class FakeIdentity:
    """Records identity.create calls; returns one id per name."""

    def __init__(self):
        self.calls = []

    def create(self, **kw):
        self.calls.append(kw)
        return {"id": "org-" + kw["name"].split()[0].lower()}


PROFILES = """
  alpha:
    name: Alpha Statistics Office
    description: Alpha office.
    kind: feed
    urls: [https://a.org/feed]
    allowed_hosts: [a.org]
    include: [smuggl]
    content_selectors: [main]
  beta:
    name: Beta Sentencing Commission
    kind: pdf_on_page
    urls: [https://b.org/quick-facts]
    allowed_hosts: [b.org]
    pdf_link_re: 'facts.*\\.pdf$'
  broken:
    name: Broken Agency
    kind: feed
    urls: [https://c.org/feed]
    allowed_hosts: [c.org]
"""


def wired(tmp_path, monkeypatch):
    """Input: pytest fixtures. Output: a connector on FakeHelper with fake HTTP for three profiles."""
    write_sources(tmp_path, monkeypatch, PROFILES)
    monkeypatch.setattr(kit.time, "sleep", lambda s: None)
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    c = GridwatchConnector(dry_run=True)
    c.helper = FakeHelper()
    c.helper.api.identity = FakeIdentity()
    c.marking_id = "tlp-clear"
    rss = RSS.replace(b"https://ex.org/news/", b"https://a.org/news/")
    page = "<html><main><p>" + "Smuggling network dismantled. " * 20 + "</p></main></html>"
    lm = (NOW - timedelta(days=1)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    c.session = FakeSession({
        "https://a.org/feed": FakeResponse(body=rss, content_type="application/rss+xml"),
        "https://a.org/news/a": FakeResponse(body=page.encode(), content_type="text/html; charset=utf-8"),
        "https://b.org/quick-facts": FakeResponse(
            body=b'<h1>Quick Facts</h1><a href="/files/facts_FY25.pdf">Non-Citizen Offenders FY25</a>',
            content_type="text/html"),
        "HEAD https://b.org/files/facts_FY25.pdf": FakeResponse(headers={"Last-Modified": lm}),
        "https://b.org/files/facts_FY25.pdf": FakeResponse(body=PDF),
        "https://c.org/feed": ConnectionError("down"),
    })
    return c


def test_fetch_isolates_failing_profile_and_filters(tmp_path, monkeypatch):
    c = wired(tmp_path, monkeypatch)
    items = c.fetch_items()
    assert [i["url"] for i in items] == ["https://a.org/news/a", "https://b.org/files/facts_FY25.pdf"]
    assert c.cycle_stats == {"alpha": "1/2", "beta": "1/1", "broken": "error (ConnectionError)"}
    assert any("broken: discovery failed" in m for _, m in c.helper.logs)


def test_process_end_to_end_with_per_profile_authors(tmp_path, monkeypatch):
    c = wired(tmp_path, monkeypatch)
    attached = []
    monkeypatch.setattr(main, "attach_pdf", lambda *a: attached.append(a))
    monkeypatch.setattr(kit, "render_html_pdf", lambda *a, **k: b"%PDF-rendered")
    counts = c.process()
    assert counts["created"] == 2 and counts["skipped"] == 0
    feed_rep, pdf_rep = c.helper.created
    assert feed_rep["stix_id"] == report_id("https://a.org/news/a")
    assert feed_rep["createdBy"] == "org-alpha" and pdf_rep["createdBy"] == "org-beta"
    assert pdf_rep["name"] == "Non-Citizen Offenders FY25"
    names = [k["name"] for k in c.helper.api.identity.calls]
    assert names == ["Alpha Statistics Office", "Beta Sentencing Commission"]
    assert attached[0][2] == "gridwatch-alpha-a.pdf" and attached[0][3] == b"%PDF-rendered"
    assert attached[1][2] == "gridwatch-beta-facts_FY25.pdf" and attached[1][3] == PDF
    # A second run finds both Reports present; the author cache is not asked again.
    c.helper.existing = {feed_rep["stix_id"], pdf_rep["stix_id"]}
    assert c.process()["present"] == 2
    assert len(c.helper.api.identity.calls) == 2


def test_rejected_publisher_pdf_falls_back_to_render(tmp_path, monkeypatch):
    c = wired(tmp_path, monkeypatch)
    c.session.routes["https://b.org/files/facts_FY25.pdf"] = FakeResponse(body=b"<html>no</html>")
    monkeypatch.setattr(kit, "render_html_pdf", lambda *a, **k: b"%PDF-rendered")
    item = [i for i in c.fetch_items() if i["profile"] == "beta"][0]
    pdf, short = c.render(c.build_article(item))
    assert pdf == b"%PDF-rendered" and short is True


def test_first_profile_takes_the_kit_author(tmp_path, monkeypatch):
    c = wired(tmp_path, monkeypatch)
    c.helper.api.marking_definition = type("M", (), {"read": lambda self, **k: {"id": "tlp-clear"}})()
    c.helper.api.vocabulary = type("V", (), {"create": lambda self, **k: None})()
    c.resolve_graph_references()
    assert c.author_cache == {"alpha": "org-alpha"} and c.marking_id == "tlp-clear"
    assert [k["name"] for k in c.helper.api.identity.calls] == ["Alpha Statistics Office"]


# --------------------------------------------------------------------------- #
# data.gouv.fr datasets
# --------------------------------------------------------------------------- #

DG_PAGE = "https://www.data.gouv.fr/datasets/bases-statistiques-delinquance"
DG_JSON = json.dumps({
    "title": "Bases statistiques de la d\u00e9linquance",
    "last_update": "2026-07-09T12:01:37.058000+00:00",
    "frequency": "annual",
    "organization": {"name": "Minist\u00e8re de l'int\u00e9rieur"},
    "description": "Voir [cette application](https://ex.org/app). **Trois bases** annuelles.",
    "resources": [
        {"title": "DEP - Base d\u00e9partementale", "format": "csv", "filesize": 2001231,
         "url": "https://static.data.gouv.fr/resources/x/dep.csv", "last_modified": "2026-07-09T12:00:00"},
        {"title": "Documentation <b>", "format": "pdf", "filesize": None,
         "url": "https://static.data.gouv.fr/resources/x/doc.pdf", "last_modified": "2026-07-09T12:00:00"},
    ],
})


def dg_prof():
    """Input: none. Output: a validated datagouv profile."""
    return prof(kind="datagouv", urls=[DG_PAGE], allowed_hosts=["www.data.gouv.fr", "static.data.gouv.fr"])


def test_datagouv_api_url():
    assert datagouv_api_url(DG_PAGE) == "https://www.data.gouv.fr/api/1/datasets/bases-statistiques-delinquance/"
    assert datagouv_api_url("https://www.data.gouv.fr/fr/datasets/abc/").endswith("/datasets/abc/")
    assert datagouv_api_url("https://www.data.gouv.fr/datasets/a/b") is None
    assert datagouv_api_url("https://evil.example/datasets/abc") is None


def test_datagouv_profile_needs_dataset_page():
    with pytest.raises(ProfileError):
        prof(kind="datagouv", urls=["https://www.data.gouv.fr/organizations/x"], allowed_hosts=["www.data.gouv.fr"])


def test_datagouv_release_item():
    item = parse_datagouv(dg_prof(), DG_JSON.encode(), DG_PAGE)[0]
    assert item["url"] == DG_PAGE + "/#2026-07-09"
    assert item["published"] == "2026-07-09T12:01:37+00:00"
    assert item["title"].endswith("(data as of 2026-07-09)")
    assert "cette application" in item["summary"] and "**" not in item["summary"] and "ex.org" not in item["summary"]
    page = item["page_html"]
    assert "dep.csv" in page and "1.9 MB" in page and ">Documentation</a>" in page and "<b>" not in page
    # a new release gets a new Report id; the same release keeps it
    later = parse_datagouv(dg_prof(), DG_JSON.replace("2026-07-09T12:01:37", "2027-07-08T10:00:00"), DG_PAGE)[0]
    assert report_id(later["url"]) != report_id(item["url"])
    assert report_id(parse_datagouv(dg_prof(), DG_JSON, DG_PAGE)[0]["url"]) == report_id(item["url"])


def test_datagouv_without_date_is_empty():
    assert parse_datagouv(dg_prof(), json.dumps({"title": "x"}), DG_PAGE) == []
