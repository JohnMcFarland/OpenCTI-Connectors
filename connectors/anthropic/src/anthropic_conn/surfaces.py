"""Discovery for the seven Anthropic surfaces.

Each discover_* function takes a Discovery context and returns a list of
Item records. Discovery only reads listing pages, the sitemap and the Atom
feed; article pages are fetched later, per item, by the connector. A failed
listing page is logged and skipped; the other pages and surfaces carry on.
ASCII only.
"""

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import parse
from .http import FetchError

SITE = "https://www.anthropic.com"

# Surface 1: research listing pages. Engineering and Science team URLs
# redirect (308) to /engineering and /science, so those are listed directly.
RESEARCH_LISTINGS = (
    SITE + "/research",
    SITE + "/research/team/alignment",
    SITE + "/research/team/economics",
    SITE + "/research/team/frontier-red-team",
    SITE + "/research/team/interpretability",
    SITE + "/research/team/societal-impacts",
    SITE + "/engineering",
    SITE + "/science",
)
RESEARCH_PATH_RE = re.compile(r"^/research/(?!team/)[a-z0-9-]+$")
# /news/<category> pages are filters or hubs, not articles (seen: /news/announcements,
# /news/features, /news/security). Pages whose og:type is not "article" are also
# skipped later, so a new category page cannot slip through.
_NEWS_NOT_ARTICLE = r"(?!(announcements|product|policy|safeguards|partnerships|security|company|research|features)$)"
NEWS_PATH_RE = re.compile(r"^/news/" + _NEWS_NOT_ARTICLE + r"[A-Za-z0-9-]+$")
THREAT_PAGE_RE = re.compile(r"^/(news/" + _NEWS_NOT_ARTICLE + r"[A-Za-z0-9-]+"
                            r"|research/(?!team/)[a-z0-9-]+|threat-intelligence-report-[a-z0-9-]+)$")
SYSTEM_CARD_PATH_RE = re.compile(r"^/[a-z0-9-]+-system-card$")
ALIGNMENT_PATH_RE = re.compile(r"^/(20\d\d)/[a-z0-9-]+/?$")
GOVERNANCE_PAGES = (
    SITE + "/transparency",
    SITE + "/policy",
    SITE + "/responsible-scaling-policy",
)
GOVERNANCE_SUBPAGE_RE = re.compile(r"^/(transparency|policy)/[a-z0-9-]+$")
REDLINE_RE = re.compile(r"redline", re.I)
ASSET_HOSTS = ("assets.claude.com", "assets.anthropic.com")
ATOM = "{http://www.w3.org/2005/Atom}"
SITEMAP = "{http://www.sitemaps.org/schemas/sitemap/0.9}"


@dataclass
class Item:
    """One document to ingest.

    url: canonical URL (the Report id is derived from it).
    surface: which surface found it.
    kind: "page" (HTML, rendered to PDF) or "pdf" (the document is a PDF).
    title / summary / published / precision: known from discovery (feed or
        listing text); the connector fills the rest from the page.
    source_page: listing page a PDF document came from (second reference).
    announce_slug: for system cards, the model slug used to find the launch
        post that announced the card.
    """
    url: str
    surface: str
    kind: str = "page"
    title: str = None
    summary: str = None
    published: object = None
    precision: str = None
    source_page: str = None
    announce_slug: str = None
    extra: dict = field(default_factory=dict)


@dataclass
class Discovery:
    """Shared context for one poll: fetcher, logger, backfill flag, caches."""
    fetcher: object
    log: object                 # callable(level, message)
    backfill: bool = False
    _sitemap: list = None

    def page(self, url):
        """
        Input:  a listing URL.
        Process: fetch it; failures are logged as warnings.
        Output: (final_url, html) or (None, None) on failure.
        """
        try:
            return self.fetcher.get_text(url)
        except FetchError as exc:
            self.log("warning", f"listing failed, skipped: {url} ({exc})")
            return None, None

    def sitemap_urls(self):
        """
        Input:  none.
        Process: fetch and cache https://www.anthropic.com/sitemap.xml (a
                 urlset; the 2026-12-03 file holds 605 URLs).
        Output: list of <loc> URLs (empty on failure).
        """
        if self._sitemap is None:
            final, xml_text = self.page(SITE + "/sitemap.xml")
            urls = []
            if xml_text:
                try:
                    root = ET.fromstring(xml_text.encode("utf-8"))
                    urls = [loc.text.strip() for loc in root.iter(SITEMAP + "loc") if loc.text]
                except ET.ParseError as exc:
                    self.log("warning", f"sitemap unparseable: {exc}")
            self._sitemap = urls
        return self._sitemap


def _unique(items):
    """
    Input:  list of Item.
    Process: keep the first Item per canonical URL.
    Output: list of Item, order kept.
    """
    seen, out = set(), []
    for it in items:
        if it.url not in seen:
            seen.add(it.url)
            out.append(it)
    return out


def _anthropic_path(url):
    """
    Input:  absolute URL.
    Process: return the path when the host is www.anthropic.com or anthropic.com.
    Output: path string, or None for other hosts.
    """
    p = urlparse(url)
    if p.netloc.lower() not in ("www.anthropic.com", "anthropic.com"):
        return None
    return p.path.rstrip("/") or "/"


def _site_links(ctx, listing_urls, path_re, surface):
    """
    Input:  ctx; listing page URLs; regex the link path must match; surface.
    Process: read every listing page, keep anthropic.com links whose path
             matches, canonicalise to https://www.anthropic.com/<path>.
    Output: list of Item (kind "page"), de-duplicated.
    """
    items = []
    for listing in listing_urls:
        final, page_html = ctx.page(listing)
        if not page_html:
            continue
        for url, _text in parse.links(page_html, final):
            path = _anthropic_path(url)
            if path and path_re.match(path):
                items.append(Item(url=SITE + path, surface=surface))
    return _unique(items)


def _sitemap_items(ctx, path_re, surface):
    """
    Input:  ctx; path regex; surface name.
    Process: sitemap URLs whose path matches (backfill only).
    Output: list of Item.
    """
    items = []
    for url in ctx.sitemap_urls():
        path = _anthropic_path(url)
        if path and path_re.match(path):
            items.append(Item(url=SITE + path, surface=surface))
    return _unique(items)


def discover_research(ctx):
    """Surface 1: /research articles (listing pages; sitemap when backfilling)."""
    items = _site_links(ctx, RESEARCH_LISTINGS, RESEARCH_PATH_RE, "research")
    if ctx.backfill:
        items = _unique(items + _sitemap_items(ctx, RESEARCH_PATH_RE, "research"))
    return items


def discover_news(ctx):
    """Surface 7a: /news articles (listing page; sitemap when backfilling)."""
    items = _site_links(ctx, (SITE + "/news",), NEWS_PATH_RE, "news")
    if ctx.backfill:
        items = _unique(items + _sitemap_items(ctx, NEWS_PATH_RE, "news"))
    return items


def discover_threat_intelligence(ctx):
    """Surface 2: the reports linked from /threat-intelligence (news, research
    and standalone report pages). The hub page itself is not a document."""
    return _site_links(ctx, (SITE + "/threat-intelligence",), THREAT_PAGE_RE, "threat_intelligence")


def discover_system_cards(ctx):
    """
    Surface 3: /system-cards.
    Input:  ctx.
    Process: card links are either anthropic.com/<model>-system-card (which
             redirects to a PDF) or direct asset PDFs. Each is resolved to its
             final PDF URL, which is the document's identity: a revised card is
             a new PDF and so a new Report (versions are kept).
    Output: list of Item (kind "pdf"), title from the link text.
    """
    final, page_html = ctx.page(SITE + "/system-cards")
    if not page_html:
        return []
    items = []
    for url, text in parse.links(page_html, final):
        p = urlparse(url)
        path = _anthropic_path(url)
        slug = None
        if path and SYSTEM_CARD_PATH_RE.match(path):
            slug = path.strip("/")[: -len("-system-card")]
        elif not (p.netloc.lower() in ASSET_HOSTS and p.path.lower().endswith(".pdf")):
            continue
        items.append(Item(url=parse.canonical_url(url), surface="system_cards", kind="pdf",
                          title=text or None, source_page=SITE + "/system-cards",
                          announce_slug=slug))
    return _unique(items)


def discover_transformer_circuits(ctx):
    """
    Surface 4: transformer-circuits.pub Atom feed.
    Input:  ctx.
    Process: each <entry>: link, title, <updated> as the date (the feed has
             no <published>), summary, category term kept in extra.
    Output: list of Item (kind "page").
    """
    from .dates import parse_iso
    final, xml_text = ctx.page("https://transformer-circuits.pub/feed.xml")
    if not xml_text:
        return []
    try:
        root = ET.fromstring(xml_text.encode("utf-8"))
    except ET.ParseError as exc:
        ctx.log("warning", f"transformer-circuits feed unparseable: {exc}")
        return []
    items = []
    for entry in root.iter(ATOM + "entry"):
        link_el = entry.find(ATOM + "link")
        href = link_el.get("href") if link_el is not None else None
        if not href:
            continue
        cat = entry.find(ATOM + "category")
        items.append(Item(
            url=parse.canonical_url(href), surface="transformer_circuits",
            title=(entry.findtext(ATOM + "title") or "").strip() or None,
            summary=(entry.findtext(ATOM + "summary") or "").strip() or None,
            published=parse_iso(entry.findtext(ATOM + "published") or entry.findtext(ATOM + "updated")),
            precision="day",
            extra={"category": cat.get("term") if cat is not None else None}))
    return _unique(items)


ALIGNMENT_INDEX_RE = re.compile(
    r'<div class="date">\s*([A-Za-z]+\s+\d{4})\s*</div>|<a\s[^>]*href="([^"]+)"')


def discover_alignment(ctx):
    """
    Surface 5: alignment.anthropic.com posts.
    Input:  ctx.
    Process: walk the index in page order. It groups posts under month
             headings (<div class="date">August 2026</div>); each YYYY/slug/
             link takes the heading above it as extra["index_month"], used
             only when the post page itself carries no date (month
             precision).
    Output: list of Item.
    """
    from urllib.parse import urljoin
    final, page_html = ctx.page("https://alignment.anthropic.com/")
    if not page_html:
        return []
    items, month = [], None
    for m in ALIGNMENT_INDEX_RE.finditer(page_html):
        if m.group(1):
            month = m.group(1)
            continue
        url = urljoin(final, m.group(2))
        p = urlparse(url)
        if p.netloc.lower() != "alignment.anthropic.com":
            continue
        path = p.path[: -len("index.html")] if p.path.endswith("/index.html") else p.path
        if ALIGNMENT_PATH_RE.match(path):
            items.append(Item(url=parse.canonical_url(url), surface="alignment",
                              extra={"index_month": month}))
    return _unique(items)


def discover_governance(ctx):
    """
    Surface 7b: /transparency, /policy, /responsible-scaling-policy.
    Input:  ctx.
    Process: subpages (/transparency/<slug>, /policy/<slug>) are page items;
             PDFs on the asset hosts are document items titled
             "<page title>: <link text>". Redline (diff) PDFs are skipped.
    Output: list of Item.
    """
    items = []
    for listing in GOVERNANCE_PAGES:
        final, page_html = ctx.page(listing)
        if not page_html:
            continue
        page_title = parse.meta(page_html).get("title") or listing.rsplit("/", 1)[-1]
        for url, text in parse.links(page_html, final):
            p = urlparse(url)
            path = _anthropic_path(url)
            if path and GOVERNANCE_SUBPAGE_RE.match(path):
                items.append(Item(url=SITE + path, surface="governance"))
            elif p.netloc.lower() in ASSET_HOSTS and p.path.lower().endswith(".pdf"):
                if REDLINE_RE.search(text or ""):
                    continue
                label = f"{page_title}: {text}" if text and text.lower() not in ("pdf", "see the pdf") else page_title
                items.append(Item(url=parse.canonical_url(url), surface="governance", kind="pdf",
                                  title=label, source_page=listing))
    return _unique(items)


DISCOVER = {
    "threat_intelligence": discover_threat_intelligence,
    "research": discover_research,
    "news": discover_news,
    "system_cards": discover_system_cards,
    "transformer_circuits": discover_transformer_circuits,
    "alignment": discover_alignment,
    "governance": discover_governance,
}
