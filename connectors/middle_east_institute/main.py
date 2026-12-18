"""
Middle East Institute (MEI) OpenCTI connector.

External-import connector that ingests the research and commentary of the
Middle East Institute (https://mei.edu) as OpenCTI Reports, one per article,
each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the public "Research & Commentary" listing. The site has no usable
  feed or API (its RSS feed holds one placeholder post), so the listing is
  walked newest first: {listing}, then {listing}?pg=2, 3, ... until a page has
  no new article inside the freshness window (CONNECTOR_MAX_AGE_DAYS), or
  MAX_LISTING_PAGES is reached.
- Each listing card gives the article link, the date and the abstract. Only
  articles inside the window (or with an unreadable date) are then loaded, one
  plain HTTP GET each, and a loaded page is not loaded again on later polls.
- Article page: title (h1), exact published time (JSON-LD datePublished),
  authors, topics, and the body: the sections of <main>, without the related
  content feeds and the publisher's closing boilerplate.
- No browser: the pages are served to a plain HTTP client. A 403/429 or a
  challenge page stops the fetch for that poll; nothing is worked around.
- PDF: the shared pdf-renderer renders the cleaned body HTML. When the body is
  thin, the renderer prints the live page instead.
- Events, podcasts and other non-articles are skipped by URL and card label,
  and the publisher's own promotion posts by a title/slug regex.

Report URL form: https://mei.edu/publication/<slug> (no "www.", no trailing
slash). Articles already held under another spelling of the URL are skipped.

Targets pycti==6.9.13. ASCII only.
"""

import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.freshness import is_fresh  # noqa: E402
from microservices.make_pdf import ContentUnavailable  # noqa: E402
from microservices.report_connector import (  # noqa: E402
    MIN_BODY_CHARS,
    Article,
    ReportConnector,
    report_id,
)

USER_AGENT = "opencti-connector-middle-east-institute/1.0"
MAX_LISTING_PAGES = 50          # hard stop; the freshness window normally ends the walk
HTTP_TIMEOUT = 60               # seconds per page
CHALLENGE_TITLES = ("just a moment", "attention required")

# Path segments that mark out-of-scope content (old and new site spellings).
SKIP_SEGMENTS = frozenset({
    "event", "events", "exhibition", "exhibitions", "podcast", "podcasts",
    "audio", "video", "videos", "gallery", "calendar", "person", "about",
    "staff", "donate", "careers", "contact", "press-room",
})
# Card labels that mark out-of-scope content.
SKIP_LABELS = frozenset({"podcast", "event", "video", "audio", "exhibition"})

# Parts removed from the article body before rendering.
STRIP_SELECTORS = [
    "script", "style", "iframe", "noscript", "form", "nav", "svg",
    ".feed", ".research-feature", ".social-anchor-group", ".image__loading",
    "a.standard-button",
]
# A body section that starts with this text is the publisher's closing notice.
BOILERPLATE_RE = re.compile(
    r"^\s*the middle east institute \(mei\) is an independent, non-?partisan", re.IGNORECASE)

# Default promotion rule: the publisher's own event, fundraising and hiring
# posts. Matched case-insensitively against the title and the URL slug with
# hyphens read as spaces. Override with MEI_PROMO_EXCLUDE; "off" = rule off.
DEFAULT_PROMO_EXCLUDE = (
    r"\bwebinar\b|\bsave the date\b|\bregister (now|today|here)\b|"
    r"\bannual (gala|banquet)\b|\bgiving tuesday\b|\bdonate (now|today|to mei)\b|"
    r"\bsupport mei\b|\binternships?\b|\bjob opening"
)

DATE_FORMATS = ("%B %d, %Y", "%b %d, %Y", "%B %Y")


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def squash(value):
    """
    Input:  a string, or a BeautifulSoup tag, or None.
    Process: take its text and collapse white space.
    Output: plain text ("" for None).
    """
    if value is None:
        return ""
    text = value if isinstance(value, str) else value.get_text(" ")
    return " ".join(text.split())


def canonical_url(href, base):
    """
    Input:  a link from a listing page and the URL it was found on.
    Process: make it absolute; keep the path only; drop "www." and the
             trailing slash.
    Output: "https://mei.edu/<path>", or "" for a link off the site.
    """
    parsed = urlparse(urljoin(base, href or ""))
    host = re.sub(r"^www\.", "", parsed.netloc.lower())
    path = parsed.path.rstrip("/")
    if host != re.sub(r"^www\.", "", urlparse(base).netloc.lower()) or not path:
        return ""
    return f"https://{host}{path}"


def url_variants(url):
    """
    Input:  a canonical article URL.
    Process: list the spellings another version of the connector could have
             stored: with and without "www." and the trailing slash.
    Output: list of URLs, the canonical one first.
    """
    rest = url.split("://", 1)[1]
    return [f"https://{www}{rest}{slash}" for www in ("", "www.") for slash in ("", "/")]


def in_scope(url, label=""):
    """
    Input:  a canonical URL and the card label ("Analysis", "Podcast", ...).
    Process: at least two path segments, no out-of-scope segment or label.
    Output: True when the link is an article to collect.
    """
    segments = [s for s in urlparse(url).path.lower().split("/") if s]
    return (len(segments) >= 2 and not SKIP_SEGMENTS.intersection(segments)
            and label.strip().lower() not in SKIP_LABELS)


def parse_date(raw):
    """
    Input:  an ISO 8601 or US-style date string, or None.
    Process: parse it; a date without a time zone is UTC.
    Output: ISO 8601 string, or None when missing or unparseable.
    """
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()
    except ValueError:
        pass
    for fmt in DATE_FORMATS:
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return None


def parse_listing(page_html, page_url):
    """
    Input:  listing page HTML and its URL.
    Process: read every article card: link, title, label, date, abstract;
             keep the in-scope ones, each URL once.
    Output: (list of item dicts, number of cards on the page).
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    items, seen = [], set()
    cards = soup.select("article.article-card")
    for card in cards:
        link = card.select_one("a.overlink[href]")
        if link is None:
            continue
        url = canonical_url(link["href"], page_url)
        if not url or url in seen or not in_scope(url, squash(card.select_one(".tag"))):
            continue
        seen.add(url)
        items.append({
            "url": url,
            "card_title": squash(card.select_one(".article-card__title")) or squash(link),
            "card_date": parse_date(squash(card.select_one(".meta-list__item--date"))),
            "abstract": squash(card.select_one(".article-card__abstract")),
        })
    return items, len(cards)


def json_ld_date(soup):
    """
    Input:  BeautifulSoup of an article page.
    Process: first JSON-LD node (plain, list or @graph) with datePublished.
    Output: the date string, or None.
    """
    for script in soup.find_all("script", type="application/ld+json"):
        try:
            data = json.loads(script.string or "")
        except (json.JSONDecodeError, TypeError):
            continue
        nodes = data if isinstance(data, list) else [data]
        for node in list(nodes):
            if isinstance(node, dict) and isinstance(node.get("@graph"), list):
                nodes = nodes + node["@graph"]
        for node in nodes:
            if isinstance(node, dict) and node.get("datePublished"):
                return node["datePublished"]
    return None


def parse_article(page_html):
    """
    Input:  article page HTML.
    Process: title, date, authors and topics from the page head; body = the
             blocks of <main> without feeds, buttons and the closing notice.
    Output: dict {title, published, author, topics, description, html, text}.
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    published = parse_date(json_ld_date(soup)) or parse_date(
        squash(soup.select_one(".post-hero .meta-list__item--date")))
    og = soup.find("meta", property="og:description")
    parts, texts = [], []
    main_el = soup.select_one("main")
    for block in (main_el.find_all(True, recursive=False) if main_el is not None else []):
        classes = block.get("class") or []
        if "feed" in classes or "research-feature" in classes or block.name in ("script", "style"):
            continue
        for selector in STRIP_SELECTORS:
            for el in block.select(selector):
                el.decompose()
        text = squash(block)
        if BOILERPLATE_RE.match(text) or not (text or block.find("img")):
            continue
        parts.append(str(block))
        texts.append(text)
    return {
        "title": squash(soup.select_one("h1")),
        "published": published,
        "author": ", ".join(squash(a) for a in soup.select(".post-hero__author__name")),
        "topics": [squash(a) for a in soup.select(".post-hero__topics a")],
        "description": squash((og.get("content") if og else "") or ""),
        "html": "\n".join(parts),
        "text": " ".join(t for t in texts if t),
    }


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class Blocked(Exception):
    """The site refused the request (403, 429 or a challenge page)."""


class MiddleEastInstituteConnector(ReportConnector):
    """Mirrors MEI research and commentary into Reports (source parts only)."""

    NAME = "Middle East Institute"
    AUTHOR_DESCRIPTION = ("Nonpartisan policy research institute focused on the "
                          "Middle East, based in Washington, D.C. Source "
                          "organization for ingested reports.")
    FILE_PREFIX = "mei"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on mei.edu"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the HTTP session.
        Output: None.
        """
        base = get_config_variable(
            "MEI_BASE_URL", ["middle_east_institute", "base_url"], config,
            default="https://mei.edu").rstrip("/")
        raw = get_config_variable(
            "MEI_LISTING_URLS", ["middle_east_institute", "listing_urls"], config,
            default="/research-commentary-publications/")
        self.listing_urls = [urljoin(base + "/", u.strip()) for u in raw.split(",") if u.strip()]
        promo = (get_config_variable(
            "MEI_PROMO_EXCLUDE", ["middle_east_institute", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE) or "").strip() or DEFAULT_PROMO_EXCLUDE
        try:
            self.promo_re = (re.compile(promo, re.IGNORECASE)
                             if promo.lower() != "off" else None)
        except re.error as exc:
            raise RuntimeError(f"MEI_PROMO_EXCLUDE is not a valid regex ({exc}): {promo!r}. "
                               "Refusing to start.")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.page_cache = {}        # article URL -> parsed page, for the URLs of the last poll
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # Fetch
    # ------------------------------------------------------------------ #

    def get_page(self, url):
        """
        Input:  a page URL.
        Process: one plain GET.
        Output: the response.
        Raises: Blocked on 403/429 or a challenge page; requests errors otherwise.
        """
        resp = self.session.get(url, timeout=HTTP_TIMEOUT)
        title = re.search(r"<title[^>]*>([^<]*)", resp.text[:20000], re.IGNORECASE)
        head = (title.group(1) if title else "").lower()
        if resp.status_code in (403, 429) or any(m in head for m in CHALLENGE_TITLES):
            raise Blocked(f"{url}: HTTP {resp.status_code}, site refused the request")
        resp.raise_for_status()
        return resp

    def walk_listing(self, listing_url, seen):
        """
        Input:  a listing URL and the set of URLs already found this poll.
        Process: read page 1, then ?pg=2, 3, ... (on the URL page 1 redirected
                 to) until a page has no new card in the window.
        Output: (items in or possibly in the window, cards read). An undated
                card is kept; its page may carry a date.
        Raises: Blocked, or a requests error on page 1.
        """
        kept, cards_total, base = [], 0, listing_url
        for page in range(1, MAX_LISTING_PAGES + 1):
            if page == 1:
                resp = self.get_page(listing_url)
                base = resp.url.split("?", 1)[0]
            else:
                time.sleep(self.request_delay)
                try:
                    resp = self.get_page(f"{base}?pg={page}")
                except requests.RequestException as exc:
                    self.log("warning", f"Listing page {page} of {base} failed ({exc}); "
                                        "using the items already read.")
                    break
            items, cards = parse_listing(resp.text, base)
            cards_total += cards
            new = [i for i in items if i["url"] not in seen]
            seen.update(i["url"] for i in new)
            kept.extend(i for i in new if i["card_date"] is None or is_fresh(i["card_date"])[0])
            if not any(i["card_date"] and is_fresh(i["card_date"])[0] for i in new):
                break
        return kept, cards_total

    def fetch_items(self):
        """
        Input:  none.
        Process: walk every listing, then load the article pages found there,
                 request_delay seconds apart (pages loaded on the last poll
                 are reused). A refusal by the site ends the fetch.
        Output: list of item dicts (with "page", or "error"), or None when no
                listing gave a single article card.
        """
        items, seen, cards = [], set(), 0
        blocked = ""
        for listing in self.listing_urls:
            try:
                found, count = self.walk_listing(listing, seen)
            except Blocked as exc:
                blocked = str(exc)
                self.log("error", f"Site refused the listing: {blocked}")
                break
            except requests.RequestException as exc:
                self.log("error", f"Listing {listing} failed: {exc}")
                continue
            if not count:
                self.log("error", f"Listing {listing} has no article cards (template changed?).")
            items.extend(found)
            cards += count
        if not cards:
            return None
        cache = {}
        for item in items:
            url = item["url"]
            if url in self.page_cache:
                item["page"] = cache[url] = self.page_cache[url]
                continue
            if blocked:
                item["error"] = "site refused an earlier request this poll"
                continue
            time.sleep(self.request_delay)
            try:
                item["page"] = cache[url] = parse_article(self.get_page(url).text)
            except Blocked as exc:
                blocked = item["error"] = str(exc)
                self.log("error", f"Site refused an article page: {blocked}")
            except requests.RequestException as exc:
                item["error"] = f"{type(exc).__name__}: {exc}"
                self.log("warning", f"Article page failed, retried next poll: {url} ({exc})")
        self.page_cache = cache
        self.last_stats = {"cards": cards, "loaded": len(cache)}
        return items

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: an item. Output: its canonical article URL."""
        return item.get("url") or ""

    def item_published(self, item):
        """Input: an item. Output: the page's published time, else the card date, else None."""
        return (item.get("page") or {}).get("published") or item.get("card_date")

    def is_promotion(self, item):
        """
        Input:  an item.
        Process: test the promotion regex on the title and on the URL slug
                 with hyphens read as spaces.
        Output: True for a publisher promotion post.
        """
        if self.promo_re is None:
            return False
        title = (item.get("page") or {}).get("title") or item.get("card_title") or ""
        slug = self.item_url(item).rsplit("/", 1)[-1].replace("-", " ")
        return bool(self.promo_re.search(title) or self.promo_re.search(slug))

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: page not loaded, promotion post, the kit's checks, an article
                 without any text; then, with OpenCTI connected, an article
                 already held under another spelling of its URL.
        Output: a reason string, or None when the item may be written.
        """
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        if self.is_promotion(item):
            return "publisher promotion"
        why = super().skip_reason(item)
        if why:
            return why
        page = item.get("page") or {}
        if not (page.get("text") or page.get("description") or item.get("abstract")):
            return "no article text"
        if self.helper is None:
            return None
        url = self.item_url(item)
        try:
            if self.helper.api.report.read(id=report_id(url)) is not None:
                return None                     # the kit counts it as already present
            ref = self.helper.api.external_reference.read(filters={
                "mode": "and", "filterGroups": [],
                "filters": [{"key": "url", "values": url_variants(url)}]})
        except Exception as exc:  # noqa: BLE001 - retried next poll, never duplicated
            return f"reference lookup failed ({exc})"
        return "already ingested by an earlier version" if ref else None

    def build_article(self, item):
        """
        Input:  an item with its parsed page.
        Process: description = authors, topics and the abstract; the body HTML
                 for the PDF and its text for the classifier.
        Output: Article.
        """
        page = item.get("page") or {}
        abstract = item.get("abstract") or page.get("description") or ""
        bits = []
        if page.get("author"):
            bits.append(f"By {page['author']}.")
        if page.get("topics"):
            bits.append(f"Topics: {', '.join(page['topics'])}.")
        if abstract:
            bits.append(abstract)
        return Article(
            url=item["url"],
            title=page.get("title") or item.get("card_title") or item["url"].rsplit("/", 1)[-1],
            published=self.item_published(item),
            summary=" ".join(bits),
            html=page.get("html") or "",
            text=page.get("text") or abstract,
            byline={"author": page["author"]} if page.get("author") else None,
        )

    def render(self, article):
        """
        Input:  an Article.
        Process: normally the kit's HTML render. A body under MIN_BODY_CHARS
                 is printed from the live page instead; if the renderer
                 refuses that page, the kit's summary fallback is used.
        Output: (PDF bytes, short).
        Raises: RendererUnavailable, ContentUnavailable.
        """
        if len(article.get("text") or "") < MIN_BODY_CHARS:
            self.RENDER_MODE = "url"
            try:
                return super().render(article)
            except ContentUnavailable as exc:
                self.log("warning", f"Live page render refused for {article['url']} ({exc}); "
                                    "using the summary.")
            finally:
                del self.RENDER_MODE            # back to the class value
        return super().render(article)

    def describe_cycle(self, items):
        """Input: the fetched items. Output: cards read and pages loaded, for the log."""
        return "listing cards: %s, article pages: %s" % (
            self.last_stats.get("cards", 0), self.last_stats.get("loaded", 0))


if __name__ == "__main__":
    try:
        sys.exit(MiddleEastInstituteConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
