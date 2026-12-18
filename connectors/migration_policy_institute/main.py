"""
Migration Policy Institute (MPI) OpenCTI connector.

External-import connector that ingests the research, commentary and press
releases of the Migration Policy Institute (https://www.migrationpolicy.org)
as OpenCTI Reports, one per article, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the public listings /research and /about/newsroom (MPI_LISTING_URLS).
  Each listing is walked newest first with ?page=0, 1, 2, ... until a page has
  no new article inside the freshness window (CONNECTOR_MAX_AGE_DAYS), or
  MAX_LISTING_PAGES is reached.
- Each listing card gives the article link and the date. Only articles inside
  the window are then loaded, one plain HTTP GET each, and a loaded page is
  not loaded again on later polls.
- Month-only dates. MPI dates its reports by month ("November 2026"). Such a
  report counts as inside the window until CONNECTOR_MAX_AGE_DAYS after the
  end of that month (the Report id check stops repeats); its Report is dated
  the first of the month.
- Article page: title (h1), authors, topics, and the body: the page-builder
  text and the footnotes, without share links, cards and contact blocks.
- No browser: the pages are served to a plain HTTP client. A 403/429 or a
  challenge page stops the fetch for that poll; nothing is worked around.
- PDF: the shared pdf-renderer renders the cleaned body HTML. When the body is
  thin, the renderer prints the live page instead.
- Podcasts, events and other non-articles are skipped by URL, and the
  publisher's own promotion posts by a title/slug regex.

Report URL form: https://www.migrationpolicy.org/<path> (no trailing slash),
the same form, and so the same Report ids, as earlier versions.

Targets pycti==6.9.13. ASCII only.
"""

import calendar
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
)

USER_AGENT = "opencti-connector-migration-policy-institute/1.0"
MAX_LISTING_PAGES = 10          # hard stop (site rate limit); the freshness window normally ends the walk
HTTP_TIMEOUT = 60               # seconds per page
CHALLENGE_TITLES = ("just a moment", "attention required")

# Path segments that mark out-of-scope content.
SKIP_SEGMENTS = frozenset({
    "podcast", "podcasts", "data-hub", "multimedia", "event", "events", "about",
    "staff", "person", "donate", "careers", "contact", "press-room",
})

# Article body, and the parts removed from it before rendering.
BODY_SELECTORS = [".c-node__contents", ".block-footnotes"]
STRIP_SELECTORS = [
    "script", "style", "iframe", "noscript", "form", "dialog", "button", "nav", "svg",
    ".c-call-to-action", ".c-media-contact", ".c-share", ".o-card-block",
]

# Default promotion rule: the publisher's own event, fundraising and hiring
# posts. Matched case-insensitively against the title and the URL slug with
# hyphens read as spaces. Override with MPI_PROMO_EXCLUDE; "off" = rule off.
DEFAULT_PROMO_EXCLUDE = (
    r"\bwebinar\b|\bsave the date\b|\bregister (now|today|here)\b|"
    r"\bannual (gala|banquet)\b|\bgiving tuesday\b|\bdonate (now|today|to mpi)\b|"
    r"\bsupport mpi\b|\binternships?\b|\bjob opening"
)

DATE_FORMATS = ("%B %d, %Y", "%b %d, %Y", "%m/%d/%Y")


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
    Process: make it absolute; drop the query, fragment and trailing slash.
    Output: the article URL, or "" for a link off the site.
    """
    parsed = urlparse(urljoin(base, href or ""))
    path = parsed.path.rstrip("/")
    if parsed.netloc.lower() != urlparse(base).netloc.lower() or not path:
        return ""
    return f"https://{parsed.netloc.lower()}{path}"


def in_scope(url):
    """
    Input:  a canonical URL.
    Process: at least two path segments, none of them out of scope.
    Output: True when the link is an article to collect.
    """
    segments = [s for s in urlparse(url).path.lower().split("/") if s]
    return len(segments) >= 2 and not SKIP_SEGMENTS.intersection(segments)


def parse_date(raw):
    """
    Input:  an ISO 8601, US-style or month-only ("November 2026") date, or None.
    Process: parse it as UTC. A month-only date may be any day of that month:
             its gate date is the last day, its published date the first.
    Output: (published, gate) ISO 8601 strings, or (None, None).
    """
    raw = " ".join((raw or "").split())
    if not raw:
        return None, None
    dt = None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        for fmt in DATE_FORMATS:
            try:
                dt = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
                break
            except ValueError:
                continue
    if dt is not None:
        return dt.isoformat(), dt.isoformat()
    try:
        first = datetime.strptime(raw, "%B %Y").replace(tzinfo=timezone.utc)
    except ValueError:
        return None, None
    last = first.replace(day=calendar.monthrange(first.year, first.month)[1])
    return first.isoformat(), last.isoformat()


def parse_listing(page_html, page_url):
    """
    Input:  listing page HTML and its URL.
    Process: read every listing card and featured card: link, title, date;
             keep the in-scope ones, each URL once.
    Output: (list of item dicts, number of cards on the page).
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    items, seen = [], set()
    scope = soup.select_one("main") or soup
    cards = scope.select("article.c-listing-card, article.c-card")
    for card in cards:
        link = card.select_one("a.c-listing-card__link[href], a.c-card__link[href]")
        if link is None:
            continue
        url = canonical_url(link["href"], page_url)
        if not url or url in seen or not in_scope(url):
            continue
        seen.add(url)
        when = card.find("time")
        published, gate = parse_date((when.get("datetime") or squash(when)) if when else None)
        items.append({"url": url, "card_title": squash(link),
                      "published": published, "gate": gate})
    return items, len(cards)


def parse_article(page_html):
    """
    Input:  article page HTML.
    Process: title, date, label, authors and topics from the page header;
             body = the page-builder text and the footnotes, cleaned.
    Output: dict {title, published, gate, label, author, topics, description,
            html, text}.
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    header = soup.select_one(".c-content-item-header__aside")
    when = header.find("time") if header else None
    published, gate = parse_date((when.get("datetime") or squash(when)) if when else None)
    og = (soup.find("meta", property="og:description")
          or soup.find("meta", attrs={"name": "description"}))
    parts, texts = [], []
    for block in soup.select(", ".join(BODY_SELECTORS)):
        for selector in STRIP_SELECTORS:
            for el in block.select(selector):
                el.decompose()
        text = squash(block)
        if text or block.find("img"):
            parts.append(str(block))
            texts.append(text)
    return {
        "title": squash(soup.select_one("h1")),
        "published": published,
        "gate": gate,
        "label": squash(soup.select_one(".c-content-item-header__content-label")),
        "author": ", ".join(squash(a) for a in soup.select(".c-content-item-header__author")),
        "topics": [squash(a) for a in soup.select('.c-content-item-header__aside a[href^="/topic/"]')],
        "description": squash((og.get("content") if og else "") or ""),
        "html": "\n".join(parts),
        "text": " ".join(t for t in texts if t),
    }


def sub_brand(url):
    """Input: an article URL. Output: the MPI sub-brand its path names, or ""."""
    first = urlparse(url).path.lower().strip("/").split("/")[0]
    return {"mpi-europe": "MPI Europe", "es": "MPI en Espanol"}.get(first, "")


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class Blocked(Exception):
    """The site refused the request (403, 429 or a challenge page)."""


class MigrationPolicyInstituteConnector(ReportConnector):
    """Mirrors MPI publications into Reports (source parts only)."""

    NAME = "Migration Policy Institute"
    AUTHOR_DESCRIPTION = ("Nonpartisan migration policy research institute based "
                          "in Washington, D.C. Source organization for ingested "
                          "reports. Sub-brands include MPI Europe and MPI en "
                          "Espanol.")
    FILE_PREFIX = "mpi"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on migrationpolicy.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the HTTP session.
        Output: None.
        """
        base = get_config_variable(
            "MPI_BASE_URL", ["migration_policy_institute", "base_url"], config,
            default="https://www.migrationpolicy.org").rstrip("/")
        raw = get_config_variable(
            "MPI_LISTING_URLS", ["migration_policy_institute", "listing_urls"], config,
            default="/research,/about/newsroom")
        self.listing_urls = [urljoin(base + "/", u.strip()) for u in raw.split(",") if u.strip()]
        promo = (get_config_variable(
            "MPI_PROMO_EXCLUDE", ["migration_policy_institute", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE) or "").strip() or DEFAULT_PROMO_EXCLUDE
        try:
            self.promo_re = (re.compile(promo, re.IGNORECASE)
                             if promo.lower() != "off" else None)
        except re.error as exc:
            raise RuntimeError(f"MPI_PROMO_EXCLUDE is not a valid regex ({exc}): {promo!r}. "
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
        Process: read page 0, then ?page=1, 2, ... (on the URL page 0
                 redirected to) until a page has no new card in the window.
        Output: (items in or possibly in the window, cards read). An undated
                card is kept; its page may carry a date.
        Raises: Blocked, or a requests error on page 0.
        """
        kept, cards_total, base = [], 0, listing_url
        for page in range(MAX_LISTING_PAGES):
            if page == 0:
                resp = self.get_page(listing_url)
                base = resp.url.split("?", 1)[0]
            else:
                time.sleep(self.request_delay)
                try:
                    resp = self.get_page(f"{base}?page={page}")
                except requests.RequestException as exc:
                    self.log("warning", f"Listing page {page} of {base} failed ({exc}); "
                                        "using the items already read.")
                    break
            items, cards = parse_listing(resp.text, base)
            cards_total += cards
            new = [i for i in items if i["url"] not in seen]
            seen.update(i["url"] for i in new)
            kept.extend(i for i in new if i["gate"] is None or is_fresh(i["gate"])[0])
            # New cards only: the featured cards repeat on every listing page.
            if not any(i["gate"] and is_fresh(i["gate"])[0] for i in new):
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
        """
        Input:  an item.
        Process: the card's gate date, else the page's. For a month-only date
                 this is the last day of the month (see parse_date), so it is
                 used for the freshness gate only, not as the Report date.
        Output: ISO 8601 string, or None when undated.
        """
        return item.get("gate") or (item.get("page") or {}).get("gate")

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
        Process: page not loaded, promotion post, the kit's checks, then an
                 article without any text.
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
        return None if page.get("text") or page.get("description") else "no article text"

    def build_article(self, item):
        """
        Input:  an item with its parsed page.
        Process: description = authors, sub-brand, type, topics and the page's
                 summary; the body HTML for the PDF and its text for the classifier.
        Output: Article.
        """
        page = item.get("page") or {}
        url, summary = item["url"], page.get("description") or ""
        bits = []
        if page.get("author"):
            bits.append(f"By {page['author']}.")
        if sub_brand(url):
            bits.append(f"Published by {sub_brand(url)}.")
        if page.get("label"):
            bits.append(f"Type: {page['label']}.")
        if page.get("topics"):
            bits.append(f"Topics: {', '.join(page['topics'])}.")
        if summary:
            bits.append(summary)
        return Article(
            url=url,
            title=page.get("title") or item.get("card_title") or url.rsplit("/", 1)[-1],
            published=item.get("published") or page.get("published"),
            summary=" ".join(bits),
            html=page.get("html") or "",
            text=page.get("text") or summary,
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
        sys.exit(MigrationPolicyInstituteConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
