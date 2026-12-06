"""
Mediendienst Integration OpenCTI connector.

External-import connector that ingests the German-language news stream of
https://mediendienst-integration.de (articles, research pieces and fact-sheet
updates on migration, including crime statistics) as OpenCTI Reports, one per
news item, each with a PDF of the page attached. Titles and bodies are German.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the news listing ({base_url}/news/, a TYPO3 news list). The site
  has no RSS feed and no sitemap. Each listing card gives the link, the
  headline, the kicker, the section tag (for example "Zahlen & Studien",
  "Recherche", "Expertise", "Veranstaltung") and the publication time. The
  walk follows the listing's own next-page link only while every card on the
  page is inside the freshness window (CONNECTOR_MAX_AGE_DAYS).
- Two kinds of card: a news article (/news/<slug>/) and a fact-sheet update,
  which links to an evergreen fact-sheet page (for example
  /kriminalitaet/menschenhandel/...), often with a text fragment pointing at
  the new passage. The fragment is dropped; the Report URL is the page URL.
  The Report keeps the card's headline and date, and the PDF holds the whole
  fact sheet. A later update to a fact sheet that already has a Report is
  counted as already present (same URL, same Report id).
- Per item: one plain HTTP GET of the page for og:description (the summary)
  and the body (the .news-text-wrap container; side boxes are outside it).
- Skipped: the publisher's events, podcasts, newsletter and donation items,
  by a regex over the section tag, title and slug
  (MEDIENDIENST_INTEGRATION_PROMO_EXCLUDE).

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
import os
import re
import sys
import time
from urllib.parse import urldefrag, urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.freshness import is_fresh  # noqa: E402
from microservices.report_connector import MAX_DESCRIPTION_CHARS, Article, ReportConnector  # noqa: E402

# Browser User-Agent for the listing and page requests.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# Hard stop for the listing walk (the freshness window normally ends it on page 1).
MAX_LISTING_PAGES = 10

# Body containers, most specific first; the first match is the PDF body.
CONTENT_SELECTORS = ["#main.news-text-wrap", ".news-text-wrap", "main .split-layout-container", "main"]

# Blocks removed from the body before rendering (side boxes, related items, embeds).
STRIP_SELECTORS = ["aside", ".news-related-wrap", ".news-related", "script", "style", "iframe"]

# Default promotion rule, matched case-insensitively against the section tag,
# the title and the URL slug with hyphens read as spaces. "^veranstaltung$"
# only matches the events tag itself. "off" turns the rule off.
DEFAULT_PROMO_EXCLUDE = r"^veranstaltung$|podcast|newsletter|spende|stellenangebot|stellenausschreibung"


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def _text(node):
    """
    Input:  a BeautifulSoup node (or None).
    Process: its text with whitespace collapsed.
    Output: plain text ("" for None).
    """
    return " ".join(node.get_text(" ").split()) if node is not None else ""


def _slug(url):
    """
    Input:  a page URL.
    Process: last non-empty path segment.
    Output: the slug, or "" for a bare host URL.
    """
    path = urlparse(url or "").path.strip("/")
    return path.split("/")[-1] if path else ""


def parse_listing(page_html, base_url):
    """
    Input:  news listing HTML and the site root URL.
    Process: read each card (div.article): the headline link (made absolute,
             fragment dropped), headline, kicker, section tag and the
             <time datetime> value.
    Output: list of card dicts {url, title, kicker, tag, published, kind} in
            page order; kind is "news" for /news/ pages, else "factsheet".
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    cards = []
    for card in soup.select("div.article"):
        link = card.select_one(".header a[href]") or card.select_one("a[itemprop=url][href]")
        if link is None:
            continue
        url = urldefrag(urljoin(base_url + "/", link["href"].strip()))[0]
        if urlparse(url).netloc != urlparse(base_url).netloc:
            continue
        stamp = card.find("time")
        tag = card.select_one(".news-list-tag")
        cards.append({
            "url": url,
            "title": _text(card.select_one("[itemprop=headline]") or link),
            "kicker": _text(card.select_one(".news-list-short")),
            "tag": _text(tag),
            "published": ((stamp.get("datetime") or "").strip() or None) if stamp else None,
            "kind": "news" if urlparse(url).path.startswith("/news/") else "factsheet",
        })
    return cards


def page_number_link(page_html, base_url, page):
    """
    Input:  news listing HTML, the site root URL and a page number.
    Process: find the pager link to that page (tx_news currentPage=N; the
             link carries the cHash the site requires).
    Output: absolute URL, or None.
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    for a_tag in soup.select("a[href*='currentPage']"):
        if re.search(r"currentPage(%5D|])=" + str(page) + r"(&|$)", a_tag["href"]):
            return urljoin(base_url + "/", a_tag["href"])
    return None


def parse_page(page_html):
    """
    Input:  article or fact-sheet page HTML.
    Process: og:description (else meta description) as the summary; the
             first CONTENT_SELECTORS container with STRIP_SELECTORS removed as
             the body.
    Output: dict {description, html, text}; html and text are "" when no
            container matches.
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    meta = soup.find("meta", property="og:description") or soup.find("meta", attrs={"name": "description"})
    description = " ".join(html_mod.unescape(meta.get("content") or "").split()) if meta else ""
    content = None
    for selector in CONTENT_SELECTORS:
        content = soup.select_one(selector)
        if content is not None:
            break
    if content is not None:
        for selector in STRIP_SELECTORS:
            for block in content.select(selector):
                block.decompose()
    return {
        "description": description[:MAX_DESCRIPTION_CHARS],
        "html": str(content) if content is not None else "",
        "text": _text(content),
    }


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class MediendienstIntegrationConnector(ReportConnector):
    """Mirrors the Mediendienst Integration news stream into Reports (source parts only)."""

    NAME = "Mediendienst Integration"
    AUTHOR_DESCRIPTION = ("German information service for journalists on migration, integration "
                          "and asylum (Berlin), publishing fact sheets and statistics, including "
                          "crime statistics; supportive of integration. German-language source. "
                          "Source organization for ingested reports.")
    FILE_PREFIX = "mediendienst"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source page on mediendienst-integration.de"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "MEDIENDIENST_INTEGRATION_BASE_URL", ["mediendienst_integration", "base_url"], config,
            default="https://mediendienst-integration.de").rstrip("/")
        self.listing_url = get_config_variable(
            "MEDIENDIENST_INTEGRATION_LISTING_URL", ["mediendienst_integration", "listing_url"], config,
            default="") or f"{self.base_url}/news/"
        raw = (get_config_variable(
            "MEDIENDIENST_INTEGRATION_PROMO_EXCLUDE", ["mediendienst_integration", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE) or "").strip()
        if raw.lower() == "off":
            raw = ""
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw else None
        except re.error as exc:
            raise RuntimeError(f"MEDIENDIENST_INTEGRATION_PROMO_EXCLUDE is not a valid regex ({exc}): "
                               f"{raw!r}. Refusing to start.")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept-Language": "de-DE,de;q=0.9,en;q=0.5"})
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # Listing walk and pages
    # ------------------------------------------------------------------ #

    def is_promotion(self, card):
        """
        Input:  a listing card.
        Process: test the promotion regex against the section tag, the title
                 and the URL slug with hyphens read as spaces.
        Output: True for an event, podcast, newsletter or donation item.
        """
        if self.promo_re is None:
            return False
        slug = _slug(card.get("url")).replace("-", " ")
        return any(self.promo_re.search(v or "") for v in (card.get("tag"), card.get("title"), slug))

    def load_page(self, card):
        """
        Input:  a listing card.
        Process: GET the linked page and parse it.
        Output: the card with "page" (parsed dict) and "error" (None or the reason).
        """
        try:
            resp = self.session.get(card["url"], timeout=60)
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001 - the item is skipped this poll
            return dict(card, page=None, error=f"{type(exc).__name__}: {exc}")
        return dict(card, page=parse_page(resp.text), error=None)

    def fetch_items(self):
        """
        Input:  none.
        Process: read listing page 1, then the next page while every card on
                 the current page is fresh (up to MAX_LISTING_PAGES), using the
                 pager's link to the next page number. Each
                 fresh card that is not a promotion and whose URL was not
                 already taken (a fact sheet updated twice in the window keeps
                 its newest card) has its page loaded, request_delay apart.
                 Stale and promotion cards are returned without a page load.
        Output: list of card dicts, or None when listing page 1 failed.
        """
        items, seen, pages, loaded = [], set(), 0, 0
        url, page = self.listing_url, 1
        while url and page <= MAX_LISTING_PAGES:
            if page > 1:
                time.sleep(self.request_delay)
            try:
                resp = self.session.get(url, timeout=60)
                resp.raise_for_status()
            except Exception as exc:  # noqa: BLE001
                if page == 1:
                    self.log("error", f"Failed to fetch listing {url}: {exc}")
                    return None
                self.log("warning", f"Listing page {page} failed ({exc}); using the items already read.")
                break
            pages += 1
            cards = parse_listing(resp.text, self.base_url)
            if not cards:
                if page == 1:
                    self.log("warning", "Listing page 1 has no cards (listing template changed?).")
                break
            all_fresh = True
            for card in cards:
                if card["url"] in seen:
                    continue
                seen.add(card["url"])
                fresh = is_fresh(card["published"])[0]
                all_fresh = all_fresh and fresh
                if not fresh or self.is_promotion(card):
                    items.append(dict(card, page=None, error=None))
                    continue
                if loaded:
                    time.sleep(self.request_delay)
                loaded += 1
                items.append(self.load_page(card))
            if not all_fresh:
                break
            page += 1
            url = page_number_link(resp.text, self.base_url, page)
        self.last_stats = {"pages": pages, "cards": len(items), "loaded": loaded}
        return items

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: a card. Output: its page URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """Input: a card. Output: the card's datetime string, or None."""
        return item.get("published")

    def skip_reason(self, item):
        """
        Input:  a card (with its page when loaded).
        Process: no title, a publisher promotion, then the kit's checks (no
                 URL, freshness), then a failed page load or a page without a
                 body container.
        Output: a reason string, or None when the item may be written.
        """
        if not item.get("title"):
            return "no title"
        if self.is_promotion(item):
            return "publisher promotion"
        why = super().skip_reason(item)
        if why:
            return why
        if item.get("error"):
            return f"page unavailable ({item['error']})"
        if not (item.get("page") or {}).get("html"):
            return "no content container"
        return None

    def build_article(self, item):
        """
        Input:  a card with its parsed page.
        Process: the card headline as the title (the kicker is prefixed to
                 the summary), og:description as the summary, the body HTML
                 for the PDF and its text for the classifier.
        Output: Article.
        """
        page = item.get("page") or {}
        description = page.get("description") or ""
        kicker = item.get("kicker") or ""
        summary = f"{kicker}: {description}" if kicker and description else (description or kicker)
        return Article(
            url=item["url"],
            title=item.get("title") or _slug(item["url"]),
            published=item.get("published"),
            summary=summary[:MAX_DESCRIPTION_CHARS],
            html=page.get("html") or "",
            text=page.get("text") or description,
        )

    def describe_cycle(self, items):
        """Input: the fetched cards. Output: listing pages, cards and pages loaded, plus kinds, for the log."""
        kinds = {}
        for item in items:
            kinds[item.get("kind")] = kinds.get(item.get("kind"), 0) + 1
        return "listing pages: %s, cards: %s, pages loaded: %s, kinds: %s" % (
            self.last_stats.get("pages", 0), self.last_stats.get("cards", 0),
            self.last_stats.get("loaded", 0), dict(sorted(kinds.items(), key=lambda kv: str(kv[0]))))

    def startup_check(self):
        """Input: none. Process: probe the listing once (non-fatal). Output: None."""
        try:
            resp = self.session.get(self.listing_url, timeout=30)
        except Exception as exc:  # noqa: BLE001 - informational only
            self.log("error", f"Listing {self.listing_url} unreachable at startup ({exc}); retrying next cycle.")
            return
        if resp.status_code != 200:
            self.log("error", f"Listing {self.listing_url} returned HTTP {resp.status_code} at startup; "
                              "retrying next cycle.")
        else:
            self.log("info", f"Listing reachable: {self.listing_url} "
                             f"({len(parse_listing(resp.text, self.base_url))} cards on page 1)")


if __name__ == "__main__":
    try:
        sys.exit(MediendienstIntegrationConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
