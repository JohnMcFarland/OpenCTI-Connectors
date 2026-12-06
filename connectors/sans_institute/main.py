"""
SANS Institute Blog OpenCTI connector.

External-import connector that ingests blog posts from
https://www.sans.org/blog as OpenCTI Reports, one per article, each with a
PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the blog listing ({base_url}/blog, then {base_url}/blog?page=N),
  which the site serves newest first with a date on every card. Only links
  under /blog/ are kept; a URL listed twice is read once. The walk stops at
  the first page with no card inside the freshness window
  (CONNECTOR_MAX_AGE_DAYS), at a page with no cards, or after
  MAX_LISTING_PAGES pages. (The blog sitemap is not used: every entry carries
  the same lastmod, so it cannot tell new posts from old ones.)
- Per article inside the window: one plain HTTP GET of the article page.
  Metadata comes from the JSON-LD BlogPosting block (headline, description,
  datePublished, authors), with CSS selector and Open Graph fallbacks. The
  article body is the page's rich-text blocks joined in order, with
  navigation, scripts, share and related-post blocks removed; that HTML goes to the shared pdf-renderer
  and its text to the report-type classifier. Cards outside the window are
  never loaded.
- Description: "By <authors>. " followed by the page description.
- Course-update announcements (a course code such as SEC541 plus the word
  "update" in the title) are skipped as promotional.

Report ids are uuid5(NAMESPACE_URL, article URL) on the same URL form the
earlier version of this connector used (https://www.sans.org/blog/<slug>, no
trailing slash), so Reports it wrote are recognised as already present.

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
from microservices.report_connector import (  # noqa: E402
    MAX_DESCRIPTION_CHARS,
    Article,
    ReportConnector,
)

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

# Browser-like User-Agent for the listing and article requests.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# Safety stop for the listing walk (12 cards per page).
MAX_LISTING_PAGES = 20

# CSS selectors tried in order for the article body content.
CONTENT_SELECTORS = [
    ".c-rich-text.generic-content-block__rich-text",
    ".c-rich-text",
    "article .content",
    "article",
]

# Elements removed from the extracted content.
STRIP_SELECTORS = [
    "nav",
    "script",
    "style",
    "iframe",
    ".newsletter-signup",
    ".social-share",
    ".related-posts",
]

# Course-update announcements: a SANS course code (SEC541, FOR508, ...) and
# the word "update" in the same title.
COURSE_CODE_RE = re.compile(r"\b[A-Z]{2,4}\d{3}\b")
UPDATE_WORD_RE = re.compile(r"\bupdate\b", re.IGNORECASE)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _canonical_url(base_url, href):
    """
    Input:  the site root and a link (absolute or site-relative).
    Process: make it absolute; drop the query, fragment and trailing slash.
    Output: the canonical article URL, or "" when it is not under /blog/.
    """
    parsed = urlparse(urljoin(base_url + "/", href or ""))
    path = parsed.path.rstrip("/")
    if not path.startswith("/blog/"):
        return ""
    return f"{parsed.scheme}://{parsed.netloc}{path}"


def _parse_published_iso(date_str):
    """
    Input:  a date string (ISO 8601, "November 9, 2026", "9 Nov 2026", ...).
    Process: parse it as UTC; years before 2000 count as no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    if not date_str:
        return None
    date_str = date_str.strip()
    try:
        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        dt = None
    if dt is None:
        for fmt in ("%B %d, %Y", "%b %d, %Y", "%d %b %Y", "%d %B %Y", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(date_str, fmt).replace(tzinfo=timezone.utc)
                break
            except ValueError:
                continue
    if dt is None or dt.year < 2000:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def parse_listing(html_text, base_url):
    """
    Input:  one blog listing page (HTML) and the site root.
    Process: read every article card: link, title and calendar date.
    Output: list of {"url", "title", "date"} (date as ISO 8601 or None),
            in page order; links outside /blog/ are dropped.
    """
    soup = BeautifulSoup(html_text, "lxml")
    cards = []
    for a in soup.select("a.c-insight-card[href]"):
        url = _canonical_url(base_url, a.get("href"))
        if not url:
            continue
        title_el = a.select_one(".insight-card__title")
        date = None
        # The date is the detail-list entry with the calendar icon.
        for li in a.select("li.detail-list__list-item"):
            use = li.select_one("use")
            if use is not None and "calendar" in (use.get("href") or use.get("xlink:href") or ""):
                date = _parse_published_iso(li.get_text(" ", strip=True))
                break
        cards.append({"url": url, "title": title_el.get_text(" ", strip=True) if title_el else "",
                      "date": date})
    return cards


def extract_metadata(soup):
    """
    Input:  a parsed article page.
    Process: JSON-LD BlogPosting first (headline, description, datePublished,
             authors), then CSS selectors, then Open Graph / meta tags, then
             the <title> element.
    Output: (title, description, published string, list of author names).
    """
    title = description = published = None
    authors = []

    for script in soup.select('script[type="application/ld+json"]'):
        try:
            data = json.loads(script.string or "")
        except (json.JSONDecodeError, TypeError):
            continue
        # Top-level object, list, or @graph wrapper.
        if isinstance(data, list):
            nodes = data
        elif isinstance(data, dict):
            nodes = data.get("@graph") or [data]
        else:
            nodes = []
        for node in nodes:
            if not isinstance(node, dict):
                continue
            node_type = node.get("@type", "")
            is_post = ("BlogPosting" in node_type) if isinstance(node_type, list) else node_type == "BlogPosting"
            if not is_post:
                continue
            title = title or node.get("headline")
            description = description or node.get("description")
            published = published or node.get("datePublished")
            author_data = node.get("author", [])
            if isinstance(author_data, dict):
                author_data = [author_data]
            for a in author_data or []:
                name = (a.get("name") or "").strip() if isinstance(a, dict) else ""
                if name and name not in authors:
                    authors.append(name)

    # CSS selector fallbacks.
    if not title:
        el = soup.select_one(".blog-hero__title")
        if el:
            title = el.get_text(strip=True)
    if not published:
        el = soup.select_one(".blog-hero__date")
        if el:
            published = el.get_text(strip=True)
    if not authors:
        el = soup.select_one(".blog-hero__authors-name")
        if el and el.get_text(strip=True):
            authors.append(el.get_text(strip=True))

    # Open Graph / meta fallbacks.
    if not title:
        el = soup.select_one('meta[property="og:title"]')
        if el:
            title = el.get("content", "")
    if not description:
        el = soup.select_one('meta[property="og:description"]') or soup.select_one('meta[name="description"]')
        if el:
            description = el.get("content", "")

    # Last resort for the title.
    if not title and soup.title and soup.title.string:
        title = soup.title.string.strip()

    return title, description, published, authors


def extract_content(soup):
    """
    Input:  a parsed article page.
    Process: the article body is split over several rich-text blocks, so
             every block of the first selector is joined in page order (a
             block nested in another is not repeated); otherwise the first
             fallback container. Navigation, scripts, styles, frames,
             newsletter, share and related-post blocks are removed.
    Output: the cleaned content element, or None when no container matched.
    """
    content = None
    blocks = soup.select(CONTENT_SELECTORS[0])
    if blocks:
        content = soup.new_tag("div")
        ids = {id(b) for b in blocks}
        for block in blocks:
            if not any(id(parent) in ids for parent in block.parents):
                content.append(block.extract())
    else:
        for selector in CONTENT_SELECTORS[1:]:
            content = soup.select_one(selector)
            if content:
                break
    if not content:
        return None
    for sel in STRIP_SELECTORS:
        for el in content.select(sel):
            el.decompose()
    return content


def build_description(description, authors):
    """
    Input:  the page description and the author names.
    Process: "By A, B. " in front of the description when authors are known.
    Output: description string (at most MAX_DESCRIPTION_CHARS).
    """
    description = (description or "").strip()
    if authors:
        prefix = f"By {', '.join(authors)}. "
        description = prefix + description if description else prefix.rstrip()
    return description[:MAX_DESCRIPTION_CHARS]


def is_promo(title):
    """
    Input:  an article title.
    Process: a course code (e.g. SEC541, FOR508) together with "update".
    Output: True for a course-update announcement.
    """
    return bool(title and COURSE_CODE_RE.search(title) and UPDATE_WORD_RE.search(title))


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class SansInstituteConnector(ReportConnector):
    """Mirrors SANS blog posts into Reports (source parts only)."""

    NAME = "SANS Institute"
    AUTHOR_DESCRIPTION = ("SANS Institute. Information security training, certification, "
                          "and research organization. Source for ingested reports.")
    FILE_PREFIX = "sans"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on sans.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "SANS_INSTITUTE_BASE_URL", ["sans_institute", "base_url"], config,
            default="https://www.sans.org").rstrip("/")
        self.listing_url = f"{self.base_url}/blog"
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "text/html, application/xhtml+xml, application/xml;q=0.9, */*;q=0.8",
        })
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # Source reads
    # ------------------------------------------------------------------ #

    def listing_page_url(self, page):
        """Input: page number (1-based). Output: the listing URL for that page."""
        return self.listing_url if page == 1 else f"{self.listing_url}?page={page - 1}"

    def walk_listing(self):
        """
        Input:  none.
        Process: read listing pages newest first, request_delay apart, until a
                 page has no card inside the freshness window, a page has no
                 cards, or MAX_LISTING_PAGES. Duplicate URLs are dropped.
        Output: list of cards, or None when the first page could not be read.
        """
        cards, seen = [], set()
        for page in range(1, MAX_LISTING_PAGES + 1):
            if page > 1:
                time.sleep(self.request_delay)
            url = self.listing_page_url(page)
            try:
                resp = self.session.get(url, timeout=60)
                resp.raise_for_status()
            except Exception as exc:  # noqa: BLE001 - a first-page failure fails the fetch
                self.log("error" if page == 1 else "warning", f"Failed to fetch listing {url}: {exc}")
                return None if page == 1 else cards
            page_cards = parse_listing(resp.text, self.base_url)
            if not page_cards:
                break
            for card in page_cards:
                if card["url"] not in seen:
                    seen.add(card["url"])
                    cards.append(card)
            # Newest first: a page with nothing in the window ends the walk.
            if not any(is_fresh(c["date"])[0] for c in page_cards):
                break
        return cards

    def fetch_article(self, url):
        """
        Input:  an article URL.
        Process: GET the page; extract metadata and the cleaned body.
        Output: (meta dict, None) or (None, error string). meta holds title,
                description, published, authors, html, text.
        """
        try:
            resp = self.session.get(url, timeout=60)
        except Exception as exc:  # noqa: BLE001 - item is skipped, retried next poll
            return None, f"{type(exc).__name__}: {exc}"
        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code}"
        soup = BeautifulSoup(resp.text, "lxml")
        title, description, published, authors = extract_metadata(soup)
        content = extract_content(soup)
        if content is None:
            return None, "no article content container found"
        return {
            "title": title,
            "description": description or "",
            "published": _parse_published_iso(published),
            "authors": authors,
            "html": str(content),
            "text": " ".join(content.get_text(" ", strip=True).split()),
        }, None

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def fetch_items(self):
        """
        Input:  none.
        Process: walk the listing; load each article whose card date is in
                 the window (course-update promotions are not loaded),
                 request_delay seconds apart.
        Output: list of {url, card, meta, error}, or None when the listing
                could not be read.
        """
        cards = self.walk_listing()
        if cards is None:
            return None
        items, loaded = [], 0
        for card in cards:
            item = {"url": card["url"], "card": card, "meta": None, "error": None}
            if is_fresh(card["date"])[0] and not is_promo(card["title"]):
                time.sleep(self.request_delay)
                item["meta"], item["error"] = self.fetch_article(card["url"])
                loaded += 1
            items.append(item)
        self.last_stats = {"cards": len(cards), "loaded": loaded}
        return items

    def item_url(self, item):
        """Input: an item. Output: its canonical article URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """
        Input:  an item.
        Process: the page datePublished when the page was loaded, else the
                 listing card date.
        Output: ISO 8601 string, or None.
        """
        meta = item.get("meta") or {}
        return meta.get("published") or (item.get("card") or {}).get("date")

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: course-update promotion, then a failed page load, then the
                 kit's checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        title = (item.get("meta") or {}).get("title") or (item.get("card") or {}).get("title")
        if is_promo(title):
            return "course-update promotion"
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  an item with its page metadata.
        Process: title (page, then card, then URL), "By ..." description,
                 cleaned body HTML and its text, author byline.
        Output: Article.
        """
        meta = item.get("meta") or {}
        card = item.get("card") or {}
        url = item["url"]
        authors = meta.get("authors") or []
        return Article(
            url=url,
            title=(meta.get("title") or card.get("title") or url).strip(),
            published=self.item_published(item),
            summary=build_description(meta.get("description"), authors),
            html=meta.get("html") or "",
            text=meta.get("text") or "",
            byline={"author": ", ".join(authors)} if authors else None,
        )

    def describe_cycle(self, items):
        """Input: the items. Output: listing cards read and pages loaded, for the log."""
        return (f"{self.last_stats.get('cards', len(items))} listing cards, "
                f"{self.last_stats.get('loaded', 0)} article pages loaded")

    def startup_check(self):
        """Input: none. Process: probe the first listing page (non-fatal). Output: None."""
        try:
            resp = self.session.get(self.listing_url, timeout=60)
            resp.raise_for_status()
            n = len(parse_listing(resp.text, self.base_url))
            self.log("info", f"Listing reachable at {self.listing_url}: {n} cards on page 1.")
        except Exception as exc:  # noqa: BLE001
            self.log("error", f"Listing {self.listing_url} unreachable at startup ({exc}); retrying next cycle.")


if __name__ == "__main__":
    try:
        sys.exit(SansInstituteConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
