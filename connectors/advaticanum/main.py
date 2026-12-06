"""
AdVaticanum OpenCTI connector.

External-import connector that ingests articles from https://advaticanum.com
(Catholic news and analysis covering the Vatican and the wider Church) as
OpenCTI Reports, one per article, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the "Latest" category listing, {base_url}/category/latest/page/{n}/
  (newest first, about 6 articles per page). The site has no API, RSS feed or
  sitemap. The listing is fetched with a plain HTTP client; each article card
  carries the link, title, excerpt, article text, author byline and the date
  (format "Sep. 8, 2026"), so the article page is never fetched here.
- Walk: from page 1 forward. It stops at the first page with no article
  inside the freshness window (everything after it is older still), at a page
  that is out of range (HTTP 404, a page that is not the "Latest" listing, or
  no article cards), or at MAX_LISTING_PAGES.
- Title: the card title with a trailing "- AdVaticanum" / "| AdVaticanum"
  removed; the URL slug when the card has no title.
- Published: the card date, parsed to midnight UTC. An undated or unparseable
  card is skipped by the freshness gate.
- Description: the card excerpt.
- Author: the publisher Organization; the article's byline is written in the
  External Reference description ("By X. Source article on advaticanum.com")
  and in the PDF byline.
- PDF: the shared pdf-renderer loads and prints the live article page
  (RENDER_MODE "url").

Targets pycti==6.9.13. ASCII only.
"""

import html
import os
import re
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup, Comment
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.freshness import is_fresh  # noqa: E402
from microservices.report_connector import Article, ReportConnector  # noqa: E402

# Browser-like User-Agent for listing requests and the renderer's page load
# (the origin is CDN-fronted).
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# Hard ceiling on listing pages per poll (the freshness stop normally ends the
# walk after a few pages).
MAX_LISTING_PAGES = 200

# Markers of a CDN bot-challenge page served instead of the listing.
CHALLENGE_MARKERS = ("just a moment", "attention required", "cf-browser-verification")

# The card date, e.g. "Sep. 8, 2026" or "September 8, 2026".
DATE_RE = re.compile(r"^[A-Z][a-z]+\.?\s+\d{1,2},?\s+\d{4}$")

# A trailing site name on a title ("Title - AdVaticanum", "Title | AdVaticanum").
TITLE_SUFFIX_RE = re.compile(r"\s*[-|]\s*advaticanum\s*$", re.IGNORECASE)

# Excerpt length when a card has no separate excerpt (first part of the text).
EXCERPT_FALLBACK_CHARS = 500

REFERENCE_DESCRIPTION = "Source article on advaticanum.com"


def _clean_text(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", html.unescape(no_tags)).strip()


def _clean_title(value):
    """
    Input:  a raw title (or None).
    Process: plain text, then drop a trailing site name.
    Output: the title ("" when empty).
    """
    return TITLE_SUFFIX_RE.sub("", _clean_text(value)).strip()


def _parse_date(date_text):
    """
    Input:  AdVaticanum date text, e.g. "Sep. 8, 2026" (or None).
    Process: drop the dots, try the short and long month formats.
    Output: ISO 8601 string at midnight UTC, or None when unparseable.
    """
    if not date_text:
        return None
    cleaned = date_text.replace(".", "").strip()
    for fmt in ("%b %d, %Y", "%B %d, %Y", "%b %d %Y", "%B %d %Y"):
        try:
            return datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return None


def _slug(url):
    """
    Input:  an article URL.
    Process: last path segment.
    Output: the slug ("article" when empty).
    """
    return url.rstrip("/").rsplit("/", 1)[-1] or "article"


def _card_excerpt_and_text(card):
    """
    Input:  one article card (BeautifulSoup element).
    Process: the card paragraph holds the excerpt, an HTML comment, then the
             article text. Split on the comment; with no comment the whole
             paragraph is the text and its start is the excerpt.
    Output: (excerpt, text), both plain text ("" when missing).
    """
    para = None
    for a in card.find_all("a", href=True):
        if "/article/" in a["href"] and a.find("p"):
            para = a.find("p")
            break
    if para is None:
        return "", ""
    before, after, seen_comment = [], [], False
    for node in para.contents:
        if isinstance(node, Comment):
            seen_comment = True
            continue
        part = node.get_text(" ") if hasattr(node, "get_text") else str(node)
        (after if seen_comment else before).append(part)
    first = _clean_text(" ".join(before))
    rest = _clean_text(" ".join(after))
    if seen_comment and rest:
        return first, rest
    return first[:EXCERPT_FALLBACK_CHARS], first


def parse_listing(page_html, base_url):
    """
    Input:  HTML of one "Latest" listing page and the site root.
    Process: find the article cards; per card read the article URL, title,
             excerpt, text, author byline and date text. Cards are
             de-duplicated by URL; URLs are absolute with a trailing slash.
    Output: (page title in lower case, list of item dicts with keys url,
             title, excerpt, text, author, date_text).
    """
    soup = BeautifulSoup(page_html, "html.parser")
    page_title = (soup.title.get_text() if soup.title else "").strip().lower()
    container = soup.find(attrs={"data-content-id": "category-content-list"})
    cards = container.find_all(recursive=False) if container else []
    items, seen = [], set()
    for card in cards:
        link = card.find("a", href=lambda h: h and "/article/" in h)
        if link is None:
            continue
        url = urljoin(base_url + "/", link["href"])
        if not url.endswith("/"):
            url += "/"
        if url in seen:
            continue
        seen.add(url)
        # Title: the card heading, else the image alt text, else the slug.
        heading = card.find(["h2", "h3"])
        title = _clean_title(heading.get_text(" ") if heading else "")
        if not title:
            img = card.find("img", alt=True)
            title = _clean_title(img["alt"]) if img else ""
        author_el = card.find("a", href=lambda h: h and "/author/" in h)
        # Date: the last short element whose whole text is a date (the
        # byline row follows the excerpt, so the last match is the card date).
        date_text = None
        for el in card.find_all(["p", "span", "time"]):
            candidate = el.get_text(" ", strip=True)
            if DATE_RE.match(candidate):
                date_text = candidate
        excerpt, text = _card_excerpt_and_text(card)
        items.append({
            "url": url,
            "title": title or _slug(url),
            "excerpt": excerpt,
            "text": text,
            "author": author_el.get_text(" ", strip=True) if author_el else "",
            "date_text": date_text,
        })
    return page_title, items


class AdVaticanumConnector(ReportConnector):
    """Mirrors AdVaticanum "Latest" articles into Reports (source parts only)."""

    NAME = "AdVaticanum"
    AUTHOR_DESCRIPTION = ("Catholic news and analysis site covering the Vatican and the "
                          "wider Church. Source organization for ingested reports.")
    FILE_PREFIX = "advaticanum"
    RENDER_MODE = "url"
    REFERENCE_DESCRIPTION = REFERENCE_DESCRIPTION
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "ADVATICANUM_BASE_URL", ["advaticanum", "base_url"], config,
            default="https://advaticanum.com").rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        })

    # ------------------------------------------------------------------ #
    # Listing
    # ------------------------------------------------------------------ #

    def listing_url(self, page_num):
        """Input: page number (1 = newest). Output: the "Latest" listing URL."""
        return f"{self.base_url}/category/latest/page/{page_num}/"

    def fetch_listing(self, page_num):
        """
        Input:  page number.
        Process: GET the listing page and parse it. HTTP 404 or a page that is
                 not the "Latest" listing means past the last page; a bot
                 challenge or any other error is a failure.
        Output: list of items ([] past the end), or None on failure.
        """
        url = self.listing_url(page_num)
        try:
            resp = self.session.get(url, timeout=60)
        except Exception as exc:  # noqa: BLE001 - reported to the caller
            self.log("error", f"Failed to fetch listing page {page_num} ({url}): {exc}")
            return None
        if resp.status_code == 404:
            return []
        # The server sends no charset; the pages are UTF-8.
        page_html = resp.content.decode("utf-8", errors="replace")
        head = page_html[:5000].lower()
        if any(marker in head for marker in CHALLENGE_MARKERS):
            self.log("warning", f"Bot challenge on listing page {page_num} (HTTP {resp.status_code}).")
            return None
        if resp.status_code != 200:
            self.log("error", f"Listing page {page_num} returned HTTP {resp.status_code}.")
            return None
        page_title, items = parse_listing(page_html, self.base_url)
        if "latest" not in page_title:
            # Out of range: the site answers with another page (e.g. the home page).
            return []
        return items

    def fetch_items(self):
        """
        Input:  none.
        Process: walk the listing from page 1 (newest), request_delay seconds
                 between pages. Stop after the first page with no fresh
                 article, at an out-of-range page, or at MAX_LISTING_PAGES.
                 URLs are de-duplicated across pages (the listing shifts when
                 new articles appear). A failure on page 1 fails the fetch; a
                 later failure keeps the pages already read.
        Output: list of item dicts (newest first), or None when page 1 failed.
        """
        items, seen = [], set()
        for page_num in range(1, MAX_LISTING_PAGES + 1):
            batch = self.fetch_listing(page_num)
            if batch is None:
                if page_num == 1:
                    return None
                self.log("warning", f"Listing page {page_num} failed; using the {len(items)} items already read.")
                break
            if not batch:
                break
            any_fresh = False
            for it in batch:
                if it["url"] in seen:
                    continue
                seen.add(it["url"])
                items.append(it)
                any_fresh = any_fresh or is_fresh(_parse_date(it["date_text"]))[0]
            if not any_fresh:
                break
            time.sleep(self.request_delay)
        return items

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: a listing item. Output: its article URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """Input: a listing item. Output: ISO 8601 date (midnight UTC), or None."""
        return _parse_date(item.get("date_text"))

    def build_article(self, item):
        """
        Input:  a listing item.
        Process: title, published date, excerpt and text from the card; the
                 byline goes to the PDF and the External Reference
                 description; the renderer loads the live page with the
                 browser User-Agent and generic article extraction.
        Output: Article.
        """
        url = item["url"]
        author = (item.get("author") or "").strip()
        article = Article(
            url=url,
            title=item.get("title") or _slug(url),
            published=_parse_date(item.get("date_text")),
            summary=item.get("excerpt") or "",
            text=item.get("text") or item.get("excerpt") or "",
            selectors="generic",
            headers={"User-Agent": BROWSER_UA},
            reference_description=(f"By {author}. {REFERENCE_DESCRIPTION}" if author
                                   else REFERENCE_DESCRIPTION),
        )
        if author:
            article["byline"] = {"author": author}
        return article

    def create_report(self, article, pdf_bytes):
        """
        Input:  an Article and its PDF.
        Process: set the External Reference description for this article
                 (it carries the byline), then let the kit write the Report.
        Output: the created Report.
        """
        self.REFERENCE_DESCRIPTION = article.get("reference_description") or REFERENCE_DESCRIPTION
        return super().create_report(article, pdf_bytes)

    def startup_check(self):
        """Input: none. Process: probe listing page 1 once (non-fatal). Output: None."""
        items = self.fetch_listing(1)
        if items is None:
            self.log("error", f"Listing {self.listing_url(1)} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Listing reachable at {self.listing_url(1)}: {len(items)} articles on page 1.")


if __name__ == "__main__":
    try:
        sys.exit(AdVaticanumConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
