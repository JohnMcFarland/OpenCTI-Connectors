"""
City Journal (Manhattan Institute) OpenCTI connector.

External-import connector that ingests City Journal immigration, crime and
public-safety articles from https://www.city-journal.org as OpenCTI Reports,
one per article, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Discovery: the site RSS feed ({base_url}/rss.xml). It carries title,
  summary, pubDate, author and the article's topic categories, but not the
  body. The WordPress REST API is not public on this site.
- Scope: an item is kept when one of its categories, or its title, matches
  CITY_JOURNAL_SCOPE_REGEX (default: immigration, public safety, crime,
  policing and related terms). "off" keeps every article.
- Promotion: the daily newsletter digest, podcasts, videos and similar
  publisher notices are skipped by a regex over title, URL path and
  categories (CITY_JOURNAL_PROMO_EXCLUDE).
- Per kept article that is fresh and not a promotion: one plain HTTP GET of
  the article page. The body is the #article-content container with the
  in-article newsletter sign-up block, forms, scripts and the author bio
  removed.

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
import os
import re
import sys
import time
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse, urlunparse

import feedparser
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

# Identifying User-Agent for feed and page requests (override: CITY_JOURNAL_USER_AGENT).
DEFAULT_USER_AGENT = "OpenCTI-Connector/1.0 (article import; +https://github.com/OpenCTI-Platform/connectors)"

# Topic scope over categories and title.
DEFAULT_SCOPE_REGEX = (
    r"immigra|migrant|migration|asylum|refugee|deport|\bborder\b|sanctuary|"
    r"public safety|\bcrimes?\b|criminal|polic(e|ing)|prosecut|homicide|murder|"
    r"\bgangs?\b|cartel|terror|prison|incarcerat|drugs?\b|fentanyl|disorder"
)

# Publisher self-promotion over title, URL path and categories.
DEFAULT_PROMO_EXCLUDE = (
    r"daily newsletter|/multimedia|\bpodcasts?\b|\bvideo\b|\bwebinar\b|"
    r"\bsubscribe\b|\bdonate\b|\bgala\b|\binternships?\b|\bnow hiring\b"
)

# Body container and the parts removed from it.
CONTENT_SELECTORS = ["#article-content", "div.m_gutenberg", "article"]
STRIP_SELECTORS = [
    "script", "style", "noscript", "form", "iframe", "button", "svg",
    ".wp-block-spacer", ".u_sticky-content", ".m_article-byline", ".sharedaddy",
    "[class*=signup]", "[class*=newsletter]",
]


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def _plain_text(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: replace tags with spaces, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return " ".join(html_mod.unescape(no_tags).split())


def _canonical_url(url):
    """
    Input:  an article link (or None).
    Process: drop the query string and fragment.
    Output: canonical URL string ("" when empty).
    """
    if not url:
        return ""
    parts = urlparse(url.strip())
    return urlunparse((parts.scheme, parts.netloc, parts.path, "", "", ""))


def _published_iso(raw):
    """
    Input:  an RSS pubDate string (RFC 822) or None.
    Process: parse it.
    Output: ISO 8601 string, or None when missing or unparseable.
    """
    if not raw:
        return None
    try:
        dt = parsedate_to_datetime(raw)
    except (TypeError, ValueError, IndexError):
        return None
    return dt.isoformat() if dt else None


def _compile(raw, setting):
    """
    Input:  a regex setting value and the setting name (for the error).
    Process: "off" or empty turns the rule off; otherwise compile it
             case-insensitively (fail-closed on a bad pattern).
    Output: compiled regex, or None when the rule is off.
    Raises: RuntimeError on an invalid regex.
    """
    raw = (raw or "").strip()
    if not raw or raw.lower() == "off":
        return None
    try:
        return re.compile(raw, re.IGNORECASE)
    except re.error as exc:
        raise RuntimeError(f"{setting} is not a valid regex ({exc}): {raw!r}. Refusing to start.")


def parse_feed(content):
    """
    Input:  raw feed bytes.
    Process: parse with feedparser; per entry keep the canonical link, title,
             summary text, pubDate, author and category terms.
    Output: list of item dicts {url, title, summary, published, author, categories}.
    """
    items = []
    for entry in feedparser.parse(content).entries:
        items.append({
            "url": _canonical_url(entry.get("link")),
            "title": (entry.get("title") or "").strip(),
            "summary": _plain_text(entry.get("summary") or ""),
            "published": _published_iso(entry.get("published") or entry.get("updated")),
            "author": (entry.get("author") or "").strip(),
            "categories": [(t.get("term") or "").strip() for t in entry.get("tags") or []
                           if (t.get("term") or "").strip()],
        })
    return items


def in_scope(item, scope_re):
    """
    Input:  an item dict and the scope regex (None = everything in scope).
    Process: search each category term and the title.
    Output: True when the item is in scope.
    """
    if scope_re is None:
        return True
    return any(scope_re.search(t) for t in [item.get("title") or ""] + list(item.get("categories") or []))


def is_promotion(item, promo_re):
    """
    Input:  an item dict and the promotion regex (None = rule off).
    Process: search the title, the URL path and each category term.
    Output: True when the item is a publisher promotion.
    """
    if promo_re is None:
        return False
    fields = [item.get("title") or "", urlparse(item.get("url") or "").path]
    fields += list(item.get("categories") or [])
    return any(promo_re.search(f) for f in fields)


def extract_body(page_html):
    """
    Input:  an article page's HTML.
    Process: take the first content container that holds text and remove the
             sign-up blocks, forms, scripts and author bio from it.
    Output: (body HTML, plain text); ("", "") when no container matches.
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    for selector in CONTENT_SELECTORS:
        node = soup.select_one(selector)
        if node is None:
            continue
        for strip in STRIP_SELECTORS:
            for el in node.select(strip):
                el.decompose()
        text = " ".join(node.get_text(" ", strip=True).split())
        if text:
            return node.decode_contents().strip(), text
    return "", ""


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class CityJournalConnector(ReportConnector):
    """
    Input:  config.yml and environment settings.
    Process: mirrors City Journal articles in scope into Reports (source parts only).
    Output: a kit connector.
    """

    NAME = "City Journal"
    AUTHOR_DESCRIPTION = ("Urban-policy magazine published by the Manhattan Institute for "
                          "Policy Research. Source organization for ingested reports.")
    FILE_PREFIX = "city-journal"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on city-journal.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad regex);
                 prepare the HTTP session and the per-cycle counters.
        Output: None.
        """
        self.base_url = get_config_variable(
            "CITY_JOURNAL_BASE_URL", ["city_journal", "base_url"], config,
            default="https://www.city-journal.org").rstrip("/")
        self.feed_url = get_config_variable(
            "CITY_JOURNAL_FEED_URL", ["city_journal", "feed_url"], config,
            default="") or f"{self.base_url}/rss.xml"
        self.scope_re = _compile(get_config_variable(
            "CITY_JOURNAL_SCOPE_REGEX", ["city_journal", "scope_regex"], config,
            default=DEFAULT_SCOPE_REGEX), "CITY_JOURNAL_SCOPE_REGEX")
        self.promo_re = _compile(get_config_variable(
            "CITY_JOURNAL_PROMO_EXCLUDE", ["city_journal", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE), "CITY_JOURNAL_PROMO_EXCLUDE")
        user_agent = get_config_variable(
            "CITY_JOURNAL_USER_AGENT", ["city_journal", "user_agent"], config,
            default=DEFAULT_USER_AGENT) or DEFAULT_USER_AGENT
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self.last_stats = {}

    def fetch_feed(self):
        """
        Input:  none.
        Process: GET the feed; a network error, a non-200 status or a
                 non-feed body is a failure.
        Output: list of item dicts, or None on failure.
        """
        try:
            resp = self.session.get(self.feed_url, timeout=60)
        except Exception as exc:  # noqa: BLE001 - cycle is skipped
            self.log("error", f"Failed to fetch feed {self.feed_url}: {exc}")
            return None
        if resp.status_code != 200:
            self.log("error", f"Feed {self.feed_url} returned HTTP {resp.status_code}.")
            return None
        ctype = (resp.headers.get("Content-Type") or "").lower()
        if "xml" not in ctype and "rss" not in ctype:
            self.log("error", f"Feed {self.feed_url} returned {ctype or 'no content type'}, not a feed.")
            return None
        return parse_feed(resp.content)

    def fetch_page(self, url):
        """
        Input:  an article URL.
        Process: GET the page and extract the body.
        Output: (html, text, None) or ("", "", error text).
        """
        try:
            resp = self.session.get(url, timeout=60)
        except Exception as exc:  # noqa: BLE001 - retried next poll
            return "", "", f"{type(exc).__name__}: {exc}"
        if resp.status_code != 200:
            return "", "", f"HTTP {resp.status_code}"
        body, text = extract_body(resp.text)
        return body, text, None

    def fetch_items(self):
        """
        Input:  none.
        Process: read the feed; keep the items in scope; load the page of each
                 kept item that is fresh and not a promotion (request_delay
                 apart). Stale and promotion items are returned unloaded and
                 skipped by skip_reason.
        Output: list of item dicts, or None when the feed could not be read.
        """
        items = self.fetch_feed()
        if items is None:
            return None
        kept, loaded = [], 0
        for item in items:
            if not item["url"] or not in_scope(item, self.scope_re):
                continue
            kept.append(item)
            if is_promotion(item, self.promo_re) or not is_fresh(item.get("published"))[0]:
                continue
            if loaded:
                time.sleep(self.request_delay)
            loaded += 1
            item["html"], item["text"], item["error"] = self.fetch_page(item["url"])
        self.last_stats = {"listed": len(items), "kept": len(kept), "loaded": loaded}
        return kept

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: an item dict. Output: its canonical URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """Input: an item dict. Output: ISO 8601 pubDate, or None."""
        return item.get("published")

    def skip_reason(self, item):
        """
        Input:  an item dict.
        Process: a publisher promotion, then a failed page load, then the
                 kit's checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        if is_promotion(item, self.promo_re):
            return "publisher promotion"
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  an item dict with its loaded page.
        Process: title, feed summary, body HTML and text, author byline.
        Output: Article.
        """
        return Article(
            url=item["url"],
            title=item.get("title") or item["url"],
            published=item.get("published"),
            summary=(item.get("summary") or "")[:MAX_DESCRIPTION_CHARS],
            html=item.get("html") or "",
            text=item.get("text") or "",
            byline={"author": item["author"]} if item.get("author") else None,
        )

    def describe_cycle(self, items):
        """Input: the kept items. Output: feed, scope and page-load counts, for the log."""
        s = self.last_stats
        scope = "all articles" if self.scope_re is None else "topic scope"
        return (f"{s.get('listed', 0)} feed items, {len(items)} in {scope}, "
                f"{s.get('loaded', 0)} article pages loaded")

    def startup_check(self):
        """Input: none. Process: probe the feed once (non-fatal). Output: None."""
        items = self.fetch_feed()
        if items is None:
            self.log("error", f"Feed {self.feed_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Feed reachable at {self.feed_url}: {len(items)} items.")


if __name__ == "__main__":
    try:
        sys.exit(CityJournalConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
