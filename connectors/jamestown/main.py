"""
The Jamestown Foundation OpenCTI connector.

External-import connector that ingests new articles from https://jamestown.org
as OpenCTI Reports, one per feed item, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- One forward poll of the main RSS feed ({base_url}/feed/) with a plain HTTP
  client. The feed carries the full article HTML (content:encoded), so the
  article page itself is never loaded.
- Per item: link, title, summary, pubDate (RFC 822) and the article HTML.
- Feed category terms are logged per run, not written.

Targets pycti==6.9.13.
"""

import html
import os
import re
import sys
import time
from email.utils import parsedate_to_datetime

import feedparser
import requests
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import Article, ReportConnector  # noqa: E402

# Browser-like User-Agent for the feed request (the origin is CDN-fronted).
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)


def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", html.unescape(no_tags)).strip()


def _published_iso(entry):
    """
    Input:  a feedparser entry.
    Process: parse pubDate (RFC 822), else the updated date.
    Output: ISO 8601 string, or None when there is no parseable date.
    """
    raw = entry.get("published") or entry.get("updated")
    if not raw:
        return None
    try:
        dt = parsedate_to_datetime(raw)
    except (TypeError, ValueError, IndexError):
        return None
    return dt.isoformat() if dt else None


def _entry_body(entry):
    """
    Input:  a feedparser entry.
    Process: take the full article HTML (content:encoded) when present.
    Output: HTML string ("" when the feed item has no body).
    """
    for c in entry.get("content") or []:
        value = c.get("value") if isinstance(c, dict) else getattr(c, "value", "")
        if value:
            return value
    return ""


def _entry_categories(entry):
    """
    Input:  a feedparser entry.
    Process: collect its category terms.
    Output: list of non-empty terms.
    """
    terms = []
    for tag in entry.get("tags", []) or []:
        term = (tag.get("term") or "").strip()
        if term:
            terms.append(term)
    return terms


class JamestownConnector(ReportConnector):
    """Mirrors Jamestown feed items into Reports (source parts only)."""

    NAME = "The Jamestown Foundation"
    AUTHOR_DESCRIPTION = ("Washington, D.C. think tank providing analysis on Eurasia, "
                          "China, and global terrorism.")
    FILE_PREFIX = "jamestown"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on jamestown.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; prepare the feed HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "JAMESTOWN_BASE_URL", ["jamestown", "base_url"], config,
            default="https://jamestown.org").rstrip("/")
        self.feed_url = get_config_variable(
            "JAMESTOWN_FEED_URL", ["jamestown", "feed_url"], config,
            default="") or f"{self.base_url}/feed/"
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "application/rss+xml, application/xml, text/xml, */*",
        })

    def fetch_items(self):
        """
        Input:  none.
        Process: GET the feed with the plain HTTP session and parse it.
        Output: list of feed entries, or None on any fetch or HTTP error.
        """
        try:
            resp = self.session.get(self.feed_url, timeout=60)
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001 - cycle is skipped
            self.log("error", f"Failed to fetch feed {self.feed_url}: {exc}")
            return None
        return list(feedparser.parse(resp.content).entries)

    def item_url(self, item):
        """Input: a feed entry. Output: its link ("" when missing)."""
        return item.get("link") or ""

    def item_published(self, item):
        """Input: a feed entry. Output: ISO 8601 pubDate, or None."""
        return _published_iso(item)

    def build_article(self, item):
        """
        Input:  a feed entry.
        Process: title, summary, article HTML and its plain text.
        Output: Article.
        """
        body = _entry_body(item)
        return Article(
            url=item.get("link"),
            title=(item.get("title") or "").strip() or item.get("link"),
            published=_published_iso(item),
            summary=_strip_html(item.get("summary") or ""),
            html=body,
            text=_strip_html(body),
        )

    def describe_cycle(self, items):
        """Input: the feed entries. Output: the distinct category terms, for the log."""
        return "categories: %s" % sorted({t for e in items for t in _entry_categories(e)})

    def startup_check(self):
        """Input: none. Process: probe the feed once (non-fatal). Output: None."""
        items = self.fetch_items()
        if items is None:
            self.log("error", f"Feed {self.feed_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Feed reachable at {self.feed_url}: {len(items)} items in window.")


if __name__ == "__main__":
    try:
        sys.exit(JamestownConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
