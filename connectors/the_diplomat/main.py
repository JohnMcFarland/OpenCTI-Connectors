"""
The Diplomat OpenCTI connector.

External-import connector that ingests articles from https://thediplomat.com
(Asia-Pacific current affairs) as OpenCTI Reports, one per article, each with a
PDF of the live article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the RSS feed ({base_url}/feed/), 96 items per page, roughly newest
  first; older pages are {base_url}/feed/?paged=N. The walk stops at the first
  page with no item inside the freshness window, at an empty page, or after
  THE_DIPLOMAT_MAX_FEED_PAGES.
- The feed holds only a one-sentence excerpt, so the shared pdf-renderer loads
  and prints the live article page (RENDER_MODE "url", generic extraction).
  This connector itself requests nothing but the feed, so it has no browser.
- Skipped: podcast, video and photo-essay URLs, and the publisher's own
  magazine, event and subscription posts (THE_DIPLOMAT_PROMO_EXCLUDE).

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
import os
import re
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import feedparser
import requests
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.freshness import is_fresh  # noqa: E402
from microservices.report_connector import Article, ReportConnector  # noqa: E402

# User-Agent for the feed request.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# URL path fragments that mark non-article content.
SKIP_URL_PATTERNS = (
    "/category/podcast",
    "/category/videos",
    "/photo-essays/",
    "/the-pulse/",
    "/category/photo-essay",
    "/category/video",
)

# Default promotion rule, matched case-insensitively against the title and the
# URL slug with hyphens read as spaces. Override with THE_DIPLOMAT_PROMO_EXCLUDE;
# "off" turns the rule off (an empty value falls back to the config.yml default).
DEFAULT_PROMO_EXCLUDE = (
    r"\bthe diplomat('?s)? (magazine|is hiring|podcast)\b|\bdiplomat risk intelligence\b|"
    r"\bwebinar\b|\bregister (now|today)\b|\bsubscri(be|ption) (now|today|sale|offer)\b|"
    r"\b(black friday|cyber monday|holiday) (sale|deal|offer)"
)


def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    return re.sub(r"\s+", " ", html_mod.unescape(re.sub(r"<[^>]+>", " ", value))).strip()


def _published_iso(entry):
    """
    Input:  a feedparser entry.
    Process: the parsed published date, else the parsed updated date (both
             UTC); a year before 2000 counts as no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    for key in ("published_parsed", "updated_parsed"):
        parsed = entry.get(key)
        if not parsed:
            continue
        try:
            dt = datetime(*parsed[:6], tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
        if dt.year >= 2000:
            return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")
    return None


def _article_url(entry):
    """
    Input:  a feedparser entry.
    Process: its link, with a trailing slash added when missing (the Report id
             is made from this form).
    Output: URL string ("" when the entry has no link).
    """
    url = (entry.get("link") or "").strip()
    return url + "/" if url and not url.endswith("/") else url


class TheDiplomatConnector(ReportConnector):
    """Mirrors The Diplomat articles into Reports (source parts only)."""

    NAME = "The Diplomat"
    AUTHOR_DESCRIPTION = ("Asia-Pacific current affairs publication covering security, "
                          "diplomacy, politics, economy, environment, and society. "
                          "Source organization for ingested reports.")
    FILE_PREFIX = "the-diplomat"
    RENDER_MODE = "url"
    REFERENCE_DESCRIPTION = "Source article on thediplomat.com"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the feed HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "THE_DIPLOMAT_BASE_URL", ["the_diplomat", "base_url"], config,
            default="https://thediplomat.com").rstrip("/")
        self.feed_url = f"{self.base_url}/feed/"
        self.max_feed_pages = max(1, get_config_variable(
            "THE_DIPLOMAT_MAX_FEED_PAGES", ["the_diplomat", "max_feed_pages"], config,
            isNumber=True, default=5))
        raw = (get_config_variable(
            "THE_DIPLOMAT_PROMO_EXCLUDE", ["the_diplomat", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE) or "").strip()
        if raw.lower() == "off":
            raw = ""  # rule turned off
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw else None
        except re.error as exc:
            raise RuntimeError(f"THE_DIPLOMAT_PROMO_EXCLUDE is not a valid regex ({exc}): {raw!r}. "
                               "Refusing to start.")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA})
        self.pages_read = 0

    def fetch_page(self, page):
        """
        Input:  feed page number (1 = newest).
        Process: GET and parse that feed page.
        Output: list of feed entries, or None on any fetch, HTTP or parse error.
        """
        url = self.feed_url if page == 1 else f"{self.feed_url}?paged={page}"
        try:
            resp = self.session.get(url, timeout=60)
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001 - the caller decides
            self.log("warning", f"Feed page {page} failed: {exc}")
            return None
        feed = feedparser.parse(resp.content)
        if feed.bozo and not feed.entries:
            self.log("warning", f"Feed page {page} parse error: {feed.bozo_exception}")
            return None
        return list(feed.entries)

    def fetch_items(self):
        """
        Input:  none.
        Process: walk the feed pages, request_delay seconds apart, until a page
                 holds nothing new inside the freshness window or fails, or
                 max_feed_pages is reached. A URL is read once.
        Output: list of feed entries, or None when page 1 failed.
        """
        items, seen = [], set()
        self.pages_read = 0
        for page in range(1, self.max_feed_pages + 1):
            if page > 1:
                time.sleep(self.request_delay)
            entries = self.fetch_page(page)
            if entries is None:
                if page == 1:
                    return None
                break  # keep what was read; the next poll retries
            self.pages_read = page
            new = [e for e in entries if _article_url(e) not in seen]
            seen.update(_article_url(e) for e in new)
            items.extend(new)
            if not any(is_fresh(_published_iso(e))[0] for e in new):
                break  # everything further on is older
        return items

    def item_url(self, item):
        """Input: a feed entry. Output: its URL with a trailing slash ("" when missing)."""
        return _article_url(item)

    def item_published(self, item):
        """Input: a feed entry. Output: ISO 8601 published date, or None."""
        return _published_iso(item)

    def skip_reason(self, item):
        """
        Input:  a feed entry.
        Process: non-article URLs, then publisher promotion (title or slug),
                 then the kit's checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        path = urlparse(self.item_url(item)).path.lower()
        if any(pattern in path for pattern in SKIP_URL_PATTERNS):
            return "podcast, video or photo essay"
        if self.promo_re is not None:
            title = _strip_html(item.get("title", "")).replace("\u2019", "'")
            slug = path.strip("/").rsplit("/", 1)[-1].replace("-", " ")
            if self.promo_re.search(title) or self.promo_re.search(slug):
                return "publisher promotion"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  a feed entry.
        Process: title, "By <author>." plus the excerpt as the description, and
                 the author for the PDF byline. The classifier reads the
                 excerpt (the feed has no article text).
        Output: Article.
        """
        url = self.item_url(item)
        author = (item.get("author") or "").strip()
        excerpt = _strip_html(item.get("summary", ""))
        summary = f"By {author}. {excerpt}".strip() if author else excerpt
        return Article(
            url=url,
            title=_strip_html(item.get("title", "")) or url,
            published=_published_iso(item),
            summary=summary,
            text=summary,
            selectors="generic",
            byline={"author": author} if author else None,
        )

    def describe_cycle(self, items):
        """Input: the feed entries. Output: feed pages read, for the log."""
        return f"feed pages: {self.pages_read}"


if __name__ == "__main__":
    try:
        sys.exit(TheDiplomatConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
