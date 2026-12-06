"""
U.S. News & World Report OpenCTI connector.

External-import connector that ingests articles from https://www.usnews.com
as OpenCTI Reports, one per article, each with a PDF of the live article page
attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the per-section RSS feeds at www.usnews.com/rss/{key}, chosen with
  USNEWS_FEEDS (default money, health, education, opinion). Each feed is a
  rolling window of recent items with no pagination; every poll re-reads all
  configured feeds and the kit's Report id check skips what already exists.
- Feed fetch: a plain HTTP GET is tried first. The origin's CDN blocks
  non-browser clients (the request hangs with no response), so when the plain
  GET fails, a headless Chromium is started once per poll, a page is parked
  on www.usnews.com and each remaining feed is read with a same-origin
  fetch() from that page. The browser is used ONLY for the feed fetch.
- Per item (all from the feed): link, title, description, pubDate (RFC 822)
  and author (<author>email (Name)</author> or <dc:creator>). Items are
  de-duplicated by link across feeds, in feed order.
- Description: "By {author}. {description}" when the item names an author.
- PDF: the shared pdf-renderer loads and prints the live article page
  (RENDER_MODE "url", generic selectors).

Targets pycti==6.9.13. ASCII only.
"""

import html
import os
import re
import sys
import time
from datetime import timezone
from email.utils import parsedate_to_datetime
from xml.etree import ElementTree as ET

import requests
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import Article, ReportConnector  # noqa: E402

# Browser-like User-Agent for the plain GET and the browser context.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
HOME_URL = "https://www.usnews.com/"
DIRECT_TIMEOUT = 10             # seconds for the plain GET before the browser fallback
MIN_VALID_YEAR = 1990           # older dates count as undated

# Known RSS feed endpoints keyed by short slug.
FEED_MAP = {
    "money": "https://www.usnews.com/rss/money",
    "news": "https://www.usnews.com/rss/news",
    "health": "https://www.usnews.com/rss/health",
    "education": "https://www.usnews.com/rss/education",
    "opinion": "https://www.usnews.com/rss/opinion",
    "travel": "https://www.usnews.com/rss/travel-editorial",
}
DEFAULT_FEEDS = "money,health,education,opinion"

# Same-origin fetch evaluated inside a page already on www.usnews.com.
SAME_ORIGIN_FETCH_JS = """
(url) => fetch(url, {credentials: 'same-origin'})
    .then((r) => (r.ok ? r.text() : null))
    .catch(() => null)
"""

# Dublin Core namespace used by <dc:creator> in the feeds.
DC_NS = "http://purl.org/dc/elements/1.1/"

HTML_TAG_RE = re.compile(r"<[^>]+>")
AUTHOR_PAREN_RE = re.compile(r"\(([^)]+)\)")


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, trim.
    Output: plain text ("" for empty input).
    """
    if not value:
        return ""
    return html.unescape(HTML_TAG_RE.sub("", value)).strip()


def _parse_author(item):
    """
    Input:  an RSS <item> element.
    Process: take the name in "<author>email (Name)</author>", else the whole
             <author> text, else <dc:creator>.
    Output: author name, or None when the item names no author.
    """
    author_el = item.find("author")
    if author_el is not None and author_el.text:
        text = author_el.text.strip()
        match = AUTHOR_PAREN_RE.search(text)
        if match:
            return match.group(1).strip()
        return text
    creator_el = item.find(f"{{{DC_NS}}}creator")
    if creator_el is not None and creator_el.text:
        return creator_el.text.strip()
    return None


def _published_iso(raw):
    """
    Input:  an RFC 822 <pubDate> string (e.g. "Fri, 31 Jul 2026 10:00:18 +0000") or None.
    Process: parse, treat naive as UTC, reject years before MIN_VALID_YEAR,
             convert to UTC.
    Output: ISO 8601 UTC string, or None when missing or unparseable.
    """
    if not raw:
        return None
    try:
        dt = parsedate_to_datetime(raw.strip())
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None or dt.year < MIN_VALID_YEAR:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _parse_feed_xml(xml_text, feed_key):
    """
    Input:  raw RSS XML and the feed slug (e.g. "money").
    Process: read every <item> that has a <link>: title (falls back to the
             link), description, pubDate, author; tag each with the feed slug.
    Output: list of item dicts (link, title, description, published, author, feed).
    Raises: ET.ParseError on malformed XML.
    """
    root = ET.fromstring(xml_text)
    items = []
    for item in root.iter("item"):
        link_el = item.find("link")
        link = (link_el.text or "").strip() if link_el is not None else ""
        if not link:
            continue                      # nothing to key the Report on
        title_el = item.find("title")
        desc_el = item.find("description")
        date_el = item.find("pubDate")
        items.append({
            "link": link,
            "title": _strip_html(title_el.text if title_el is not None else "") or link,
            "description": _strip_html(desc_el.text if desc_el is not None else ""),
            "published": _published_iso(date_el.text if date_el is not None else None),
            "author": _parse_author(item),
            "feed": feed_key,
        })
    return items


def _parse_feed_keys(raw):
    """
    Input:  comma-separated feed slugs (str or None).
    Process: lower-case, trim, keep only slugs present in FEED_MAP, in order.
    Output: list of valid slugs (may be empty).
    """
    keys = [k.strip().lower() for k in str(raw or "").split(",")]
    return [k for k in keys if k in FEED_MAP]


def _description(item):
    """
    Input:  a parsed feed item.
    Process: prefix the feed description with "By {author}." when an author is named.
    Output: description text ("" when the item has neither).
    """
    desc, author = item.get("description") or "", item.get("author")
    if author:
        return f"By {author}. {desc}" if desc else f"By {author}."
    return desc


class USNewsConnector(ReportConnector):
    """Mirrors U.S. News RSS items into Reports (source parts only)."""

    NAME = "US News"
    AUTHOR_DESCRIPTION = ("U.S. News & World Report. Source organization for "
                          "ingested economic, geopolitical, and editorial reports.")
    FILE_PREFIX = "usnews"
    RENDER_MODE = "url"
    REFERENCE_DESCRIPTION = "Source article on usnews.com"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the feed list and the browser navigation timeout;
                 prepare the plain HTTP session.
        Output: None.
        Raises: ValueError when USNEWS_FEEDS names no known feed.
        """
        feeds_raw = get_config_variable(
            "USNEWS_FEEDS", ["usnews", "feeds"], config, default=DEFAULT_FEEDS)
        self.feeds = _parse_feed_keys(feeds_raw)
        if not self.feeds:
            raise ValueError("USNEWS_FEEDS resolved to no valid feed keys; "
                             f"available: {', '.join(sorted(FEED_MAP))}.")
        self.nav_timeout_ms = get_config_variable(
            "USNEWS_NAV_TIMEOUT", ["usnews", "nav_timeout"], config,
            isNumber=True, default=60000)
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "application/rss+xml, application/xml, text/xml, */*",
        })
        self.feed_counts = {}

    # ------------------------------------------------------------------ #
    # Feed fetch
    # ------------------------------------------------------------------ #

    def _fetch_direct(self, feed_key):
        """
        Input:  a feed slug.
        Process: plain GET of the feed (short timeout; usually blocked by the CDN).
        Output: XML text, or None when the GET fails or returns no body.
        """
        try:
            resp = self.session.get(FEED_MAP[feed_key], timeout=DIRECT_TIMEOUT)
        except Exception as exc:  # noqa: BLE001 - the browser fallback follows
            self.log("info", f"Direct fetch of {feed_key} feed failed ({type(exc).__name__}); "
                             "using the browser.")
            return None
        if resp.status_code == 200 and resp.content.strip():
            return resp.text
        self.log("info", f"Direct fetch of {feed_key} feed returned HTTP {resp.status_code}; "
                         "using the browser.")
        return None

    def _fetch_with_browser(self, feed_keys):
        """
        Input:  feed slugs the plain GET could not read.
        Process: start headless Chromium, park a page on www.usnews.com, read
                 each feed with a same-origin fetch(), close the browser.
        Output: dict slug -> XML text (a slug is missing when its fetch failed).
        """
        from playwright.sync_api import sync_playwright  # only needed for this fallback

        out = {}
        with sync_playwright() as pw:
            browser = pw.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
            try:
                context = browser.new_context(user_agent=BROWSER_UA)
                page = context.new_page()
                try:
                    page.goto(HOME_URL, wait_until="domcontentloaded", timeout=self.nav_timeout_ms)
                except Exception as exc:  # noqa: BLE001 - the fetches below may still work
                    self.log("warning", f"Could not park a page on usnews.com ({exc}); "
                                        "same-origin feed fetch may fail this cycle.")
                for key in feed_keys:
                    try:
                        text = page.evaluate(SAME_ORIGIN_FETCH_JS, FEED_MAP[key])
                    except Exception as exc:  # noqa: BLE001 - one feed only
                        self.log("error", f"Browser fetch of {key} feed raised: {exc}")
                        continue
                    if text:
                        out[key] = text
                    else:
                        self.log("error", f"Browser fetch of {key} feed returned no body.")
            finally:
                browser.close()
        return out

    def fetch_items(self):
        """
        Input:  none.
        Process: read each configured feed (plain GET first, the browser for
                 the rest), parse, de-duplicate by link across feeds in feed
                 order; record per-feed counts for the log.
        Output: list of item dicts, or None when no feed could be read.
        """
        xml_by_feed = {}
        for key in self.feeds:
            text = self._fetch_direct(key)
            if text is not None:
                xml_by_feed[key] = text
        missing = [k for k in self.feeds if k not in xml_by_feed]
        if missing:
            try:
                xml_by_feed.update(self._fetch_with_browser(missing))
            except Exception as exc:  # noqa: BLE001 - browser could not start
                self.log("error", f"Browser feed fetch failed: {type(exc).__name__}: {exc}")

        seen, items, read_any = set(), [], False
        self.feed_counts = {}
        for key in self.feeds:
            if key not in xml_by_feed:
                continue
            try:
                parsed = _parse_feed_xml(xml_by_feed[key], key)
            except ET.ParseError as exc:
                self.log("error", f"Feed {key} returned unparseable XML: {exc}")
                continue
            read_any = True
            self.feed_counts[key] = len(parsed)
            for item in parsed:
                if item["link"] not in seen:          # first feed wins
                    seen.add(item["link"])
                    items.append(item)
        if not read_any:
            self.log("error", f"No feed could be read ({', '.join(self.feeds)}).")
            return None
        return items

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: a feed item. Output: its link ("" when missing)."""
        return item.get("link") or ""

    def item_published(self, item):
        """Input: a feed item. Output: ISO 8601 pubDate, or None."""
        return item.get("published")

    def build_article(self, item):
        """
        Input:  a feed item.
        Process: title, description (with the author), and the render options
                 for the live page; the author also goes on the PDF byline.
        Output: Article.
        """
        summary = _description(item)
        byline = {"author": item["author"]} if item.get("author") else None
        return Article(
            url=item["link"],
            title=item.get("title") or item["link"],
            published=item.get("published"),
            summary=summary,
            text=summary,                 # no body in the feed; the classifier reads this
            selectors="generic",
            byline=byline,
        )

    def describe_cycle(self, items):
        """Input: the fetched items. Output: per-feed item counts, for the log."""
        return "feeds: %s" % ", ".join(f"{k}={n}" for k, n in self.feed_counts.items())

    def startup_check(self):
        """Input: none. Process: log the configured feeds (no fetch at start). Output: None."""
        self.log("info", f"Configured feeds: {', '.join(self.feeds)}.")


if __name__ == "__main__":
    try:
        sys.exit(USNewsConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
