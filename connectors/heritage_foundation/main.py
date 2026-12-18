"""
Heritage Foundation OpenCTI connector (immigration and border security only).

External-import connector that ingests Heritage Foundation immigration and
border-security pieces from https://www.heritage.org as OpenCTI Reports, one
per article, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the site-wide RSS feed ({base_url}/rss). Each item's <description>
  carries the full article HTML, so article pages are never loaded (they
  refuse automated clients; the feed does not). The site offers no per-topic
  feed.
- Scope: Heritage URLs are /<topic>/<type>/<slug>. An item is kept when its
  topic segment is one of HERITAGE_FOUNDATION_TOPICS (default "immigration,
  border-security"), or when its title matches HERITAGE_FOUNDATION_TITLE_SCOPE
  (immigration terms; catches pieces filed under another topic). "off" turns
  the title rule off; an empty topic list plus "off" keeps every item.
- Promotion: events, videos, podcasts and similar publisher notices are
  skipped by a title/URL regex (HERITAGE_FOUNDATION_PROMO_EXCLUDE).
- Description: the first paragraph of the article text.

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
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import (  # noqa: E402
    MAX_DESCRIPTION_CHARS,
    Article,
    ReportConnector,
)

# Identifying User-Agent for the feed request (override: HERITAGE_FOUNDATION_USER_AGENT).
DEFAULT_USER_AGENT = "OpenCTI-Connector/1.0 (article import; +https://github.com/OpenCTI-Platform/connectors)"

DEFAULT_TOPICS = "immigration,border-security"

# Immigration terms for titles filed under another topic.
DEFAULT_TITLE_SCOPE = (
    r"immigra|migrant|migration|asylum|refugee|deport|\bborder\b|\bvisas?\b|"
    r"green card|naturaliz|illegal alien|\bICE\b|\bCBP\b|sanctuary|amnesty"
)

# Publisher self-promotion: events, media, fundraising, jobs.
# Matched case-insensitively against the title and the URL path.
DEFAULT_PROMO_EXCLUDE = (
    r"/(events?|video|podcasts?|heritage-explains|press)/|\bpodcast\b|\bwebinar\b|"
    r"\bregister (now|today)\b|\binternships?\b|\bnow hiring\b|\bdonate\b|\bjoin us\b"
)

SUMMARY_CHARS = 600             # description: first paragraph, capped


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


def _first_paragraph(body_html):
    """
    Input:  article HTML.
    Process: plain text of the first non-empty <p>, else the start of the
             text; capped at SUMMARY_CHARS.
    Output: summary string.
    """
    for para in re.findall(r"<p[^>]*>(.*?)</p>", body_html or "", flags=re.S | re.I):
        text = _plain_text(para)
        if text:
            return text[:SUMMARY_CHARS]
    return _plain_text(body_html)[:SUMMARY_CHARS]


def _canonical_url(url):
    """
    Input:  an article link from the feed (or None).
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


def _parse_topics(value):
    """
    Input:  a comma-separated topic list (or empty, or "off").
    Process: split, trim, lower-case.
    Output: set of topic path segments (empty = no topic rule).
    """
    if str(value or "").strip().lower() == "off":
        return set()
    return {t.strip().lower() for t in str(value or "").split(",") if t.strip()}


def topic_of(url):
    """
    Input:  a Heritage article URL (/<topic>/<type>/<slug>).
    Process: the first path segment.
    Output: topic segment, lower-case ("" when none).
    """
    parts = [p for p in urlparse(url or "").path.split("/") if p]
    return parts[0].lower() if parts else ""


def parse_feed(content):
    """
    Input:  raw feed bytes.
    Process: parse with feedparser; per entry keep the canonical link, title,
             the article HTML (content:encoded, else <description>), the first
             paragraph as summary, pubDate and author.
    Output: list of item dicts {url, title, summary, html, published, author, topic}.
    """
    items = []
    for entry in feedparser.parse(content).entries:
        body = ""
        for c in entry.get("content") or []:
            value = c.get("value") if isinstance(c, dict) else getattr(c, "value", "")
            if value:
                body = value
                break
        body = body or entry.get("summary") or ""
        url = _canonical_url(entry.get("link"))
        items.append({
            "url": url,
            "title": (entry.get("title") or "").strip(),
            "summary": _first_paragraph(body),
            "html": body,
            "published": _published_iso(entry.get("published") or entry.get("updated")),
            "author": (entry.get("author") or "").strip(),
            "topic": topic_of(url),
        })
    return items


def in_scope(item, topics, title_re):
    """
    Input:  an item dict, the wanted topic segments and the title regex
            (None = title rule off).
    Process: a topic match or a title match keeps the item; with neither
             rule configured every item is kept.
    Output: True when the item is in scope.
    """
    if not topics and title_re is None:
        return True
    if item.get("topic") in topics:
        return True
    return bool(title_re and title_re.search(item.get("title") or ""))


def is_promotion(item, promo_re):
    """
    Input:  an item dict and the promotion regex (None = rule off).
    Process: search the title and the URL path.
    Output: True when the item is a publisher promotion.
    """
    if promo_re is None:
        return False
    path = urlparse(item.get("url") or "").path + "/"
    return bool(promo_re.search(item.get("title") or "") or promo_re.search(path))


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class HeritageFoundationConnector(ReportConnector):
    """
    Input:  config.yml and environment settings.
    Process: mirrors Heritage immigration and border-security pieces into
             Reports (source parts only).
    Output: a kit connector.
    """

    NAME = "The Heritage Foundation"
    AUTHOR_DESCRIPTION = ("American conservative public policy research organization "
                          "founded in 1973. Source organization for ingested reports.")
    FILE_PREFIX = "heritage"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on heritage.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad regex);
                 prepare the HTTP session and the per-cycle counters.
        Output: None.
        """
        self.base_url = get_config_variable(
            "HERITAGE_FOUNDATION_BASE_URL", ["heritage_foundation", "base_url"], config,
            default="https://www.heritage.org").rstrip("/")
        self.feed_url = get_config_variable(
            "HERITAGE_FOUNDATION_FEED_URL", ["heritage_foundation", "feed_url"], config,
            default="") or f"{self.base_url}/rss"
        self.topics = _parse_topics(get_config_variable(
            "HERITAGE_FOUNDATION_TOPICS", ["heritage_foundation", "topics"], config,
            default=DEFAULT_TOPICS))
        self.title_re = _compile(get_config_variable(
            "HERITAGE_FOUNDATION_TITLE_SCOPE", ["heritage_foundation", "title_scope"], config,
            default=DEFAULT_TITLE_SCOPE), "HERITAGE_FOUNDATION_TITLE_SCOPE")
        self.promo_re = _compile(get_config_variable(
            "HERITAGE_FOUNDATION_PROMO_EXCLUDE", ["heritage_foundation", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE), "HERITAGE_FOUNDATION_PROMO_EXCLUDE")
        user_agent = get_config_variable(
            "HERITAGE_FOUNDATION_USER_AGENT", ["heritage_foundation", "user_agent"], config,
            default=DEFAULT_USER_AGENT) or DEFAULT_USER_AGENT
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": user_agent,
            "Accept": "application/rss+xml, application/xml, text/xml, */*",
        })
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

    def fetch_items(self):
        """
        Input:  none.
        Process: read the feed and keep the items in scope.
        Output: list of item dicts, or None when the feed could not be read.
        """
        items = self.fetch_feed()
        if items is None:
            return None
        kept = [i for i in items if i["url"] and in_scope(i, self.topics, self.title_re)]
        self.last_stats = {"listed": len(items), "kept": len(kept)}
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
        Process: a publisher promotion first, then the kit's checks (no URL,
                 freshness).
        Output: a reason string, or None when the item may be written.
        """
        if is_promotion(item, self.promo_re):
            return "publisher promotion"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  an item dict.
        Process: title, first-paragraph summary, article HTML and its plain
                 text, author byline.
        Output: Article.
        """
        body = item.get("html") or ""
        return Article(
            url=item["url"],
            title=item.get("title") or item["url"],
            published=item.get("published"),
            summary=(item.get("summary") or "")[:MAX_DESCRIPTION_CHARS],
            html=body,
            text=_plain_text(body),
            byline={"author": item["author"]} if item.get("author") else None,
        )

    def describe_cycle(self, items):
        """Input: the kept items. Output: feed and scope counts, for the log."""
        s = self.last_stats
        topics = ",".join(sorted(self.topics)) or "none"
        return (f"{s.get('listed', 0)} feed items, {len(items)} in scope "
                f"(topics {topics}; title rule {'on' if self.title_re else 'off'})")

    def startup_check(self):
        """Input: none. Process: probe the feed once (non-fatal). Output: None."""
        items = self.fetch_feed()
        if items is None:
            self.log("error", f"Feed {self.feed_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Feed reachable at {self.feed_url}: {len(items)} items.")


if __name__ == "__main__":
    try:
        sys.exit(HeritageFoundationConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
