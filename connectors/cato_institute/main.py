"""
Cato Institute OpenCTI connector (immigration work only).

External-import connector that ingests Cato Institute immigration pieces from
https://www.cato.org as OpenCTI Reports, one per article, each with a PDF of
the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the site's public RSS feeds (by default the "Cato at Liberty" blog
  feed and the recent op-eds feed, CATO_INSTITUTE_FEED_URLS). Each item
  carries the full article HTML (content:encoded), so article pages are never
  loaded. The HTML pages, including the /immigration topic page, sit behind a
  bot-protection service that refuses automated clients; the feeds do not.
- Scope: the feeds carry no topic terms, so the immigration scope is applied
  client-side: an item is kept when its title or summary matches
  CATO_INSTITUTE_SCOPE_REGEX, or when its body matches it at least
  CATO_INSTITUTE_SCOPE_MIN_BODY_HITS times (a piece about immigration names
  it many times; a passing mention does not). "off" keeps every item.
- Promotion: podcast episode posts, events and similar publisher notices are
  skipped by a title/URL regex (CATO_INSTITUTE_PROMO_EXCLUDE).
- A bot-protection page served in place of a feed counts as a failed fetch.
- Items are de-duplicated by URL across the feeds.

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

# Identifying User-Agent for the feed requests (override: CATO_INSTITUTE_USER_AGENT).
DEFAULT_USER_AGENT = "OpenCTI-Connector/1.0 (article import; +https://github.com/OpenCTI-Platform/connectors)"

DEFAULT_FEED_URLS = "https://www.cato.org/rss/blog,https://www.cato.org/rss/recent-opeds"

# Immigration scope. Matched case-insensitively against title + summary, and
# counted in the body text.
DEFAULT_SCOPE_REGEX = (
    r"immigra|migrant|migration|asylum|refugee|deport|border|\bvisas?\b|h-1b|"
    r"green card|naturaliz|undocumented|illegal alien|\bICE\b|\bCBP\b|sanctuary"
)
DEFAULT_MIN_BODY_HITS = 5

# Publisher self-promotion: podcast episodes, events, jobs, fundraising.
# Matched case-insensitively against the title and the URL path.
DEFAULT_PROMO_EXCLUDE = (
    r"latest episode|\bpodcast\b|/multimedia/|/events?/|/podcasts?/|\bwebinar\b|"
    r"\bbook forum\b|\bregister (now|today)\b|\binternships?\b|\bnow hiring\b|"
    r"\bjob opening|\bdonate\b|\bsponsorship\b"
)

# Bot-protection pages served in place of a feed.
CHALLENGE_MARKERS = ("_Incapsula_Resource", "Incapsula incident ID")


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
    Input:  an article link from a feed (or None).
    Process: drop the query string and fragment; keep scheme, host and path.
    Output: canonical URL string ("" when empty).
    """
    if not url:
        return ""
    parts = urlparse(url.strip())
    return urlunparse((parts.scheme, parts.netloc, parts.path, "", "", ""))


def _published_iso(raw):
    """
    Input:  an RSS pubDate string (RFC 822) or None.
    Process: parse it; a naive value is treated as UTC.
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


def _split_urls(value):
    """
    Input:  a comma-separated list of URLs (or empty).
    Process: split and trim.
    Output: list of non-empty URLs.
    """
    return [u.strip() for u in str(value or "").split(",") if u.strip()]


def parse_feed(content, feed_url):
    """
    Input:  raw feed bytes and the feed URL.
    Process: parse with feedparser; per entry keep the canonical link, title,
             summary text, article HTML (content:encoded, else the summary
             HTML), pubDate and author.
    Output: list of item dicts {url, title, summary, html, published, author, feed}.
    """
    items = []
    for entry in feedparser.parse(content).entries:
        body = ""
        for c in entry.get("content") or []:
            value = c.get("value") if isinstance(c, dict) else getattr(c, "value", "")
            if value:
                body = value
                break
        summary_html = entry.get("summary") or ""
        items.append({
            "url": _canonical_url(entry.get("link")),
            "title": (entry.get("title") or "").strip(),
            "summary": _plain_text(summary_html),
            "html": body or summary_html,
            "published": _published_iso(entry.get("published") or entry.get("updated")),
            "author": (entry.get("author") or "").strip(),
            "feed": feed_url,
        })
    return items


def in_scope(item, scope_re, min_body_hits):
    """
    Input:  an item dict, the scope regex (None = everything in scope) and
            the minimum number of body matches.
    Process: a title/summary match keeps the item; otherwise count the
             matches in the body text.
    Output: True when the item is about immigration.
    """
    if scope_re is None:
        return True
    if scope_re.search(f"{item.get('title', '')} {item.get('summary', '')}"):
        return True
    return len(scope_re.findall(_plain_text(item.get("html") or ""))) >= max(1, min_body_hits)


def is_promotion(item, promo_re):
    """
    Input:  an item dict and the promotion regex (None = rule off).
    Process: search the title and the URL path.
    Output: True when the item is a publisher promotion.
    """
    if promo_re is None:
        return False
    path = urlparse(item.get("url") or "").path
    return bool(promo_re.search(item.get("title") or "") or promo_re.search(path))


def is_challenge(resp):
    """
    Input:  an HTTP response for a feed.
    Process: a feed must be XML; an HTML body naming the bot-protection
             service is a challenge page.
    Output: True when the response is a challenge page, not a feed.
    """
    ctype = (resp.headers.get("Content-Type") or "").lower()
    if "xml" in ctype or "rss" in ctype:
        return False
    text = resp.text or ""
    return any(m in text for m in CHALLENGE_MARKERS)


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class CatoInstituteConnector(ReportConnector):
    """
    Input:  config.yml and environment settings.
    Process: mirrors Cato Institute immigration pieces into Reports (source parts only).
    Output: a kit connector.
    """

    NAME = "Cato Institute"
    AUTHOR_DESCRIPTION = ("American libertarian public policy research organization "
                          "founded in 1977. Source organization for ingested reports.")
    FILE_PREFIX = "cato"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on cato.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad regex);
                 prepare the HTTP session and the per-cycle counters.
        Output: None.
        """
        self.feed_urls = _split_urls(get_config_variable(
            "CATO_INSTITUTE_FEED_URLS", ["cato_institute", "feed_urls"], config,
            default=DEFAULT_FEED_URLS)) or _split_urls(DEFAULT_FEED_URLS)
        self.scope_re = _compile(get_config_variable(
            "CATO_INSTITUTE_SCOPE_REGEX", ["cato_institute", "scope_regex"], config,
            default=DEFAULT_SCOPE_REGEX), "CATO_INSTITUTE_SCOPE_REGEX")
        self.min_body_hits = get_config_variable(
            "CATO_INSTITUTE_SCOPE_MIN_BODY_HITS", ["cato_institute", "scope_min_body_hits"], config,
            isNumber=True, default=DEFAULT_MIN_BODY_HITS)
        self.promo_re = _compile(get_config_variable(
            "CATO_INSTITUTE_PROMO_EXCLUDE", ["cato_institute", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE), "CATO_INSTITUTE_PROMO_EXCLUDE")
        user_agent = get_config_variable(
            "CATO_INSTITUTE_USER_AGENT", ["cato_institute", "user_agent"], config,
            default=DEFAULT_USER_AGENT) or DEFAULT_USER_AGENT
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": user_agent,
            "Accept": "application/rss+xml, application/xml, text/xml, */*",
        })
        self.last_stats = {}

    def fetch_feed(self, feed_url):
        """
        Input:  a feed URL.
        Process: GET it; a network error, a non-200 status or a challenge
                 page is a failure.
        Output: list of item dicts, or None on failure.
        """
        try:
            resp = self.session.get(feed_url, timeout=60)
        except Exception as exc:  # noqa: BLE001 - feed skipped this cycle
            self.log("error", f"Failed to fetch feed {feed_url}: {exc}")
            return None
        if resp.status_code != 200:
            self.log("error", f"Feed {feed_url} returned HTTP {resp.status_code}.")
            return None
        if is_challenge(resp):
            self.log("error", f"Feed {feed_url} answered with a bot-protection page; retrying next cycle.")
            return None
        return parse_feed(resp.content, feed_url)

    def fetch_items(self):
        """
        Input:  none.
        Process: read every feed (request_delay apart), de-duplicate by URL,
                 keep the items in the immigration scope.
        Output: list of item dicts, or None when no feed could be read.
        """
        seen, listed, kept, ok = set(), 0, [], 0
        for n, feed_url in enumerate(self.feed_urls):
            if n:
                time.sleep(self.request_delay)
            items = self.fetch_feed(feed_url)
            if items is None:
                continue
            ok += 1
            for item in items:
                if not item["url"] or item["url"] in seen:
                    continue
                seen.add(item["url"])
                listed += 1
                if in_scope(item, self.scope_re, self.min_body_hits):
                    kept.append(item)
        if not ok:
            return None
        self.last_stats = {"feeds": ok, "listed": listed, "kept": len(kept)}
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
        Process: title, summary, article HTML and its plain text, author byline.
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
        scope = "all items" if self.scope_re is None else "immigration scope"
        return (f"{s.get('feeds', 0)}/{len(self.feed_urls)} feeds read, "
                f"{s.get('listed', 0)} distinct items, {len(items)} in {scope}")

    def startup_check(self):
        """Input: none. Process: probe the first feed once (non-fatal). Output: None."""
        items = self.fetch_feed(self.feed_urls[0])
        if items is None:
            self.log("error", f"Feed {self.feed_urls[0]} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Feed reachable at {self.feed_urls[0]}: {len(items)} items.")


if __name__ == "__main__":
    try:
        sys.exit(CatoInstituteConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
