"""
Defense One OpenCTI connector.

External-import connector that ingests articles from https://www.defenseone.com
(US defense and national security news) as OpenCTI Reports, one per feed item,
each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the RSS feed (DEFENSE_ONE_RSS_URL, default /rss/all/), about 23 items,
  newest first, no pagination.
- Feed repair: the publisher escapes the CDATA wrapper of content:encoded
  ("&lt;![CDATA[...]]&gt;"), which makes a feed parser drop the whole article.
  The wrapper is removed before parsing, so the full article text is read from
  the feed and the article page is not loaded.
- PDF: the article HTML from the feed, sent to the shared pdf-renderer. When a
  feed item holds under MIN_BODY_CHARS of text, the renderer loads the live
  article page instead.
- Skipped: sponsored content and the publisher's own event posts, by URL path
  and by a title/slug regex (DEFENSE_ONE_PROMO_EXCLUDE).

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
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import (  # noqa: E402
    MAX_DESCRIPTION_CHARS,
    MIN_BODY_CHARS,
    Article,
    ReportConnector,
)

# User-Agent for the feed request.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# The publisher's CDATA wrapper when its angle brackets are entity-escaped.
ESCAPED_CDATA_RE = re.compile(rb"&lt;!\[CDATA\[(.*?)\]\]&gt;", re.DOTALL)

# Article container and page furniture on the live page (thin-feed fallback).
LIVE_SELECTORS = [".content-body", ".wysiwyg-article"]
STRIP_SELECTORS = [
    ".ad-container", ".comments-area", ".related-stories",
    ".newsletter-module", ".social-share", "nav", "footer",
    "iframe", "script", "style",
]
# Extra blocks removed from the feed body: empty video embeds.
FEED_STRIP_SELECTORS = STRIP_SELECTORS + [".embed-wrapper"]

# First URL path segments that are never editorial articles.
SKIP_SECTIONS = frozenset({"sponsors", "sponsor-content", "sponsored", "events", "event"})

# Default promotion rule, matched case-insensitively against the title and the
# URL slug with hyphens read as spaces. Override with DEFENSE_ONE_PROMO_EXCLUDE;
# "off" turns the rule off (an empty value falls back to the config.yml default).
DEFAULT_PROMO_EXCLUDE = (
    r"\bsponsor(ed)? content\b|\bsponsored by\b|\bwebinar\b|"
    r"\bregister (now|today)\b|\bsubscribe (now|today)\b"
)

# Length of the article opening used when the feed item has no summary.
LEAD_CHARS = 500


def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", html_mod.unescape(no_tags)).strip()


def _lead(text, limit=LEAD_CHARS):
    """
    Input:  plain article text; a character limit.
    Process: cut at the last word boundary before the limit.
    Output: the opening of the text, with "..." when it was cut.
    """
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0].rstrip(" ,;:") + "..."


def repair_feed(raw):
    """
    Input:  feed bytes.
    Process: remove every entity-escaped CDATA wrapper, keeping its content.
    Output: feed bytes a parser can read in full.
    """
    return ESCAPED_CDATA_RE.sub(lambda m: m.group(1), raw or b"")


def clean_body(content_html):
    """
    Input:  article HTML from the feed.
    Process: remove the FEED_STRIP_SELECTORS blocks.
    Output: cleaned HTML fragment ("" for an empty input).
    """
    if not content_html:
        return ""
    soup = BeautifulSoup(content_html, "lxml")
    for sel in FEED_STRIP_SELECTORS:
        for el in soup.select(sel):
            el.decompose()
    body = soup.body
    return body.decode_contents().strip() if body is not None else str(soup).strip()


def _entry_content(entry):
    """
    Input:  a feedparser entry.
    Process: take the first content:encoded value.
    Output: HTML string ("" when the item has none).
    """
    for block in entry.get("content") or []:
        if block.get("value"):
            return block["value"]
    return ""


def _entry_categories(entry):
    """Input: a feedparser entry. Process: collect category terms. Output: list of terms."""
    return [t["term"].strip() for t in entry.get("tags") or [] if (t.get("term") or "").strip()]


def _published_iso(entry):
    """
    Input:  a feedparser entry.
    Process: the parsed published date (UTC); a year before 2000 is no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    parsed = entry.get("published_parsed")
    if not parsed:
        return None
    try:
        dt = datetime(*parsed[:6], tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00") if dt.year >= 2000 else None


def build_description(author, categories, summary, text):
    """
    Input:  author, category terms, feed summary and article text.
    Process: "By <author>.", then the summary (the article opening when the
             feed has none), then "[<categories>]".
    Output: description string, at most MAX_DESCRIPTION_CHARS.
    """
    parts = []
    if author:
        parts.append(f"By {author}.")
    body = summary or _lead(text)
    if body:
        parts.append(body)
    if categories:
        parts.append(f"[{', '.join(categories)}]")
    return " ".join(parts)[:MAX_DESCRIPTION_CHARS]


class DefenseOneConnector(ReportConnector):
    """Mirrors Defense One feed items into Reports (source parts only)."""

    NAME = "Defense One"
    AUTHOR_DESCRIPTION = ("US defense and national security news outlet "
                          "(Government Media Group). Source organization "
                          "for ingested reports.")
    FILE_PREFIX = "defense-one"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on defenseone.com"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "DEFENSE_ONE_BASE_URL", ["defense_one", "base_url"], config,
            default="https://www.defenseone.com").rstrip("/")
        self.rss_url = get_config_variable(
            "DEFENSE_ONE_RSS_URL", ["defense_one", "rss_url"], config,
            default=f"{self.base_url}/rss/all/")
        raw = (get_config_variable(
            "DEFENSE_ONE_PROMO_EXCLUDE", ["defense_one", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE) or "").strip()
        if raw.lower() == "off":
            raw = ""  # rule turned off
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw else None
        except re.error as exc:
            raise RuntimeError(f"DEFENSE_ONE_PROMO_EXCLUDE is not a valid regex ({exc}): {raw!r}. "
                               "Refusing to start.")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "*/*"})

    def fetch_items(self):
        """
        Input:  none.
        Process: GET the feed, repair it and parse it; a parse error with no
                 entries counts as a failed fetch.
        Output: list of feed entries, or None on any fetch, HTTP or parse error.
        """
        try:
            resp = self.session.get(self.rss_url, timeout=60)
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001 - cycle is skipped
            self.log("error", f"Failed to fetch feed {self.rss_url}: {exc}")
            return None
        feed = feedparser.parse(repair_feed(resp.content))
        if feed.bozo and not feed.entries:
            self.log("error", f"Feed parse error with no entries: {feed.bozo_exception}")
            return None
        return list(feed.entries)

    def item_url(self, item):
        """Input: a feed entry. Output: its link, unchanged ("" when missing)."""
        return (item.get("link") or "").strip()

    def item_published(self, item):
        """Input: a feed entry. Output: ISO 8601 published date, or None."""
        return _published_iso(item)

    def is_promotion(self, item):
        """
        Input:  a feed entry.
        Process: a sponsor or event section in the URL path, or the promotion
                 regex on the title or on the path (hyphens as spaces).
        Output: True when the item is a publisher promotion post.
        """
        path = urlparse(self.item_url(item)).path.strip("/").lower()
        if path.split("/")[0] in SKIP_SECTIONS:
            return True
        if self.promo_re is None:
            return False
        title = _strip_html(item.get("title", ""))
        return bool(self.promo_re.search(title) or self.promo_re.search(path.replace("-", " ")))

    def skip_reason(self, item):
        """
        Input:  a feed entry.
        Process: promotion posts first, then the kit's checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        if self.is_promotion(item):
            return "publisher promotion"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  a feed entry.
        Process: title, cleaned article HTML and its text, the description, the
                 author for the byline, and the live-page options for a thin body.
        Output: Article.
        """
        url = self.item_url(item)
        body = clean_body(_entry_content(item))
        text = _strip_html(body)
        author = (item.get("author") or "").strip()
        return Article(
            url=url,
            title=_strip_html(item.get("title", "")) or url,
            published=_published_iso(item),
            summary=build_description(author, _entry_categories(item),
                                      _strip_html(item.get("summary", "")), text),
            html=body,
            text=text,
            byline={"author": author} if author else None,
            selectors=LIVE_SELECTORS,
            strip=STRIP_SELECTORS,
        )

    def render(self, article):
        """
        Input:  an Article.
        Process: the feed HTML through the kit; when its text is under
                 MIN_BODY_CHARS, the live article page instead (no summary-only
                 PDF is made).
        Output: (PDF bytes, short) from the kit.
        Raises: RendererUnavailable, ContentUnavailable.
        """
        if len(article.get("text") or "") >= MIN_BODY_CHARS:
            return super().render(article)
        self.RENDER_MODE = "url"  # this article only; restored below
        try:
            return super().render(article)
        finally:
            del self.RENDER_MODE

    def describe_cycle(self, items):
        """Input: the feed entries. Output: promotion and thin-body counts, for the log."""
        thin = sum(1 for e in items if len(_strip_html(_entry_content(e))) < MIN_BODY_CHARS)
        return f"{sum(1 for e in items if self.is_promotion(e))} promotion, {thin} without a full feed body"


if __name__ == "__main__":
    try:
        sys.exit(DefenseOneConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
