"""
The Marshall Project OpenCTI connector.

External-import connector that ingests articles from
https://www.themarshallproject.org (nonprofit, nonpartisan criminal justice
journalism) as OpenCTI Reports, one per feed item, each with a PDF attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the site's public RSS feed ({base_url}{feed_path}, default
  /rss/recent.rss), fetched with a plain HTTP client. The feed carries the
  title, author, date, a one-sentence dek and the lead-image caption.
- Article pages: the site answers automated page requests with a browser
  challenge, so pages are NOT loaded. Every PDF is the kit's summary
  fallback: the description (author, dek, image caption) with the note
  "Article body not available from source."
- Scope: the feed carries no topic tags, so all articles are kept by default.
  MARSHALL_PROJECT_INCLUDE (a case-insensitive regex on title, dek, caption
  and URL slug) narrows this; empty = all articles.
- Promotion: the publisher's own announcements (sponsored-content programs,
  staff hires, newsletters, donation drives, events) are skipped by
  MARSHALL_PROJECT_PROMO_EXCLUDE ("off" turns the rule off).

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
import os
import re
import sys
import time
from datetime import datetime, timezone

import feedparser
import requests
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import (  # noqa: E402
    MAX_DESCRIPTION_CHARS,
    Article,
    ReportConnector,
)

# Browser User-Agent for the feed request (the origin is CDN-fronted).
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# Default promotion rule: the publisher's own announcements. Matched
# case-insensitively against the title and the URL slug (hyphens as spaces).
DEFAULT_PROMO_EXCLUDE = (
    r"sponsored content|\bsponsored\b|joins the marshall project|"
    r"\bwe( a|')re hiring\b|job opening|newsletter|\bdonat(e|ion)|"
    r"membership drive|webinar|\bupcoming event|annual report"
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
    return re.sub(r"\s+", " ", html_mod.unescape(no_tags)).strip()


def _slug(url):
    """
    Input:  an article URL.
    Process: last path segment.
    Output: slug string ("" when none).
    """
    return (url or "").rstrip("/").rsplit("/", 1)[-1]


def _published_iso(entry):
    """
    Input:  a feedparser entry.
    Process: the parsed published date, else the parsed updated date
             (both UTC); a year before 2000 counts as no date.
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


def _caption(entry):
    """
    Input:  a feedparser entry.
    Process: the lead-image caption (media:description); feedparser exposes
             it on media_content or as a top-level key depending on version.
    Output: plain-text caption ("" when none).
    """
    for media in entry.get("media_content") or []:
        if isinstance(media, dict) and media.get("description"):
            return _strip_html(media["description"])
    for key in ("media_description", "content"):
        value = entry.get(key)
        if isinstance(value, str) and value:
            return _strip_html(value)
        if isinstance(value, list):
            for c in value:
                text = c.get("value") if isinstance(c, dict) else ""
                if text:
                    return _strip_html(text)
    return ""


def compile_rule(raw, name, default=""):
    """
    Input:  a raw regex setting, the setting name, its default.
    Process: "off" = no rule; empty = default; else compile case-insensitively.
    Output: compiled regex or None.
    Raises: RuntimeError on an invalid regex (fail-closed at start).
    """
    raw = str(raw or "").strip() or default.strip()
    if raw.lower() == "off" or not raw:
        return None
    try:
        return re.compile(raw, re.IGNORECASE)
    except re.error as exc:
        raise RuntimeError(f"{name} is not a valid regex ({exc}): {raw!r}. Refusing to start.")


def build_summary(author, dek, caption):
    """
    Input:  the feed author, dek and lead-image caption (plain text).
    Process: "By <author>." + dek + "Image: <caption>." when present.
    Output: description string (also the PDF's summary-fallback body).
    """
    parts = [f"By {author}." if author else "", dek, f"Image: {caption}" if caption else ""]
    return " ".join(p for p in parts if p)[:MAX_DESCRIPTION_CHARS]


class MarshallProjectConnector(ReportConnector):
    """Mirrors The Marshall Project feed items into Reports (source parts only)."""

    NAME = "The Marshall Project"
    AUTHOR_DESCRIPTION = ("The Marshall Project: nonprofit, nonpartisan news organization covering "
                          "the US criminal justice system. Source organization for ingested reports.")
    FILE_PREFIX = "marshall-project"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on themarshallproject.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad regex);
                 prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "MARSHALL_PROJECT_BASE_URL", ["marshall_project", "base_url"], config,
            default="https://www.themarshallproject.org").rstrip("/")
        self.feed_path = get_config_variable(
            "MARSHALL_PROJECT_FEED_PATH", ["marshall_project", "feed_path"], config,
            default="/rss/recent.rss")
        self.feed_url = f"{self.base_url}{self.feed_path}"
        self.include_re = compile_rule(get_config_variable(
            "MARSHALL_PROJECT_INCLUDE", ["marshall_project", "include"], config, default=""),
            "MARSHALL_PROJECT_INCLUDE")
        self.promo_re = compile_rule(get_config_variable(
            "MARSHALL_PROJECT_PROMO_EXCLUDE", ["marshall_project", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE), "MARSHALL_PROJECT_PROMO_EXCLUDE", DEFAULT_PROMO_EXCLUDE)
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "application/rss+xml, application/xml, text/xml, */*",
        })

    def fetch_items(self):
        """
        Input:  none.
        Process: GET the feed and parse it; a parse error with no entries
                 counts as a failed fetch.
        Output: list of feed entries, or None on any fetch, HTTP or parse error.
        """
        try:
            resp = self.session.get(self.feed_url, timeout=60)
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001 - cycle is skipped
            self.log("error", f"Failed to fetch feed {self.feed_url}: {exc}")
            return None
        feed = feedparser.parse(resp.content)
        if feed.bozo and not feed.entries:
            self.log("error", f"Feed parse error with no entries: {feed.bozo_exception}")
            return None
        return list(feed.entries)

    def item_url(self, item):
        """Input: a feed entry. Output: its link ("" when missing)."""
        return (item.get("link") or "").strip()

    def item_published(self, item):
        """Input: a feed entry. Output: ISO 8601 published date, or None."""
        return _published_iso(item)

    def is_promotion(self, item):
        """
        Input:  a feed entry.
        Process: the promotion regex on the title and the slug (hyphens as spaces).
        Output: True for a publisher announcement.
        """
        if self.promo_re is None:
            return False
        title = _strip_html(item.get("title", ""))
        slug = _slug(self.item_url(item)).replace("-", " ")
        return bool(self.promo_re.search(title) or self.promo_re.search(slug))

    def in_scope(self, item):
        """
        Input:  a feed entry.
        Process: with no include rule every item is in scope; otherwise the
                 rule must match the title, dek, caption or slug.
        Output: True when the item is in scope.
        """
        if self.include_re is None:
            return True
        hay = " ".join([_strip_html(item.get("title", "")), _strip_html(item.get("summary", "")),
                        _caption(item), _slug(self.item_url(item)).replace("-", " ")])
        return bool(self.include_re.search(hay))

    def skip_reason(self, item):
        """
        Input:  a feed entry.
        Process: promotion, then scope, then the kit's checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        if self.is_promotion(item):
            return "publisher promotion"
        if not self.in_scope(item):
            return "out of scope"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  a feed entry.
        Process: title and description (author, dek, image caption). The
                 article page cannot be loaded, so html and text are empty
                 and the kit renders the PDF from the description with the
                 note "Article body not available from source."
        Output: Article.
        """
        url = self.item_url(item)
        dek = _strip_html(item.get("summary", "") or item.get("description", ""))
        author = (item.get("author") or "").strip()
        return Article(
            url=url,
            title=_strip_html(item.get("title", "")) or url,
            published=_published_iso(item),
            summary=build_summary(author, dek, _caption(item)),
            html="",
            text="",
            byline={"author": author} if author else None,
        )

    def describe_cycle(self, items):
        """Input: the feed entries. Output: promotion and out-of-scope counts, for the log."""
        promo = sum(1 for e in items if self.is_promotion(e))
        out = sum(1 for e in items if not self.is_promotion(e) and not self.in_scope(e))
        return f"{promo} promotion, {out} out of scope"

    def startup_check(self):
        """Input: none. Process: probe the feed once (non-fatal). Output: None."""
        items = self.fetch_items()
        if items is None:
            self.log("error", f"Feed {self.feed_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Feed reachable at {self.feed_url}: {len(items)} items.")


if __name__ == "__main__":
    try:
        sys.exit(MarshallProjectConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
