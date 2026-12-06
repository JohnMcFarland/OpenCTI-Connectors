"""
ProPublica OpenCTI connector.

External-import connector that ingests articles from https://www.propublica.org
(nonprofit investigative journalism) as OpenCTI Reports, one per feed item,
each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress RSS feed ({base_url}{feed_path}, default /feed/),
  fetched with a plain HTTP client. Each item carries the full article HTML
  (content:encoded), so the article page itself is never loaded.
- Scope: podcast items (a "podcast"/"podcasts" category or a /podcast URL)
  are skipped.
- PDF body: the feed article HTML with the site's in-body promotional blocks
  removed (related-story promos, reader call-outs, reporter-contact boxes,
  buttons) and the feed footer "The post ... appeared first on ProPublica."
- Description: "By <author>. Topics: <categories>." followed by the feed
  summary; the feed summary is often only the "appeared first on" footer,
  in which case the opening of the article text is used instead.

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
from bs4 import BeautifulSoup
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

# Feed category terms (lower case) whose items are not written.
SKIP_CATEGORIES = frozenset({"podcast", "podcasts"})

# Blocks removed from the article HTML before it becomes the PDF body.
# The first group is generic page cruft; the second is ProPublica's own
# in-body promotion (links to other stories, reader call-outs asking for
# tips, reporter contact boxes and their buttons).
STRIP_SELECTORS = [
    "script", "style", "iframe", "nav", "footer",
    ".newsletter-signup", ".donation-banner", ".ad-container", ".sidebar",
    ".related-stories", ".share-tools",
    ".wp-block-propublica-story-promo",
    ".wp-block-propublica-callout",
    ".wp-block-propublica-reporter-contact",
    ".wp-block-buttons",
]

# The WordPress feed footer appended to every item body and summary.
FEED_FOOTER_RE = re.compile(r"^The post .+ appeared first on ProPublica\s*\.?$",re.IGNORECASE | re.DOTALL)

# Length of the article opening used as the description when the feed
# summary holds nothing but the footer.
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


def _without_footer(text):
    """
    Input:  plain text of a feed summary.
    Process: drop the trailing "The post ... appeared first on ProPublica."
             footer.
    Output: the remaining text ("" when the summary was only the footer).
    """
    text = (text or "").strip()
    idx = text.rfind("The post ")
    if idx >= 0 and FEED_FOOTER_RE.match(text[idx:]):
        return text[:idx].strip()
    return text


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


def _entry_content_html(entry):
    """
    Input:  a feedparser entry.
    Process: the richest body field: content:encoded, else the summary.
    Output: HTML string ("" when the item has neither).
    """
    for c in entry.get("content") or []:
        value = c.get("value") if isinstance(c, dict) else getattr(c, "value", "")
        if value:
            return value
    return entry.get("summary", "") or entry.get("description", "") or ""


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


def _is_podcast(entry):
    """
    Input:  a feedparser entry.
    Process: a podcast category term, or "/podcast" in the link.
    Output: True for podcast items.
    """
    if any(t.lower() in SKIP_CATEGORIES for t in _entry_categories(entry)):
        return True
    return "/podcast" in (entry.get("link") or "").lower()


def clean_body(content_html):
    """
    Input:  the article HTML from the feed.
    Process: remove "lead-in" boxes that only wrap a related-story promo
             (their "Read More" heading would be left dangling), then the
             STRIP_SELECTORS blocks, then the feed footer paragraph.
    Output: cleaned HTML string ("" for an empty input).
    """
    if not content_html:
        return ""
    soup = BeautifulSoup(content_html, "lxml")
    for box in soup.select(".wp-block-propublica-lead-in"):
        if box.select_one(".wp-block-propublica-story-promo"):
            box.decompose()
    for sel in STRIP_SELECTORS:
        for el in soup.select(sel):
            el.decompose()
    for p in soup.find_all("p"):
        if FEED_FOOTER_RE.match(p.get_text(" ", strip=True)):
            p.decompose()
    # lxml wraps a fragment in <html><body>; return only the fragment.
    body = soup.body
    return body.decode_contents().strip() if body is not None else str(soup).strip()


def build_description(author, categories, summary, text):
    """
    Input:  the item author, its category terms, the feed summary (plain
            text) and the cleaned article text.
    Process: "By <author>." and "Topics: <terms>." when known, then the
             summary without the feed footer, or the article opening when
             nothing else is left; capped at MAX_DESCRIPTION_CHARS.
    Output: description string.
    """
    parts = []
    if author:
        parts.append(f"By {author}.")
    if categories:
        parts.append(f"Topics: {', '.join(categories)}.")
    body = _without_footer(summary) or _lead(text)
    if body:
        parts.append(body)
    return " ".join(parts)[:MAX_DESCRIPTION_CHARS]


class ProPublicaConnector(ReportConnector):
    """Mirrors ProPublica feed items into Reports (source parts only)."""

    NAME = "ProPublica"
    AUTHOR_DESCRIPTION = ("ProPublica: independent, nonprofit investigative journalism "
                          "in the public interest. Source organization for ingested reports.")
    FILE_PREFIX = "propublica"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on propublica.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; prepare the feed HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "PROPUBLICA_BASE_URL", ["propublica", "base_url"], config,
            default="https://www.propublica.org").rstrip("/")
        self.feed_path = get_config_variable(
            "PROPUBLICA_FEED_PATH", ["propublica", "feed_path"], config,
            default="/feed/")
        self.feed_url = f"{self.base_url}{self.feed_path}"
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "application/rss+xml, application/xml, text/xml, */*",
        })

    def fetch_items(self):
        """
        Input:  none.
        Process: GET the feed with the plain HTTP session and parse it; a
                 parse error with no entries counts as a failed fetch.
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

    def skip_reason(self, item):
        """
        Input:  a feed entry.
        Process: podcast items first, then the kit's checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        if _is_podcast(item):
            return "podcast"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  a feed entry.
        Process: title, cleaned article HTML and its text, the description
                 (author, topics, summary) and the author for the PDF byline.
        Output: Article.
        """
        url = self.item_url(item)
        body = clean_body(_entry_content_html(item))
        text = _strip_html(body)
        author = (item.get("author") or "").strip()
        summary = _strip_html(item.get("summary", "") or item.get("description", ""))
        return Article(
            url=url,
            title=_strip_html(item.get("title", "")) or url,
            published=_published_iso(item),
            summary=build_description(author, _entry_categories(item), summary, text),
            html=body,
            text=text,
            byline={"author": author} if author else None,
        )

    def describe_cycle(self, items):
        """Input: the feed entries. Output: the podcast count, for the log."""
        return f"{sum(1 for e in items if _is_podcast(e))} podcast items"

    def startup_check(self):
        """Input: none. Process: probe the feed once (non-fatal). Output: None."""
        items = self.fetch_items()
        if items is None:
            self.log("error", f"Feed {self.feed_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Feed reachable at {self.feed_url}: {len(items)} items in window.")


if __name__ == "__main__":
    try:
        sys.exit(ProPublicaConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
