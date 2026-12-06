"""
Hellenic Shipping News OpenCTI connector.

External-import connector that ingests articles from
https://www.hellenicshippingnews.com as OpenCTI Reports, one per post, each
with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress REST API (/wp-json/wp/v2/posts). Each post carries its
  title, excerpt, dates, link and full article HTML (content.rendered), so the
  live page is never loaded.
- Scope: a category allowlist (HSN_CATEGORIES), filtered server-side, and a
  title regex (HSN_TITLE_EXCLUDE) that drops recurring machine-generated data
  series client-side.
- Window: each poll reads only the posts published inside the freshness window
  (CONNECTOR_MAX_AGE_DAYS), oldest first, HSN_PER_PAGE per request with
  HSN_PAGE_DELAY seconds between requests. Older posts could never be written
  (the gate rejects them), so no cursor is kept; the Report id check makes
  re-reading the window safe.
- Description: "Original source: X." (from the article's closing
  "Source: X" line) followed by the excerpt, with URLs removed.

Targets pycti==6.9.13. ASCII only.
"""

import html
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone

import requests
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import (  # noqa: E402
    MAX_DESCRIPTION_CHARS,
    Article,
    ReportConnector,
)

# Browser User-Agent for the REST client (the origin is CDN-fronted).
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
MAX_PER_PAGE = 100              # WordPress REST cap
MIN_VALID_YEAR = 1990           # the -0001 placeholder and older count as undated
REST_FIELDS = "id,date_gmt,modified_gmt,link,title,excerpt,content,categories"
URL_RE = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)
SOURCE_RE = re.compile(r"Source:\s*([^\r\n]{2,80}?)\s*$", re.IGNORECASE)
MAX_SOURCE_WORDS = 6            # a publisher name, not a sentence


def _strip_html(value):
    """
    Input:  raw string that may contain tags/entities (may be empty/None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return " ".join(html.unescape(no_tags).split())


def _strip_urls(text):
    """
    Input:  plain text.
    Process: remove http(s):// and www. URLs, collapse whitespace.
    Output: text without URLs.
    """
    return " ".join(URL_RE.sub("", text or "").split())


def _original_source(text):
    """
    Input:  the article's plain text.
    Process: look for a closing "Source: X" in the last 200 characters.
    Output: the publisher name X (at most MAX_SOURCE_WORDS words), or None.
    """
    m = SOURCE_RE.search((text or "")[-200:])
    if not m:
        return None
    name = re.sub(r"\(\s*\)", "", _strip_urls(m.group(1)))
    name = name.strip(" ,;:.-")
    if name.count("(") > name.count(")"):
        name = name.rstrip(" (,;:.-")
    if not name or len(name.split()) > MAX_SOURCE_WORDS:
        return None
    return name


def _build_description(excerpt, original_source):
    """
    Input:  the post excerpt (plain text); the original publisher or None.
    Process: "Original source: X." first when known, then the excerpt; URLs
             removed; capped at MAX_DESCRIPTION_CHARS.
    Output: description string.
    """
    parts = []
    if original_source:
        parts.append(f"Original source: {original_source}.")
    body = _strip_urls(excerpt)
    if body:
        parts.append(body)
    return " ".join(parts)[:MAX_DESCRIPTION_CHARS]


def _published_iso(post):
    """
    Input:  a REST post dict.
    Process: date_gmt, else modified_gmt (both naive UTC); a year below
             MIN_VALID_YEAR or an unparseable value counts as no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    for key in ("date_gmt", "modified_gmt"):
        raw = post.get(key)
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(raw)
        except (TypeError, ValueError):
            continue
        if dt.year >= MIN_VALID_YEAR:
            return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    return None


def _window_days():
    """
    Input:  CONNECTOR_MAX_AGE_DAYS (the shared freshness gate's setting).
    Process: same parsing as the gate: a bad or non-positive value means 7.
    Output: window length in days.
    """
    try:
        v = int(os.environ.get("CONNECTOR_MAX_AGE_DAYS", 7))
        return v if v > 0 else 7
    except ValueError:
        return 7


class HellenicShippingNewsConnector(ReportConnector):
    """Mirrors Hellenic Shipping News posts into Reports (source parts only)."""

    NAME = "Hellenic Shipping News"
    AUTHOR_DESCRIPTION = ("Greece-based maritime and shipping trade-news publisher. "
                          "Source organization for ingested reports.")
    FILE_PREFIX = "hellenic"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on hellenicshippingnews.com"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad title regex);
                 prepare the REST session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "HSN_BASE_URL", ["hsn", "base_url"], config,
            default="https://www.hellenicshippingnews.com").rstrip("/")
        self.api_url = f"{self.base_url}/wp-json/wp/v2/posts"
        # WordPress category ids (server-side OR filter):
        #   27  International Shipping News  101 Commodity News
        #   103 Oil & Companies News        105 Shipbuilding News
        #   107 World Economy News          108 General Energy News
        #   109 Piracy and Security News    112 Port News
        #   113 Freight News                115 Marine Insurance P&I Club News
        #   118 Shipping Law News           122 Dry Bulk Market
        #   124 Shipping: Emission Possible 125 IMF/OECD News
        self.categories = get_config_variable(
            "HSN_CATEGORIES", ["hsn", "categories"], config,
            default="27,101,103,105,107,108,109,112,113,115,118,122,124,125").strip()
        self.per_page = get_config_variable(
            "HSN_PER_PAGE", ["hsn", "per_page"], config, isNumber=True, default=MAX_PER_PAGE)
        if self.per_page > MAX_PER_PAGE or self.per_page < 1:
            self.per_page = MAX_PER_PAGE
        # Seconds between REST page requests (the site asks for 30).
        self.page_delay = get_config_variable(
            "HSN_PAGE_DELAY", ["hsn", "page_delay"], config, isNumber=True, default=30)
        raw = (get_config_variable(
            "HSN_TITLE_EXCLUDE", ["hsn", "title_exclude"], config,
            default=("Baltic Dry Index|HOT PORT NEWS from GAC|World Container Index|"
                     "Intra-Asia Container Index|Container Report|^ENGINE:|"
                     "Bidding Announcement|Fujairah.*Inventor")) or "").strip()
        try:
            self.title_exclude_re = re.compile(raw, re.IGNORECASE) if raw else None
        except re.error as exc:
            raise RuntimeError(f"HSN_TITLE_EXCLUDE is not a valid regex ({exc}): {raw!r}. Refusing to start.")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "application/json, */*"})

    # ------------------------------------------------------------------ #
    # REST
    # ------------------------------------------------------------------ #

    def _get(self, params, label):
        """
        Input:  REST query params; a label for logs.
        Process: GET the posts endpoint. HTTP 400 (past the last page) is an
                 empty list; any other failure is None.
        Output: (list of post dicts, [] or None, total from X-WP-Total or None).
        """
        try:
            resp = self.session.get(self.api_url, params=params, timeout=90)
        except Exception as exc:  # noqa: BLE001
            self.log("error", f"Failed to fetch {label}: {exc}")
            return None, None
        if resp.status_code == 400:
            return [], 0
        if resp.status_code != 200:
            self.log("error", f"{label} returned HTTP {resp.status_code}.")
            return None, None
        try:
            data = resp.json()
        except ValueError as exc:
            self.log("error", f"{label} returned a non-JSON body: {exc}")
            return None, None
        total = resp.headers.get("X-WP-Total")
        return (data if isinstance(data, list) else None), (int(total) if total and total.isdigit() else None)

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: read every in-scope post published inside the freshness
                 window, oldest first, one page per request with page_delay
                 between requests. A failure on the first page fails the
                 fetch; a later failure keeps the pages already read.
        Output: list of post dicts, or None when nothing could be read.
        """
        after = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).strftime("%Y-%m-%dT%H:%M:%S")
        posts, page = [], 1
        while True:
            params = {"categories": self.categories, "per_page": self.per_page, "page": page,
                      "after": after, "orderby": "date", "order": "asc", "_fields": REST_FIELDS}
            batch, _total = self._get(params, f"page {page}")
            if batch is None:
                if page == 1:
                    return None
                self.log("warning", f"Page {page} failed; using the {len(posts)} posts already read.")
                return posts
            posts.extend(batch)
            if len(batch) < self.per_page:
                return posts
            page += 1
            time.sleep(self.page_delay)

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: a REST post. Output: its link ("" when missing)."""
        return item.get("link") or ""

    def item_published(self, item):
        """Input: a REST post. Output: ISO 8601 date, or None."""
        return _published_iso(item)

    def skip_reason(self, item):
        """
        Input:  a REST post.
        Process: the title exclusion first, then the kit's checks (no URL,
                 freshness).
        Output: a reason string, or None when the post may be written.
        """
        if self.title_exclude_re is not None:
            title = _strip_html((item.get("title") or {}).get("rendered", ""))
            if title and self.title_exclude_re.search(title):
                return "excluded"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  a REST post.
        Process: title, article HTML and text; the description is
                 "Original source: X." plus the excerpt.
        Output: Article.
        """
        url = item.get("link") or ""
        content_html = (item.get("content") or {}).get("rendered", "") or ""
        text = _strip_html(content_html)
        excerpt = _strip_html((item.get("excerpt") or {}).get("rendered", ""))
        return Article(
            url=url,
            title=_strip_html((item.get("title") or {}).get("rendered", "")) or url,
            published=_published_iso(item),
            summary=_build_description(excerpt, _original_source(text)),
            html=content_html,
            text=text,
        )

    def startup_check(self):
        """
        Input:  none.
        Process: log the category names and the in-scope total (both
                 informational, non-fatal).
        Output: None.
        """
        try:
            resp = self.session.get(
                f"{self.base_url}/wp-json/wp/v2/categories",
                params={"include": self.categories, "per_page": MAX_PER_PAGE, "_fields": "id,name,count"},
                timeout=30)
            resp.raise_for_status()
            names = [f"{c.get('name')} (id={c.get('id')}, count={c.get('count')})" for c in resp.json()]
            self.log("info", f"Category allowlist: {names}")
        except Exception as exc:  # noqa: BLE001 - informational only
            self.log("warning", f"Could not resolve category names for {self.categories}: {exc}")
        _posts, total = self._get({"categories": self.categories, "per_page": 1, "_fields": "id"}, "probe")
        if total is None:
            self.log("error", f"REST endpoint {self.api_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"REST endpoint reachable: {total} in-scope posts; "
                             f"window {_window_days()} days, categories={self.categories}.")


if __name__ == "__main__":
    try:
        sys.exit(HellenicShippingNewsConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
