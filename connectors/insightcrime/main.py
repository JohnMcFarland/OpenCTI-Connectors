"""
InSight Crime OpenCTI connector.

External-import connector that ingests articles from https://insightcrime.org
(organized crime in Latin America and the Caribbean) as OpenCTI Reports, one
per post, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress REST API (/wp-json/wp/v2/posts). Each post carries its
  title, excerpt, dates, author id, category and tag ids, link and full
  article HTML (content.rendered), so the live page is never loaded.
- Window: each poll reads only the posts published inside the freshness
  window (CONNECTOR_MAX_AGE_DAYS), oldest first, INSIGHTCRIME_PER_PAGE per
  request. Older posts could never be written (the gate rejects them), so no
  cursor is kept; the Report id check makes re-reading the window safe.
- Names: WordPress authors, categories and tags are looked up once per poll
  so the description can name them.
- Scope: posts in the "InSight Crime Podcast" or "Audio" categories (audio
  content, not articles) and job listings (/work-with-us...) are skipped.
- Body: content.rendered with site widgets (donation boxes, pop-ups, sharing
  and related-post blocks, navigation, comments, footers) removed.
- Description: "By <author>. Categories: ... Tags: ..." followed by the
  excerpt.

Targets pycti==6.9.13. ASCII only.
"""

import html
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import (  # noqa: E402
    MAX_DESCRIPTION_CHARS,
    Article,
    ReportConnector,
)

# Browser User-Agent for the REST client.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
MAX_PER_PAGE = 100              # WordPress REST cap
MIN_VALID_YEAR = 2000           # older (or placeholder) dates count as undated
REST_FIELDS = "id,date_gmt,modified_gmt,link,title,excerpt,content,author,categories,tags"

# Categories whose posts are audio content, not articles (matched on the
# lower-cased category name).
SKIP_CATEGORY_NAMES = {"insight crime podcast", "audio"}

# Job listings are published as posts under this path prefix.
JOB_PATH_PREFIX = "/work-with-us"

# Site widgets removed from the article HTML before it is rendered.
STRIP_SELECTORS = [
    ".wp-block-newspack-blocks-donate",
    ".newspack-popup",
    ".above-header-ad",
    ".widget-area",
    ".sharedaddy",
    ".jp-relatedposts",
    "nav",
    ".comments-area",
    "footer",
]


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


def _clean_body(content_html):
    """
    Input:  the post's content.rendered HTML.
    Process: parse it and remove every element matching STRIP_SELECTORS.
    Output: cleaned HTML string ("" for an empty body).
    """
    if not content_html:
        return ""
    soup = BeautifulSoup(content_html, "lxml")
    for selector in STRIP_SELECTORS:
        for el in soup.select(selector):
            el.decompose()
    # lxml wraps a fragment in <html><body>; return only the body's contents.
    root = soup.body if soup.body is not None else soup
    return root.decode_contents().strip()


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


def _post_title(post):
    """
    Input:  a REST post dict.
    Process: strip tags and entities from title.rendered.
    Output: plain-text title ("" when missing).
    """
    return _strip_html((post.get("title") or {}).get("rendered", ""))


def _is_job_listing(url):
    """
    Input:  a post link.
    Process: test whether its path starts with the job-listing prefix.
    Output: True for a job listing.
    """
    return urlparse(url or "").path.lower().startswith(JOB_PATH_PREFIX)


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


class InsightCrimeConnector(ReportConnector):
    """Mirrors InSight Crime posts into Reports (source parts only)."""

    NAME = "InSight Crime"
    AUTHOR_DESCRIPTION = ("Investigative journalism organization covering organized crime "
                          "in Latin America and the Caribbean. Source organization for "
                          "ingested reports.")
    FILE_PREFIX = "insightcrime"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on insightcrime.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; prepare the REST session and the
                 empty name lookups (filled on each poll).
        Output: None.
        """
        self.base_url = get_config_variable(
            "INSIGHTCRIME_BASE_URL", ["insightcrime", "base_url"], config,
            default="https://insightcrime.org").rstrip("/")
        self.api_url = f"{self.base_url}/wp-json/wp/v2/posts"
        self.per_page = get_config_variable(
            "INSIGHTCRIME_PER_PAGE", ["insightcrime", "per_page"], config,
            isNumber=True, default=MAX_PER_PAGE)
        if self.per_page > MAX_PER_PAGE or self.per_page < 1:
            self.per_page = MAX_PER_PAGE
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "application/json, */*"})
        # WordPress id -> name lookups; each keeps its last successful read.
        self.wp_authors = {}
        self.wp_categories = {}
        self.wp_tags = {}
        self.skip_category_ids = set()

    # ------------------------------------------------------------------ #
    # REST
    # ------------------------------------------------------------------ #

    def _get(self, url, params, label, level="error"):
        """
        Input:  endpoint URL, query params, a label for logs and the log
                level for a failure.
        Process: GET the endpoint. HTTP 400 (past the last page) is an empty
                 list; any other failure is None.
        Output: (list or None, total from X-WP-Total or None).
        """
        try:
            resp = self.session.get(url, params=params, timeout=90)
        except Exception as exc:  # noqa: BLE001
            self.log(level, f"Failed to fetch {label}: {exc}")
            return None, None
        if resp.status_code == 400:
            return [], 0
        if resp.status_code != 200:
            self.log(level, f"{label} returned HTTP {resp.status_code}.")
            return None, None
        try:
            data = resp.json()
        except ValueError as exc:
            self.log(level, f"{label} returned a non-JSON body: {exc}")
            return None, None
        total = resp.headers.get("X-WP-Total")
        return (data if isinstance(data, list) else None), (int(total) if total and total.isdigit() else None)

    def _read_names(self, kind):
        """
        Input:  "users", "categories" or "tags".
        Process: page through /wp-json/wp/v2/<kind> reading id and name.
        Output: dict id -> name, or None when the first page failed.
        """
        names, page = {}, 1
        while True:
            batch, _total = self._get(f"{self.base_url}/wp-json/wp/v2/{kind}",
                                      {"per_page": MAX_PER_PAGE, "page": page, "_fields": "id,name"},
                                      f"{kind} page {page}", level="warning")
            if batch is None:
                return names if page > 1 else None
            for row in batch:
                if isinstance(row, dict) and "id" in row:
                    names[row["id"]] = html.unescape(row.get("name") or "")
            if len(batch) < MAX_PER_PAGE:
                return names
            page += 1
            time.sleep(self.request_delay)

    def _load_names(self):
        """
        Input:  none.
        Process: refresh the author, category and tag lookups; a failed read
                 keeps the previous lookup. The audio category ids are taken
                 from the category names.
        Output: True when the category lookup is available (the audio filter
                depends on it).
        """
        for kind, attr in (("users", "wp_authors"), ("categories", "wp_categories"), ("tags", "wp_tags")):
            names = self._read_names(kind)
            if names is not None:
                setattr(self, attr, names)
            # Space the REST requests out (the site rate-limits bursts).
            time.sleep(self.request_delay)
        self.skip_category_ids = {cid for cid, name in self.wp_categories.items()
                                  if name.strip().lower() in SKIP_CATEGORY_NAMES}
        return bool(self.wp_categories)

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: refresh the name lookups, then read every post published
                 inside the freshness window, oldest first. Without the
                 category lookup the audio filter cannot work, so the fetch
                 fails. A failure on the first post page fails the fetch; a
                 later failure keeps the pages already read.
        Output: list of post dicts, or None when the fetch failed.
        """
        if not self._load_names():
            self.log("error", "Category names unavailable; skipping this cycle.")
            return None
        after = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).strftime("%Y-%m-%dT%H:%M:%S")
        posts, page = [], 1
        while True:
            params = {"per_page": self.per_page, "page": page, "after": after,
                      "orderby": "date", "order": "asc", "_fields": REST_FIELDS}
            batch, _total = self._get(self.api_url, params, f"posts page {page}")
            if batch is None:
                if page == 1:
                    return None
                self.log("warning", f"Page {page} failed; using the {len(posts)} posts already read.")
                return posts
            posts.extend(batch)
            if len(batch) < self.per_page:
                return posts
            page += 1
            time.sleep(self.request_delay)

    # ------------------------------------------------------------------ #
    # Description
    # ------------------------------------------------------------------ #

    def _author_name(self, post):
        """
        Input:  a REST post.
        Process: look its author id up in the author names.
        Output: display name ("" when unknown).
        """
        return self.wp_authors.get(post.get("author"), "")

    @staticmethod
    def _names(ids, lookup):
        """
        Input:  a list of WordPress ids and an id -> name lookup.
        Process: map each id to its name (the id itself when unknown).
        Output: list of names.
        """
        return [lookup.get(i, str(i)) for i in ids or [] if i]

    def build_description(self, post):
        """
        Input:  a REST post.
        Process: "By <author>.", "Categories: ...", "Tags: ..." (each when
                 known), then the excerpt; capped at MAX_DESCRIPTION_CHARS.
        Output: description string.
        """
        parts = []
        author = self._author_name(post)
        if author:
            parts.append(f"By {author}.")
        cats = self._names(post.get("categories"), self.wp_categories)
        if cats:
            parts.append(f"Categories: {', '.join(cats)}.")
        tags = self._names(post.get("tags"), self.wp_tags)
        if tags:
            parts.append(f"Tags: {', '.join(tags)}.")
        excerpt = _strip_html((post.get("excerpt") or {}).get("rendered", ""))
        if excerpt:
            parts.append(excerpt)
        return " ".join(parts)[:MAX_DESCRIPTION_CHARS]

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
        Process: audio categories and job listings first, then the kit's
                 checks (no URL, freshness).
        Output: a reason string, or None when the post may be written.
        """
        if self.skip_category_ids.intersection(item.get("categories") or []):
            return "podcast/audio"
        if _is_job_listing(item.get("link")):
            return "job listing"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  a REST post.
        Process: title, cleaned article HTML and its text, the description,
                 and the author for the PDF byline.
        Output: Article.
        """
        url = item.get("link") or ""
        body = _clean_body((item.get("content") or {}).get("rendered", "") or "")
        author = self._author_name(item)
        return Article(
            url=url,
            title=_post_title(item) or url,
            published=_published_iso(item),
            summary=self.build_description(item),
            html=body,
            text=_strip_html(body),
            byline={"author": author} if author else None,
        )

    def describe_cycle(self, items):
        """Input: the fetched posts. Output: the window and lookup sizes, for the log."""
        return (f"window {_window_days()} days; {len(self.wp_authors)} authors, "
                f"{len(self.wp_categories)} categories, {len(self.wp_tags)} tags known")

    def startup_check(self):
        """Input: none. Process: probe the posts endpoint once (non-fatal). Output: None."""
        _posts, total = self._get(self.api_url, {"per_page": 1, "_fields": "id"}, "probe")
        if total is None:
            self.log("error", f"REST endpoint {self.api_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"REST endpoint reachable: {total} posts; window {_window_days()} days.")


if __name__ == "__main__":
    try:
        sys.exit(InsightCrimeConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
