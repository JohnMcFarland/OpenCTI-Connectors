"""
Hungarian Conservative OpenCTI connector.

External-import connector that ingests articles from
https://www.hungarianconservative.com as OpenCTI Reports, one per post, each
with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress REST API (/wp-json/wp/v2/posts). It is open (no key,
  no challenge) and each post carries its title, excerpt, dates, link, author
  id, category ids and full article HTML (content.rendered).
- Scope: every category; all of them are editorial content.
- Window: each poll reads only the posts published inside the freshness window
  (CONNECTOR_MAX_AGE_DAYS), oldest first, HUNGARIAN_CONSERVATIVE_PER_PAGE per
  request with CONNECTOR_REQUEST_DELAY seconds between requests. Older posts
  could never be written (the gate rejects them), so no cursor is kept; the
  Report id check makes re-reading the window safe.
- Body: content.rendered with the site furniture removed (in-article ad slots,
  the donation box, embeds of the site's own articles, scripts). When the REST
  body is too short, the body is taken from the live article page instead
  (the Elementor post-content widget), cleaned the same way.
- Description: "By <author>." followed by the excerpt. The author name comes
  from the WordPress users endpoint when it is readable, else from the post's
  SEO metadata ("Written by").

Targets pycti==6.9.13. ASCII only.
"""

import html
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone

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

# Browser User-Agent for the REST and page client (the origin is CDN-fronted).
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
MAX_PER_PAGE = 100              # WordPress REST cap
MIN_VALID_YEAR = 2000           # older dates count as undated
REST_FIELDS = ("id,date_gmt,modified_gmt,link,title,excerpt,content,author,categories,"
               "yoast_head_json.author,yoast_head_json.twitter_misc")

# Live article page: the article body container, most specific first.
LIVE_CONTENT_SELECTORS = [
    ".elementor-widget-theme-post-content .elementor-widget-container",
    ".entry-content",
    ".post-content",
    "article",
]

# Site furniture removed from the article body before it is rendered:
# in-article ad slots, the donation box, embeds of the site's own articles,
# and scripts.
STRIP_SELECTORS = [
    ".adsense-middle-container",
    ".hc-donation-box",
    ".wp-block-embed.is-provider-hungarian-conservative",
    "script",
]


def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return " ".join(html.unescape(no_tags).split())


def _clean_body(fragment_html):
    """
    Input:  article body HTML (a REST content.rendered or a page container).
    Process: parse it and remove every STRIP_SELECTORS element.
    Output: (cleaned HTML, its plain text); ("", "") for an empty input.
    """
    if not fragment_html:
        return "", ""
    soup = BeautifulSoup(fragment_html, "lxml")
    for sel in STRIP_SELECTORS:
        for el in soup.select(sel):
            el.decompose()
    # lxml wraps a fragment in <html><body>; keep only the body's contents.
    root = soup.body or soup
    cleaned = root.decode_contents().strip()
    return cleaned, _strip_html(cleaned)


def _extract_live_content(page_html):
    """
    Input:  the full HTML of a live article page.
    Process: take the first LIVE_CONTENT_SELECTORS match.
    Output: that container's inner HTML, or None when no container is found.
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    for selector in LIVE_CONTENT_SELECTORS:
        content = soup.select_one(selector)
        if content:
            return content.decode_contents()
    return None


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
    Process: title.rendered with tags and entities removed.
    Output: plain title ("" when missing).
    """
    return _strip_html((post.get("title") or {}).get("rendered", ""))


def _seo_author(post):
    """
    Input:  a REST post dict.
    Process: the SEO metadata author, else its "Written by" field.
    Output: author name, or "".
    """
    seo = post.get("yoast_head_json") or {}
    name = seo.get("author") or (seo.get("twitter_misc") or {}).get("Written by") or ""
    return _strip_html(name)


def _build_description(excerpt, author):
    """
    Input:  the post excerpt (plain text) and the author name ("" allowed).
    Process: "By <author>." first when known, then the excerpt; capped at
             MAX_DESCRIPTION_CHARS.
    Output: description string.
    """
    if author:
        description = f"By {author}. {excerpt}" if excerpt else f"By {author}."
    else:
        description = excerpt
    return description[:MAX_DESCRIPTION_CHARS]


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


class HungarianConservativeConnector(ReportConnector):
    """Mirrors Hungarian Conservative posts into Reports (source parts only)."""

    NAME = "Hungarian Conservative"
    AUTHOR_DESCRIPTION = ("Hungarian English-language conservative news and analysis "
                          "outlet. Source organization for ingested reports.")
    FILE_PREFIX = "hungarian-conservative"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on hungarianconservative.com"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; prepare the HTTP session and the
                 empty author and category lookups.
        Output: None.
        """
        self.base_url = get_config_variable(
            "HUNGARIAN_CONSERVATIVE_BASE_URL", ["hungarian_conservative", "base_url"], config,
            default="https://www.hungarianconservative.com").rstrip("/")
        self.api_url = f"{self.base_url}/wp-json/wp/v2/posts"
        self.per_page = get_config_variable(
            "HUNGARIAN_CONSERVATIVE_PER_PAGE", ["hungarian_conservative", "per_page"], config,
            isNumber=True, default=MAX_PER_PAGE)
        if self.per_page > MAX_PER_PAGE or self.per_page < 1:
            self.per_page = MAX_PER_PAGE
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "application/json, */*"})
        self.wp_authors = {}        # WordPress user id -> display name
        self.wp_categories = {}     # WordPress category id -> name
        self.lookups_loaded = False

    # ------------------------------------------------------------------ #
    # REST
    # ------------------------------------------------------------------ #

    def _get(self, params, label):
        """
        Input:  REST query params; a label for logs.
        Process: GET the posts endpoint. HTTP 400 (past the last page) is an
                 empty list; any other failure is None.
        Output: (list of post dicts, [] or None; total from X-WP-Total or None).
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

    def _load_names(self, endpoint):
        """
        Input:  a WordPress collection endpoint ("users" or "categories").
        Process: page through it (id and name only); a failure stops paging
                 and keeps what was read (non-fatal).
        Output: dict of id -> name (entities decoded).
        """
        names, page = {}, 1
        while True:
            try:
                resp = self.session.get(
                    f"{self.base_url}/wp-json/wp/v2/{endpoint}",
                    params={"per_page": MAX_PER_PAGE, "page": page, "_fields": "id,name"},
                    timeout=30)
                if resp.status_code == 400:
                    break
                resp.raise_for_status()
                rows = resp.json()
            except Exception as exc:  # noqa: BLE001 - informational lookups only
                self.log("warning", f"Could not read WordPress {endpoint} page {page}: {exc}")
                break
            if not rows:
                break
            for row in rows:
                names[row["id"]] = _strip_html(row.get("name", ""))
            if len(rows) < MAX_PER_PAGE:
                break
            page += 1
        return names

    def _ensure_lookups(self):
        """
        Input:  none.
        Process: once per process, read the author and category names.
        Output: None; fills wp_authors and wp_categories.
        """
        if self.lookups_loaded:
            return
        self.wp_authors = self._load_names("users")
        self.wp_categories = self._load_names("categories")
        self.lookups_loaded = True
        self.log("info", f"Cached {len(self.wp_authors)} WordPress authors and "
                         f"{len(self.wp_categories)} categories.")

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: read every post published inside the freshness window,
                 oldest first, one page per request with request_delay
                 between requests. A failure on the first page fails the
                 fetch; a later failure keeps the pages already read.
        Output: list of post dicts, or None when nothing could be read.
        """
        self._ensure_lookups()
        after = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).strftime("%Y-%m-%dT%H:%M:%S")
        posts, page = [], 1
        while True:
            params = {"per_page": self.per_page, "page": page, "after": after,
                      "orderby": "date", "order": "asc", "_fields": REST_FIELDS}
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
            time.sleep(self.request_delay)

    def _live_body(self, url):
        """
        Input:  an article URL.
        Process: GET the live page and extract its article body container.
        Output: body HTML, or "" when the page or the container is missing.
        """
        try:
            resp = self.session.get(url, timeout=60, headers={"Accept": "text/html"})
        except Exception as exc:  # noqa: BLE001 - the REST body is used instead
            self.log("warning", f"Live page {url} unavailable: {exc}")
            return ""
        if resp.status_code != 200:
            self.log("warning", f"Live page {url} returned HTTP {resp.status_code}.")
            return ""
        return _extract_live_content(resp.text) or ""

    def _author_name(self, post):
        """
        Input:  a REST post dict.
        Process: the cached WordPress user name, else the SEO metadata author.
        Output: author name, or "".
        """
        return self.wp_authors.get(post.get("author")) or _seo_author(post)

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: a REST post. Output: its link ("" when missing)."""
        return item.get("link") or ""

    def item_published(self, item):
        """Input: a REST post. Output: ISO 8601 date, or None."""
        return _published_iso(item)

    def build_article(self, item):
        """
        Input:  a REST post.
        Process: title, the cleaned article HTML and its text (from the live
                 page when the REST body is too short), and the description
                 "By <author>." plus the excerpt.
        Output: Article.
        """
        url = item.get("link") or ""
        body, text = _clean_body((item.get("content") or {}).get("rendered", "") or "")
        if len(text) < MIN_BODY_CHARS and url:
            # Thin REST body: try the live page's article container.
            live_body, live_text = _clean_body(self._live_body(url))
            if len(live_text) > len(text):
                body, text = live_body, live_text
        author = self._author_name(item)
        excerpt = _strip_html((item.get("excerpt") or {}).get("rendered", ""))
        return Article(
            url=url,
            title=_post_title(item) or url,
            published=_published_iso(item),
            summary=_build_description(excerpt, author),
            html=body,
            text=text,
            byline={"author": author} if author else None,
        )

    def describe_cycle(self, items):
        """Input: the fetched posts. Output: the distinct category names, for the log."""
        names = {self.wp_categories.get(c, str(c)) for p in items for c in (p.get("categories") or []) if c}
        return "categories: %s" % sorted(names)

    def startup_check(self):
        """
        Input:  none.
        Process: read the author and category names and probe the post total
                 (all informational, non-fatal).
        Output: None.
        """
        self._ensure_lookups()
        _posts, total = self._get({"per_page": 1, "_fields": "id"}, "probe")
        if total is None:
            self.log("error", f"REST endpoint {self.api_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"REST endpoint reachable: {total} posts; window {_window_days()} days, "
                             f"categories: {sorted(self.wp_categories.values())}.")


if __name__ == "__main__":
    try:
        sys.exit(HungarianConservativeConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
