"""
The Texas Tribune OpenCTI connector.

External-import connector that ingests immigration and border articles from
https://www.texastribune.org as OpenCTI Reports, one per article, each with a
PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress REST API (/wp-json/wp/v2/posts). One query per page
  reads the posts published inside the freshness window that carry one of
  TEXAS_TRIBUNE_CATEGORY_IDS (default 14 = Immigration) OR one of
  TEXAS_TRIBUNE_TAG_IDS (default border tags: U.S.-Mexico border, border,
  border security, U.S. border policy); tax_relation=OR makes the two lists
  alternatives. The full article HTML is in content.rendered, so article
  pages are never loaded.
- Window: only posts published inside the freshness window
  (CONNECTOR_MAX_AGE_DAYS) are requested, oldest first; the Report id check
  makes re-reading the window safe, so no cursor is kept.
- PDF body: content.rendered with the in-body extras removed (audio player
  and its disclaimer, related-story boxes, homepage article lists, embedded
  video, file downloads, scripts and styles).
- Promotion: sponsored posts (newspack sponsor taxonomy set) and the
  publisher's own events, newsletter, membership and donation posts
  (TEXAS_TRIBUNE_PROMO_EXCLUDE on the title and slug) are skipped.

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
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
    Article,
    ReportConnector,
)

# Plain client User-Agent for the REST client. The origin answers a
# browser-like User-Agent from a non-browser client with HTTP 429, and a
# plain, self-describing one with 200.
CLIENT_UA = "opencti-connector-texas-tribune/1.0"

PER_PAGE = 100                  # WordPress REST cap
MAX_PAGES = 10                  # hard bound on one poll (1,000 posts)
LISTING_FIELDS = ("id,date_gmt,link,slug,title,content,excerpt,author_name,"
                  "categories,tags,format,newspack_spnsrs_tax")

# Blocks removed from content.rendered before it becomes the PDF body.
STRIP_SELECTORS = [
    "script", "style", "iframe", "noscript",
    ".wp-block-custom-everlit-iframe-embed", ".everlit-disclaimer",
    ".inline-related-story", ".wp-block-newspack-blocks-homepage-articles",
    ".wp-block-embed", ".wp-block-video", ".wp-block-file",
    ".wp-block-buttons",
]

# Default promotion rule: the publisher's own events, newsletters,
# membership and donation drives, job ads and sponsored content. Matched
# case-insensitively against the title and the slug (hyphens as spaces).
DEFAULT_PROMO_EXCLUDE = (
    r"\btribfest\b|\bsponsored\b|newsletter|\bdonat(e|ion)\b|\bmembership\b|"
    r"become a member|\bwe('re| are) hiring\b|job opening|\bevent recap\b|"
    r"\bjoin us\b|\bsubscribe\b"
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


def _rendered(post, key):
    """
    Input:  a REST post dict and a field name (title, content, excerpt).
    Process: read post[key]["rendered"] defensively.
    Output: the rendered string ("" when missing).
    """
    value = post.get(key)
    if isinstance(value, dict):
        return value.get("rendered") or ""
    return value if isinstance(value, str) else ""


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


def _published_iso(post):
    """
    Input:  a REST post dict.
    Process: date_gmt (naive UTC) as ISO 8601; a year before 2000 counts as
             no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    raw = (post.get("date_gmt") or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    if dt.year < 2000:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _parse_ids(value):
    """
    Input:  a comma-separated id list setting (e.g. "14,23"), or empty.
    Process: keep the numeric parts.
    Output: list of id strings (empty list when none).
    """
    return [p.strip() for p in str(value or "").split(",") if p.strip().isdigit()]


def compile_rule(raw, name, default=""):
    """
    Input:  a raw regex setting, the setting name, its default.
    Process: empty = default; "off" = no rule; else compile case-insensitively.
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


def clean_body(content_html):
    """
    Input:  content.rendered HTML.
    Process: remove the STRIP_SELECTORS blocks and HTML comments.
    Output: cleaned HTML fragment ("" for an empty input).
    """
    if not content_html:
        return ""
    content_html = re.sub(r"<!--.*?-->", "", content_html, flags=re.DOTALL)
    soup = BeautifulSoup(content_html, "lxml")
    for sel in STRIP_SELECTORS:
        for el in soup.select(sel):
            el.decompose()
    body = soup.body
    return body.decode_contents().strip() if body is not None else str(soup).strip()


def _is_sponsored(post):
    """
    Input:  a REST post dict.
    Process: a non-empty newspack sponsor taxonomy marks sponsored content.
    Output: True for a sponsored post.
    """
    return bool(post.get("newspack_spnsrs_tax"))


class TexasTribuneConnector(ReportConnector):
    """Mirrors Texas Tribune immigration and border posts into Reports (source parts only)."""

    NAME = "The Texas Tribune"
    AUTHOR_DESCRIPTION = ("The Texas Tribune: nonprofit newsroom covering Texas politics and policy, "
                          "including immigration and the US-Mexico border. Source organization for "
                          "ingested reports.")
    FILE_PREFIX = "texas-tribune"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on texastribune.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad regex or an
                 empty scope); prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "TEXAS_TRIBUNE_BASE_URL", ["texas_tribune", "base_url"], config,
            default="https://www.texastribune.org").rstrip("/")
        self.api_url = f"{self.base_url}/wp-json/wp/v2/posts"
        self.category_ids = _parse_ids(get_config_variable(
            "TEXAS_TRIBUNE_CATEGORY_IDS", ["texas_tribune", "category_ids"], config, default="14"))
        self.tag_ids = _parse_ids(get_config_variable(
            "TEXAS_TRIBUNE_TAG_IDS", ["texas_tribune", "tag_ids"], config,
            default="1779,1780,1812,1838"))
        if not self.category_ids and not self.tag_ids:
            raise RuntimeError("TEXAS_TRIBUNE_CATEGORY_IDS and TEXAS_TRIBUNE_TAG_IDS are both empty; "
                               "the connector is scoped to immigration and border coverage. Refusing to start.")
        self.promo_re = compile_rule(get_config_variable(
            "TEXAS_TRIBUNE_PROMO_EXCLUDE", ["texas_tribune", "promo_exclude"], config, default=""),
            "TEXAS_TRIBUNE_PROMO_EXCLUDE", DEFAULT_PROMO_EXCLUDE)
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": CLIENT_UA, "Accept": "application/json"})

    def query_params(self, after, page):
        """
        Input:  the window start (naive UTC ISO string) and a page number.
        Process: build the REST query: window, scope (categories OR tags),
                 oldest first, only the fields used.
        Output: dict of query parameters.
        """
        params = {"after": after, "per_page": PER_PAGE, "page": page, "orderby": "date",
                  "order": "asc", "_fields": LISTING_FIELDS}
        if self.category_ids:
            params["categories"] = ",".join(self.category_ids)
        if self.tag_ids:
            params["tags"] = ",".join(self.tag_ids)
        if self.category_ids and self.tag_ids:
            params["tax_relation"] = "OR"
        return params

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: page through the in-scope posts of the freshness window
                 (request_delay between pages, at most MAX_PAGES). A failure
                 on page 1 fails the fetch; a later failure keeps the pages read.
        Output: list of post dicts, or None when nothing could be read.
        """
        after = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).strftime(
            "%Y-%m-%dT%H:%M:%S")
        posts = []
        for page in range(1, MAX_PAGES + 1):
            try:
                resp = self.session.get(self.api_url, params=self.query_params(after, page), timeout=60)
                if page > 1 and resp.status_code == 400:
                    break                   # past the last page
                resp.raise_for_status()
                batch = resp.json()
            except Exception as exc:  # noqa: BLE001
                if page == 1:
                    self.log("error", f"Failed to read {self.api_url}: {exc}")
                    return None
                self.log("warning", f"Page {page} failed ({exc}); using the {len(posts)} posts already read.")
                break
            if not isinstance(batch, list):
                if page == 1:
                    self.log("error", f"{self.api_url} returned a non-list body.")
                    return None
                break
            posts.extend(batch)
            if len(batch) < PER_PAGE:
                break
            time.sleep(self.request_delay)
        return posts

    def item_url(self, item):
        """Input: a post dict. Output: its link ("" when missing)."""
        return (item.get("link") or "").strip()

    def item_published(self, item):
        """Input: a post dict. Output: ISO 8601 date, or None."""
        return _published_iso(item)

    def is_promotion(self, item):
        """
        Input:  a post dict.
        Process: sponsored content, or the promotion regex on the title and
                 the slug (hyphens as spaces).
        Output: True for a publisher promotion or sponsored post.
        """
        if _is_sponsored(item):
            return True
        if self.promo_re is None:
            return False
        title = _strip_html(_rendered(item, "title"))
        slug = (item.get("slug") or "").replace("-", " ")
        return bool(self.promo_re.search(title) or self.promo_re.search(slug))

    def skip_reason(self, item):
        """
        Input:  a post dict.
        Process: promotion first, then the kit's checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        if self.is_promotion(item):
            return "publisher promotion or sponsored"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  a post dict.
        Process: title, cleaned body and its text, description
                 "By <author>." + excerpt (else the article opening).
        Output: Article.
        """
        url = self.item_url(item)
        body = clean_body(_rendered(item, "content"))
        text = _strip_html(body)
        author = (item.get("author_name") or "").strip()
        excerpt = _strip_html(_rendered(item, "excerpt")) or text[:500]
        summary = " ".join(p for p in (f"By {author}." if author else "", excerpt) if p)
        return Article(
            url=url,
            title=_strip_html(_rendered(item, "title")) or url,
            published=_published_iso(item),
            summary=summary[:MAX_DESCRIPTION_CHARS],
            html=body,
            text=text,
            byline={"author": author} if author else None,
        )

    def describe_cycle(self, items):
        """Input: the posts. Output: the window length and promotion count, for the log."""
        promo = sum(1 for p in items if self.is_promotion(p))
        return f"{_window_days()}-day window, {promo} promotion/sponsored"

    def startup_check(self):
        """Input: none. Process: probe the API once (non-fatal). Output: None."""
        items = self.fetch_items()
        if items is None:
            self.log("error", f"{self.api_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"API reachable at {self.api_url}: {len(items)} in-scope posts in window.")


if __name__ == "__main__":
    try:
        sys.exit(TexasTribuneConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
