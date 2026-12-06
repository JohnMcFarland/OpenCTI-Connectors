"""
Remix News OpenCTI connector.

External-import connector that ingests the migration and crime coverage of
Remix News (https://rmx.news), a Central European news site, as OpenCTI
Reports, one per article, each with a PDF of the article attached.

The outlet is partisan (right-wing) and of low reliability, so its Reports
are written with a lower confidence than the kit default (REPORT_CONFIDENCE,
30 in this connector's config).

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress REST API (/wp-json/wp/v2/posts). Each poll reads
  every post published inside the freshness window (CONNECTOR_MAX_AGE_DAYS),
  oldest first; the listing carries the full body (``content.rendered``), so
  no article page is loaded. No cursor is kept; the Report id check makes
  re-reading the window safe.
- Scope (client-side, any one is enough): a category in
  REMIX_NEWS_CATEGORY_IDS (crime, migration, migrant crisis, illegal
  migrants), a tag in REMIX_NEWS_TAG_IDS (migrant crime, migrant crisis,
  illegal migrants and similar), or a title match of REMIX_NEWS_TITLE_SCOPE.
  The title rule is needed because the site often puts migrant-crime stories
  under its generic "article" category only. All three empty = all articles.
- Skipped: sponsored content, video-only posts and static pages (by
  category), and newsletter, subscription, donation and podcast posts (by a
  title/slug regex, REMIX_NEWS_PROMO_EXCLUDE).

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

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
MIN_VALID_YEAR = 2000           # older dates are treated as placeholders (undated)

# Fields read from the REST listing (the body is included).
LISTING_FIELDS = ("id,date_gmt,modified_gmt,link,slug,format,title,excerpt,content,"
                  "categories,tags,yoast_head_json")

# Scope defaults (site taxonomy ids, checked 2026-12):
#   categories 1 crime, 1751 migration, 104989 migrant-crisis, 104279 illegal-migrants
#   tags 103072 migrant-crime, 100411 migrant-crisis, 102705 illegal-migrants,
#        101079 illegal-immigration, 100651 illegal-migration, 102337 migrant,
#        100127 immigration, 100357 organized-crime, 100081 crime
DEFAULT_CATEGORY_IDS = "1,1751,104989,104279"
DEFAULT_TAG_IDS = "103072,100411,102705,101079,100651,102337,100127,100357,100081"
DEFAULT_TITLE_SCOPE = (
    r"migra|asylum|refugee|deport|smuggl|border|illegal|foreigner|crime|criminal|police|"
    r"arrest|murder|kill|stab|rape|assault|attack|gang|knife|terror|prosecut|court|jail|"
    r"prison|suspect|convict|sentenc|trafficking"
)

# Promotion rule: categories 1752 sponsored-content, 105631 featured-video,
# 105654 main-video, 103744 static; plus a title/slug regex ("off" = rule off).
PROMO_CATEGORY_IDS = frozenset({1752, 105631, 105654, 103744})
DEFAULT_PROMO_EXCLUDE = r"newsletter|subscribe|subscription|donat(e|ion)|podcast|sponsored"


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, trim the ends.
    Output: plain text ("" for empty input).
    """
    if not value:
        return ""
    return html_mod.unescape(re.sub(r"<[^>]+>", "", value)).strip()


def _plain_text(value):
    """
    Input:  article HTML (or None).
    Process: replace tags with spaces, decode entities, collapse whitespace.
    Output: plain text of the body.
    """
    if not value:
        return ""
    return " ".join(html_mod.unescape(re.sub(r"<[^>]+>", " ", value)).split())


def _slug(url):
    """
    Input:  an article URL.
    Process: last non-empty path segment.
    Output: the slug, or "" for a bare host URL.
    """
    path = urlparse(url or "").path.strip("/")
    return path.split("/")[-1] if path else ""


def _parse_ids(value):
    """
    Input:  a comma-separated id setting (e.g. "1,1751"), or empty.
    Process: split on commas; keep the numeric ids.
    Output: set of int ids (empty set = rule off).
    """
    ids = set()
    for part in str(value or "").split(","):
        part = part.strip()
        if part.isdigit():
            ids.add(int(part))
    return ids


def _ids(post, key):
    """
    Input:  a REST post and "categories" or "tags".
    Process: read the id list defensively (ints or numeric strings).
    Output: set of int ids.
    """
    out = set()
    for value in post.get(key) or []:
        try:
            out.add(int(value))
        except (TypeError, ValueError):
            continue
    return out


def _compile(raw, setting):
    """
    Input:  a regex setting value and its name.
    Process: "off" or empty means no rule; otherwise compile, ignoring case.
    Output: compiled pattern or None.
    Raises: RuntimeError for an invalid regex (fail-closed at startup).
    """
    raw = (raw or "").strip()
    if not raw or raw.lower() == "off":
        return None
    try:
        return re.compile(raw, re.IGNORECASE)
    except re.error as exc:
        raise RuntimeError(f"{setting} is not a valid regex ({exc}): {raw!r}. Refusing to start.")


def _published_iso(post):
    """
    Input:  a REST post.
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


def _title(post):
    """
    Input:  a REST post.
    Process: plain text of title.rendered.
    Output: title string ("" when missing).
    """
    title = post.get("title")
    return _strip_html(title.get("rendered", "")) if isinstance(title, dict) else ""


def _body(post):
    """
    Input:  a REST post.
    Process: read content.rendered.
    Output: body HTML ("" when missing).
    """
    content = post.get("content")
    return (content.get("rendered") or "") if isinstance(content, dict) else ""


def _description(post):
    """
    Input:  a REST post.
    Process: the excerpt, else the SEO description (yoast_head_json);
             whitespace collapsed, capped at MAX_DESCRIPTION_CHARS.
    Output: description string ("" when neither is present).
    """
    excerpt = post.get("excerpt")
    text = _strip_html(excerpt.get("rendered", "")) if isinstance(excerpt, dict) else ""
    if not text:
        yoast = post.get("yoast_head_json") if isinstance(post.get("yoast_head_json"), dict) else {}
        text = _strip_html(yoast.get("description") or yoast.get("og_description") or "")
    return " ".join(text.split())[:MAX_DESCRIPTION_CHARS]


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


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class RemixNewsConnector(ReportConnector):
    """Mirrors the Remix News migration and crime coverage into Reports (source parts only)."""

    NAME = "Remix News"
    AUTHOR_DESCRIPTION = ("Central European English-language news site (rmx.news) covering "
                          "Poland, Hungary, Germany and the wider EU. Partisan outlet with a "
                          "right-wing editorial line and low reliability; treat its reporting "
                          "as unverified. Source organization for ingested reports.")
    FILE_PREFIX = "remixnews"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on rmx.news"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad regex);
                 prepare the REST session and the per-cycle counters.
        Output: None.
        """
        self.base_url = get_config_variable(
            "REMIX_NEWS_BASE_URL", ["remix_news", "base_url"], config,
            default="https://rmx.news").rstrip("/")
        self.api_url = f"{self.base_url}/wp-json/wp/v2/posts"
        self.category_ids = _parse_ids(get_config_variable(
            "REMIX_NEWS_CATEGORY_IDS", ["remix_news", "category_ids"], config,
            default=DEFAULT_CATEGORY_IDS))
        self.tag_ids = _parse_ids(get_config_variable(
            "REMIX_NEWS_TAG_IDS", ["remix_news", "tag_ids"], config, default=DEFAULT_TAG_IDS))
        self.title_scope = _compile(get_config_variable(
            "REMIX_NEWS_TITLE_SCOPE", ["remix_news", "title_scope"], config,
            default=DEFAULT_TITLE_SCOPE), "REMIX_NEWS_TITLE_SCOPE")
        self.promo_re = _compile(get_config_variable(
            "REMIX_NEWS_PROMO_EXCLUDE", ["remix_news", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE), "REMIX_NEWS_PROMO_EXCLUDE")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "application/json, */*"})
        self.listed = 0             # posts in the window, last fetch

    # ------------------------------------------------------------------ #
    # Scope and promotion rules
    # ------------------------------------------------------------------ #

    def in_scope(self, post):
        """
        Input:  a REST post.
        Process: with every scope rule off, all posts match; otherwise a
                 scope category, a scope tag or a title match is enough.
        Output: True when the post is migration or crime coverage.
        """
        if not self.category_ids and not self.tag_ids and self.title_scope is None:
            return True
        if self.category_ids & _ids(post, "categories") or self.tag_ids & _ids(post, "tags"):
            return True
        return bool(self.title_scope and self.title_scope.search(_title(post)))

    def is_promotion(self, post):
        """
        Input:  a REST post.
        Process: a promotion category (sponsored, video-only, static), or the
                 promotion regex on the title or the slug with hyphens read
                 as spaces.
        Output: True for a publisher promotion or non-article post.
        """
        if PROMO_CATEGORY_IDS & _ids(post, "categories"):
            return True
        if self.promo_re is None:
            return False
        slug = _slug(post.get("link")).replace("-", " ")
        return bool(self.promo_re.search(_title(post)) or self.promo_re.search(slug))

    # ------------------------------------------------------------------ #
    # REST
    # ------------------------------------------------------------------ #

    def _get(self, params, label):
        """
        Input:  query params and a label for logs.
        Process: GET the posts endpoint. HTTP 400 (past the last page) is an
                 empty list; any other failure is None.
        Output: (parsed JSON, [] or None; total from X-WP-Total or None).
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
        return data, (int(total) if total and total.isdigit() else None)

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: read every post published inside the freshness window,
                 oldest first, one page per request with request_delay
                 between pages; keep the posts in scope (promotion posts are
                 kept so the run log counts them as skipped). A failure on the
                 first page fails the fetch; a later failure keeps the pages
                 read.
        Output: list of REST posts in scope, or None when the listing failed.
        """
        after = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).strftime("%Y-%m-%dT%H:%M:%S")
        posts, page = [], 1
        while True:
            params = {"per_page": MAX_PER_PAGE, "page": page, "after": after,
                      "orderby": "date", "order": "asc", "_fields": LISTING_FIELDS}
            batch, _total = self._get(params, f"listing page {page}")
            if not isinstance(batch, list):
                if page == 1:
                    return None
                self.log("warning", f"Listing page {page} failed; using the {len(posts)} posts already read.")
                break
            posts.extend(batch)
            if len(batch) < MAX_PER_PAGE:
                break
            page += 1
            time.sleep(self.request_delay)
        self.listed = len(posts)
        return [p for p in posts if self.in_scope(p)]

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
        Process: no title, a promotion or non-article post, then the kit's
                 checks (no URL, freshness), then a post with neither body
                 nor excerpt.
        Output: a reason string, or None when the post may be written.
        """
        if not _title(item):
            return "no title"
        if self.is_promotion(item):
            return "publisher promotion"
        why = super().skip_reason(item)
        if why:
            return why
        if not _body(item) and not _description(item):
            return "no body and no excerpt"
        return None

    def build_article(self, item):
        """
        Input:  a REST post.
        Process: title, excerpt as the summary, the body HTML for the PDF and
                 its text for the classifier (the excerpt when the body is
                 empty; the kit then renders the summary fallback).
        Output: Article.
        """
        url = self.item_url(item)
        body = _body(item)
        summary = _description(item)
        return Article(
            url=url,
            title=_title(item) or _slug(url) or url,
            published=_published_iso(item),
            summary=summary,
            html=body,
            text=_plain_text(body) or summary,
        )

    def describe_cycle(self, items):
        """Input: the posts in scope. Output: window and scope counts, for the log."""
        return (f"{self.listed} posts in the {_window_days()}-day window, "
                f"{len(items)} in scope (migration and crime)")

    def startup_check(self):
        """Input: none. Process: probe the endpoint for the site-wide total (non-fatal). Output: None."""
        _data, total = self._get({"per_page": 1, "_fields": "id"}, "probe")
        if total is None:
            self.log("error", f"REST endpoint {self.api_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"REST endpoint reachable: {total} posts site-wide; "
                             f"window {_window_days()} days; confidence {self.confidence}.")


if __name__ == "__main__":
    try:
        sys.exit(RemixNewsConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
