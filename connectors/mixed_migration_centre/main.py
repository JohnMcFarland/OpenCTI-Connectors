"""
Mixed Migration Centre OpenCTI connector.

External-import connector that ingests research, updates and articles from
https://mixedmigration.org as OpenCTI Reports, one per item, each with a PDF
of the item attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress REST API. The site keeps its content in custom post
  types, not in ``posts``: ``article`` (/articles/), ``resource``
  (/resources/: research reports, quarterly updates, briefing papers) and
  ``mmr-article`` (the Mixed Migration Review chapters). The post types read
  are set by MIXED_MIGRATION_CENTRE_POST_TYPES.
- Window: each poll reads, per post type, only the items published inside the
  freshness window (CONNECTOR_MAX_AGE_DAYS), oldest first. The listing
  carries the full body (``content.rendered``), so no item is fetched twice.
  No cursor is kept; the Report id check makes re-reading the window safe.
- Scope: every item of the configured post types (the whole site is about
  mixed migration, including smuggling and abuse on the routes).
- Skipped: the publisher's own calls for applications, vacancies, terms of
  reference, webinars, newsletters, donation and podcast items, by a
  title/slug regex (MIXED_MIGRATION_CENTRE_PROMO_EXCLUDE).
- The site sits behind a bot-protection service; a challenge page instead of
  JSON is logged as such and the cycle is skipped.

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
DEFAULT_POST_TYPES = "article,resource,mmr-article"

# Fields read from the REST listing (the body is included).
LISTING_FIELDS = "id,date_gmt,modified_gmt,link,slug,type,title,excerpt,content,yoast_head_json"

# Default promotion rule: the publisher's own non-editorial items. Matched
# case-insensitively against the title and the URL slug with hyphens read as
# spaces. "off" turns the rule off.
DEFAULT_PROMO_EXCLUDE = (
    r"webinar|launch event|vacanc(y|ies)|job opening|call for (proposals|applications|consultan)|"
    r"terms of reference|newsletter|donat(e|ion)|podcast"
)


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
    Input:  an item URL.
    Process: last non-empty path segment.
    Output: the slug, or "" for a bare host URL.
    """
    path = urlparse(url or "").path.strip("/")
    return path.split("/")[-1] if path else ""


def _parse_post_types(value):
    """
    Input:  the MIXED_MIGRATION_CENTRE_POST_TYPES setting (e.g. "article,resource").
    Process: split on commas; keep REST-base-shaped names (letters, digits, -, _).
    Output: list of REST bases in setting order, without duplicates.
    """
    out = []
    for part in str(value or "").split(","):
        part = part.strip().lower()
        if part and re.fullmatch(r"[a-z0-9_-]+", part) and part not in out:
            out.append(part)
    return out


def _published_iso(item):
    """
    Input:  a REST item dict.
    Process: date_gmt, else modified_gmt (both naive UTC); a year below
             MIN_VALID_YEAR or an unparseable value counts as no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    for key in ("date_gmt", "modified_gmt"):
        raw = item.get(key)
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(raw)
        except (TypeError, ValueError):
            continue
        if dt.year >= MIN_VALID_YEAR:
            return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    return None


def _body(item):
    """
    Input:  a REST item dict.
    Process: read content.rendered.
    Output: body HTML ("" when missing).
    """
    content = item.get("content")
    return (content.get("rendered") or "") if isinstance(content, dict) else ""


def _title(item):
    """
    Input:  a REST item dict.
    Process: plain text of title.rendered.
    Output: title string ("" when missing).
    """
    title = item.get("title")
    return _strip_html(title.get("rendered", "")) if isinstance(title, dict) else ""


def _description(item):
    """
    Input:  a REST item dict.
    Process: the excerpt, else the SEO description (yoast_head_json);
             capped at MAX_DESCRIPTION_CHARS.
    Output: description string ("" when neither is present).
    """
    excerpt = item.get("excerpt")
    text = _strip_html(excerpt.get("rendered", "")) if isinstance(excerpt, dict) else ""
    if not text:
        yoast = item.get("yoast_head_json") if isinstance(item.get("yoast_head_json"), dict) else {}
        text = _strip_html(yoast.get("description") or yoast.get("og_description") or "")
    return " ".join(text.split())[:MAX_DESCRIPTION_CHARS]


def _is_challenge(resp):
    """
    Input:  an HTTP response.
    Process: a bot-protection challenge is a 403/503 HTML page ("Just a
             moment...") or carries the cf-mitigated header.
    Output: True for a challenge page.
    """
    if resp.headers.get("cf-mitigated"):
        return True
    return resp.status_code in (403, 503) and "Just a moment" in (resp.text or "")[:2000]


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

class MixedMigrationCentreConnector(ReportConnector):
    """Mirrors Mixed Migration Centre research and articles into Reports (source parts only)."""

    NAME = "Mixed Migration Centre"
    AUTHOR_DESCRIPTION = ("Research centre on mixed migration (refugees and migrants moving "
                          "along the same routes), hosted by the Danish Refugee Council; "
                          "publishes data and analysis on smuggling, abuse and protection "
                          "risks on migration routes. Source organization for ingested reports.")
    FILE_PREFIX = "mixedmigration"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source item on mixedmigration.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex or an empty post type list); prepare the REST session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "MIXED_MIGRATION_CENTRE_BASE_URL", ["mixed_migration_centre", "base_url"], config,
            default="https://mixedmigration.org").rstrip("/")
        self.api_base = f"{self.base_url}/wp-json/wp/v2"
        self.post_types = _parse_post_types(get_config_variable(
            "MIXED_MIGRATION_CENTRE_POST_TYPES", ["mixed_migration_centre", "post_types"], config,
            default=DEFAULT_POST_TYPES))
        if not self.post_types:
            raise RuntimeError("MIXED_MIGRATION_CENTRE_POST_TYPES is empty. Refusing to start.")
        raw = (get_config_variable(
            "MIXED_MIGRATION_CENTRE_PROMO_EXCLUDE", ["mixed_migration_centre", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE) or "").strip()
        if raw.lower() == "off":
            raw = ""
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw else None
        except re.error as exc:
            raise RuntimeError(f"MIXED_MIGRATION_CENTRE_PROMO_EXCLUDE is not a valid regex ({exc}): "
                               f"{raw!r}. Refusing to start.")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "application/json, */*"})
        self.counts = {}            # items in the window per post type, last fetch

    # ------------------------------------------------------------------ #
    # REST
    # ------------------------------------------------------------------ #

    def _get(self, url, params, label):
        """
        Input:  request URL, query params, a label for logs.
        Process: GET with the REST session. HTTP 400 (past the last page) is
                 an empty list; a challenge page, another HTTP error or a
                 non-JSON body is None.
        Output: (parsed JSON, [] or None; total from X-WP-Total or None).
        """
        try:
            resp = self.session.get(url, params=params, timeout=90)
        except Exception as exc:  # noqa: BLE001
            self.log("error", f"Failed to fetch {label}: {exc}")
            return None, None
        if resp.status_code == 400:
            return [], 0
        if _is_challenge(resp):
            self.log("error", f"{label}: bot-protection challenge (HTTP {resp.status_code}); "
                              "the site refused the plain HTTP client this time.")
            return None, None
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

    def _list_type(self, post_type, after):
        """
        Input:  a REST base and the window start (naive UTC ISO string).
        Process: read every item of that type published after the start,
                 oldest first, one page per request with request_delay
                 between pages. A failure on the first page fails the type; a
                 later failure keeps the pages read.
        Output: list of REST item dicts, or None when nothing could be read.
        """
        items, page = [], 1
        while True:
            params = {"per_page": MAX_PER_PAGE, "page": page, "after": after,
                      "orderby": "date", "order": "asc", "_fields": LISTING_FIELDS}
            batch, _total = self._get(f"{self.api_base}/{post_type}", params,
                                      f"{post_type} page {page}")
            if not isinstance(batch, list):
                if page == 1:
                    return None
                self.log("warning", f"{post_type} page {page} failed; using the {len(items)} items already read.")
                return items
            items.extend(batch)
            if len(batch) < MAX_PER_PAGE:
                return items
            page += 1
            time.sleep(self.request_delay)

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: list the window for each configured post type,
                 request_delay apart; a type that fails is logged and left
                 out of this cycle.
        Output: list of REST item dicts, or None when every type failed.
        """
        after = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).strftime("%Y-%m-%dT%H:%M:%S")
        items, ok, self.counts = [], 0, {}
        for n, post_type in enumerate(self.post_types):
            if n:
                time.sleep(self.request_delay)
            batch = self._list_type(post_type, after)
            if batch is None:
                self.counts[post_type] = "failed"
                continue
            ok += 1
            self.counts[post_type] = len(batch)
            items.extend(batch)
        return items if ok else None

    def item_url(self, item):
        """Input: a REST item. Output: its link ("" when missing)."""
        return item.get("link") or ""

    def item_published(self, item):
        """Input: a REST item. Output: ISO 8601 date, or None."""
        return _published_iso(item)

    def is_promotion(self, item):
        """
        Input:  a REST item.
        Process: test the promotion regex against the title and the URL slug
                 with hyphens read as spaces.
        Output: True for a publisher promotion item.
        """
        if self.promo_re is None:
            return False
        slug = _slug(self.item_url(item)).replace("-", " ")
        return bool(self.promo_re.search(_title(item)) or self.promo_re.search(slug))

    def skip_reason(self, item):
        """
        Input:  a REST item.
        Process: no title, a publisher promotion item, then the kit's checks
                 (no URL, freshness), then an item with no body at all.
        Output: a reason string, or None when the item may be written.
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
        Input:  a REST item.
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
        """Input: the fetched items. Output: items in the window per post type, for the log."""
        parts = ", ".join(f"{k}: {v}" for k, v in self.counts.items())
        return f"{_window_days()}-day window ({parts})"

    def startup_check(self):
        """
        Input:  none.
        Process: probe the first post type for its site-wide total
                 (informational, non-fatal).
        Output: None.
        """
        url = f"{self.api_base}/{self.post_types[0]}"
        _data, total = self._get(url, {"per_page": 1, "_fields": "id"}, "probe")
        if total is None:
            self.log("error", f"REST endpoint {url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"REST endpoint reachable: {total} {self.post_types[0]} items site-wide; "
                             f"post types {','.join(self.post_types)}.")


if __name__ == "__main__":
    try:
        sys.exit(MixedMigrationCentreConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
