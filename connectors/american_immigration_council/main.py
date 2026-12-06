"""
American Immigration Council OpenCTI connector.

External-import connector that ingests research, fact sheets, blog posts and
press releases from https://www.americanimmigrationcouncil.org as OpenCTI
Reports, one per article, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress REST API, one listing per post type
  (AMERICAN_IMMIGRATION_COUNCIL_POST_TYPES, default "blog,report,posts"):
  /wp-json/wp/v2/blog (blog), /report (research reports, fact sheets, local
  spotlights) and /posts (press releases, case studies, news analysis). The
  site's RSS feed carries only the "posts" type, so it is not used.
- content.rendered holds the full article HTML, so one listing request per
  post type is enough; the article page is never loaded.
- Window: each poll reads only the entries published inside the freshness
  window (CONNECTOR_MAX_AGE_DAYS; REST "after"), oldest first. Older entries
  could never be written (the gate rejects them), so no cursor is kept; the
  Report id check makes re-reading the window safe.
- The site's CDN answers bursts with an HTTP 429 challenge; requests are
  request_delay apart, a 429 is retried twice (30 s, 60 s), and a post type
  that still fails does not stop the others.
- The publisher's own impact reports, fundraising, event and job posts are
  skipped by a title/slug regex (AMERICAN_IMMIGRATION_COUNCIL_PROMO_EXCLUDE).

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
MAX_PAGES = 20                  # safety cap per post type and poll
MIN_VALID_YEAR = 2000           # older dates are treated as placeholders (undated)
DEFAULT_POST_TYPES = "blog,report,posts"
RETRY_429_WAITS = (30, 60)      # seconds to wait before each retry of an HTTP 429

# Fields of the listing request (full content included; no second request).
LISTING_FIELDS = "id,type,link,title,date_gmt,modified_gmt,excerpt,content,yoast_head_json.description"

# Elements removed from the article HTML before it goes into the PDF.
STRIP_SELECTORS = ["script", "style", "iframe", "noscript", "form"]

# Default promotion rule: the publisher's own impact reports, fundraising,
# event and job posts. Matched case-insensitively against the title and the
# URL slug with hyphens read as spaces. Override with
# AMERICAN_IMMIGRATION_COUNCIL_PROMO_EXCLUDE; "off" turns the rule off (an
# empty value falls back to this default).
DEFAULT_PROMO_EXCLUDE = (
    r"impact (snapshot|report)|(end[- ]of[- ]year|mid[- ]year) (impact )?report|"
    r"\bdonat(e|ion|ions)\b|\bgala\b|\bwebinar\b|\bjob (opening|posting)s?\b|"
    r"we.re hiring|^(event|join us)\b"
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
    return " ".join(html_mod.unescape(no_tags).split())


def _clean_body(value):
    """
    Input:  article HTML from content.rendered (or None).
    Process: parse it and remove STRIP_SELECTORS elements.
    Output: (cleaned HTML, plain text); ("", "") when empty.
    """
    if not value:
        return "", ""
    soup = BeautifulSoup(value, "lxml")
    for sel in STRIP_SELECTORS:
        for el in soup.select(sel):
            el.decompose()
    body = soup.body or soup
    inner = "".join(str(c) for c in body.contents)
    return inner, " ".join(body.get_text(" ", strip=True).split())


def _published_iso(entry):
    """
    Input:  a REST entry dict.
    Process: date_gmt, else modified_gmt (both naive UTC); a year below
             MIN_VALID_YEAR or an unparseable value counts as no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    for key in ("date_gmt", "modified_gmt"):
        raw = entry.get(key)
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(raw)
        except (TypeError, ValueError):
            continue
        if dt.year >= MIN_VALID_YEAR:
            return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    return None


def _title(entry):
    """Input: a REST entry dict. Output: plain text of title.rendered ("" when missing)."""
    return _strip_html((entry.get("title") or {}).get("rendered", ""))


def _description(entry):
    """
    Input:  a REST entry dict.
    Process: the excerpt, else the SEO description; capped at MAX_DESCRIPTION_CHARS.
    Output: description string ("" when neither is present).
    """
    text = _strip_html((entry.get("excerpt") or {}).get("rendered", ""))
    if not text:
        yoast = entry.get("yoast_head_json") if isinstance(entry.get("yoast_head_json"), dict) else {}
        text = _strip_html(yoast.get("description") or "")
    return text[:MAX_DESCRIPTION_CHARS]


def _slug(url):
    """Input: an article URL. Output: its last path segment."""
    return urlparse(url or "").path.rstrip("/").rsplit("/", 1)[-1]


def _parse_types(value):
    """
    Input:  the POST_TYPES setting (e.g. "blog,report").
    Process: split on commas, keep REST-safe names, drop duplicates.
    Output: list of post type names (the default list when none are valid).
    """
    out = []
    for part in str(value or "").split(","):
        part = part.strip().lower()
        if re.fullmatch(r"[a-z0-9_-]+", part) and part not in out:
            out.append(part)
    return out or DEFAULT_POST_TYPES.split(",")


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


class AmericanImmigrationCouncilConnector(ReportConnector):
    """
    Input:  config.yml / environment settings.
    Process: mirrors American Immigration Council publications into Reports
             (source parts only; the kit does the rest).
    Output: a ReportConnector.
    """

    NAME = "American Immigration Council"
    AUTHOR_DESCRIPTION = ("American Immigration Council. Washington, D.C. nonprofit that "
                          "advocates for immigrants and a more open immigration system "
                          "(pro-immigration); research, fact sheets and litigation. Source "
                          "organization for ingested reports.")
    FILE_PREFIX = "aic"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on americanimmigrationcouncil.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the REST session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "AMERICAN_IMMIGRATION_COUNCIL_BASE_URL", ["american_immigration_council", "base_url"],
            config, default="https://www.americanimmigrationcouncil.org").rstrip("/")
        self.api_base = f"{self.base_url}/wp-json/wp/v2"
        self.post_types = _parse_types(get_config_variable(
            "AMERICAN_IMMIGRATION_COUNCIL_POST_TYPES", ["american_immigration_council", "post_types"],
            config, default=DEFAULT_POST_TYPES))
        raw = get_config_variable(
            "AMERICAN_IMMIGRATION_COUNCIL_PROMO_EXCLUDE", ["american_immigration_council", "promo_exclude"],
            config, default=DEFAULT_PROMO_EXCLUDE)
        raw = (raw or "").strip() or DEFAULT_PROMO_EXCLUDE
        if raw.lower() == "off":
            raw = ""  # rule turned off
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw else None
        except re.error as exc:
            raise RuntimeError(f"AMERICAN_IMMIGRATION_COUNCIL_PROMO_EXCLUDE is not a valid regex "
                               f"({exc}): {raw!r}. Refusing to start.")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "application/json, */*"})
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # REST
    # ------------------------------------------------------------------ #

    def _get(self, url, params, label):
        """
        Input:  request URL, query params, a label for logs.
        Process: GET with the REST session; an HTTP 429 (CDN burst challenge)
                 is retried after RETRY_429_WAITS. HTTP 400 (past the last
                 page) is an empty list; any other failure is None.
        Output: (parsed JSON or None, total from X-WP-Total or None).
        """
        resp = None
        for wait in (0,) + RETRY_429_WAITS:
            if wait:
                self.log("warning", f"{label} returned HTTP 429; retrying in {wait} s.")
                time.sleep(wait)
            try:
                resp = self.session.get(url, params=params, timeout=90)
            except Exception as exc:  # noqa: BLE001
                self.log("error", f"Failed to fetch {label}: {exc}")
                return None, None
            if resp.status_code != 429:
                break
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

    def _list_type(self, post_type, after):
        """
        Input:  a REST post type and the window start ("YYYY-MM-DDTHH:MM:SS").
        Process: read every entry of that type published after the start,
                 oldest first, one page per request (request_delay apart).
        Output: list of entry dicts, or None when the first page failed (a
                later failure keeps the pages read).
        """
        entries = []
        for page in range(1, MAX_PAGES + 1):
            if page > 1:
                time.sleep(self.request_delay)
            params = {"per_page": MAX_PER_PAGE, "page": page, "after": after,
                      "orderby": "date", "order": "asc", "_fields": LISTING_FIELDS}
            batch, _total = self._get(f"{self.api_base}/{post_type}", params, f"{post_type} page {page}")
            if not isinstance(batch, list):
                return None if page == 1 else entries
            entries.extend(e for e in batch if isinstance(e, dict))
            if len(batch) < MAX_PER_PAGE:
                break
        return entries

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: list each post type inside the freshness window
                 (request_delay between types); merge oldest first, one item
                 per link.
        Output: list of entry dicts, or None when every post type failed.
        """
        after = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).strftime("%Y-%m-%dT%H:%M:%S")
        items, seen, per_type, failed = [], set(), {}, []
        for n, post_type in enumerate(self.post_types):
            if n:
                time.sleep(self.request_delay)
            entries = self._list_type(post_type, after)
            if entries is None:
                failed.append(post_type)
                continue
            per_type[post_type] = len(entries)
            for entry in entries:
                link = entry.get("link") or ""
                if link and link in seen:
                    continue
                seen.add(link)
                items.append(entry)
        if len(failed) == len(self.post_types):
            return None
        items.sort(key=lambda e: e.get("date_gmt") or "")
        self.last_stats = {"per_type": per_type, "failed": failed}
        return items

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: an entry dict. Output: its link ("" when missing)."""
        return item.get("link") or ""

    def item_published(self, item):
        """Input: an entry dict. Output: ISO 8601 date, or None."""
        return _published_iso(item)

    def is_promotion(self, item):
        """
        Input:  an entry dict.
        Process: test the promotion regex against the title and against the
                 URL slug with hyphens read as spaces.
        Output: True when the entry is a publisher promotion post.
        """
        if self.promo_re is None:
            return False
        slug = _slug(self.item_url(item)).replace("-", " ")
        return bool(self.promo_re.search(_title(item)) or self.promo_re.search(slug))

    def skip_reason(self, item):
        """
        Input:  an entry dict.
        Process: a publisher promotion first, then the kit's checks (no URL,
                 freshness).
        Output: a reason string, or None when the entry may be written.
        """
        if self.is_promotion(item):
            return "publisher promotion"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  an entry dict.
        Process: title, description, cleaned article HTML and its plain text.
        Output: Article.
        """
        url = item.get("link") or ""
        body, text = _clean_body((item.get("content") or {}).get("rendered", ""))
        return Article(
            url=url,
            title=_title(item) or url,
            published=_published_iso(item),
            summary=_description(item),
            html=body,
            text=text,
        )

    def describe_cycle(self, items):
        """Input: the entries. Output: per-type counts in the window, for the log."""
        s = self.last_stats
        parts = ", ".join(f"{t} {c}" for t, c in (s.get("per_type") or {}).items())
        failed = s.get("failed") or []
        return (f"{_window_days()}-day window: {parts or 'none'}"
                + (f"; failed: {','.join(failed)}" if failed else ""))

    def startup_check(self):
        """
        Input:  none.
        Process: probe the first post type for its site-wide total
                 (informational, non-fatal).
        Output: None.
        """
        first = self.post_types[0]
        _data, total = self._get(f"{self.api_base}/{first}", {"per_page": 1, "_fields": "id"}, "probe")
        if total is None:
            self.log("error", f"REST endpoint {self.api_base}/{first} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"REST endpoint reachable: {total} '{first}' entries site-wide; "
                             f"post types {','.join(self.post_types)}, window {_window_days()} days.")


if __name__ == "__main__":
    try:
        sys.exit(AmericanImmigrationCouncilConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
