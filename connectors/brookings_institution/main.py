"""
Brookings Institution OpenCTI connector.

External-import connector that ingests articles from https://www.brookings.edu
as OpenCTI Reports, one per article, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress REST API custom post type ``article``
  (/wp-json/wp/v2/article). A lightweight listing pass (``_fields``) reads
  every article in the freshness window. All topics are kept by default;
  BROOKINGS_INSTITUTION_TOPIC_IDS (comma-separated topic ids) narrows this
  client-side, because the site ignores server-side topic filters. Topic ids
  are read from ``acf.helper_taxonomies.topics``.
- Each kept article is then re-fetched on its own for the full ACF content.
  The body is not in ``content.rendered``; it is the HTML of the
  ``layout_wysiwyg`` blocks in ``acf.page_layout``.
- Skipped: podcasts, videos, and entries with no ACF body (links to pieces
  published on other sites carry none).
- Window: each poll reads only the articles published inside the freshness
  window (CONNECTOR_MAX_AGE_DAYS), oldest first. Older articles could never
  be written (the gate rejects them), so no cursor is kept; the Report id
  check makes re-reading the window safe.
- Description: the article excerpt when the API exposes one, else the SEO
  description (yoast_head_json).

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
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
MIN_VALID_YEAR = 2000           # older dates are treated as placeholders (undated)

# Fields for the lightweight listing pass: no body, only what the topic and
# podcast filters need (nested ACF fields are selected individually).
LISTING_FIELDS = ("id,title,link,date_gmt,modified_gmt,class_list,"
                  "acf.helper_taxonomies,acf.details.article_parent_type")
PODCAST_CLASS = "article-type-podcast"   # class_list marker of a podcast entry
VIDEO_CLASS = "article-type-video"       # class_list marker of a video entry


def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, trim (no whitespace collapsing,
             so titles keep their exact source form).
    Output: plain text.
    """
    if not value:
        return ""
    return html_mod.unescape(re.sub(r"<[^>]+>", "", value)).strip()


def _plain_text(value):
    """
    Input:  article HTML (or None).
    Process: replace tags with spaces, decode entities, collapse whitespace.
    Output: plain text of the article body.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return " ".join(html_mod.unescape(no_tags).split())


def _acf(article, key):
    """
    Input:  a REST article dict and an ACF group name.
    Process: read acf[key] defensively (ACF groups can be False or absent).
    Output: dict ({} when missing or not a dict).
    """
    acf = article.get("acf") if isinstance(article.get("acf"), dict) else {}
    value = acf.get(key)
    return value if isinstance(value, dict) else {}


def _topics(article):
    """
    Input:  a REST article dict (listing or full).
    Process: read the topic ids from acf.helper_taxonomies.topics, or from a
             top-level "topics" list when the API exposes one; ids may be
             ints or numeric strings.
    Output: set of int topic ids.
    """
    ids = set()
    for source in (_acf(article, "helper_taxonomies").get("topics"), article.get("topics")):
        if not isinstance(source, list):
            continue
        for value in source:
            try:
                ids.add(int(value))
            except (TypeError, ValueError):
                continue
    return ids


def _parse_topic_ids(value):
    """
    Input:  the BROOKINGS_INSTITUTION_TOPIC_IDS setting (e.g. "69,45"), or empty.
    Process: split on commas; keep the numeric ids.
    Output: set of int topic ids (empty set = all topics).
    """
    ids = set()
    for part in str(value or "").split(","):
        part = part.strip()
        if part.isdigit():
            ids.add(int(part))
    return ids


def _in_topics(article, topic_ids):
    """
    Input:  a REST article dict; the wanted topic ids (empty = all).
    Process: with no topic ids every article matches; otherwise the article
             must carry at least one of them.
    Output: True when the article is in scope.
    """
    return not topic_ids or bool(topic_ids & _topics(article))


def _is_podcast(article):
    """
    Input:  a REST article dict.
    Process: a podcast is marked either by acf.details.article_parent_type
             "podcast" or by the "article-type-podcast" class.
    Output: True for a podcast entry.
    """
    parent_type = _acf(article, "details").get("article_parent_type", "")
    if isinstance(parent_type, str) and parent_type.lower() == "podcast":
        return True
    return PODCAST_CLASS in (article.get("class_list") or [])


def _is_video(article):
    """
    Input:  a REST article dict.
    Process: a video is marked by acf.details.article_parent_type "video" or
             by the "article-type-video" class.
    Output: True for a video entry.
    """
    parent_type = _acf(article, "details").get("article_parent_type", "")
    if isinstance(parent_type, str) and parent_type.lower() == "video":
        return True
    return VIDEO_CLASS in (article.get("class_list") or [])


def _media_kind(article):
    """
    Input:  a REST article dict.
    Process: podcast first, then video.
    Output: "podcast", "video", or "" for a written article.
    """
    if _is_podcast(article):
        return "podcast"
    if _is_video(article):
        return "video"
    return ""


def _extract_content(article):
    """
    Input:  a full REST article dict.
    Process: join the HTML of the layout_wysiwyg blocks in acf.page_layout,
             in page order; other block types (images, related content,
             author boxes) are left out.
    Output: article body HTML ("" when there is none).
    """
    acf = article.get("acf") if isinstance(article.get("acf"), dict) else {}
    page_layout = acf.get("page_layout") or []
    if not isinstance(page_layout, list):
        return ""
    body_parts = []
    for block in page_layout:
        if not isinstance(block, dict):
            continue
        if block.get("acf_fc_layout") == "layout_wysiwyg":
            content = (block.get("component_wysiwyg") or {}).get("content", "")
            if content:
                body_parts.append(content)
    return "\n".join(body_parts)


def _published_iso(article):
    """
    Input:  a REST article dict.
    Process: date_gmt, else modified_gmt (both naive UTC); a year below
             MIN_VALID_YEAR or an unparseable value counts as no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    for key in ("date_gmt", "modified_gmt"):
        raw = article.get(key)
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(raw)
        except (TypeError, ValueError):
            continue
        if dt.year >= MIN_VALID_YEAR:
            return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    return None


def _post_title(article):
    """
    Input:  a REST article dict.
    Process: plain text of title.rendered.
    Output: title string ("" when missing).
    """
    return _strip_html((article.get("title") or {}).get("rendered", ""))


def _build_description(article):
    """
    Input:  a full REST article dict.
    Process: the excerpt when the API exposes one, else the SEO description
             from yoast_head_json; capped at MAX_DESCRIPTION_CHARS.
    Output: description string ("" when neither is present).
    """
    excerpt = _strip_html((article.get("excerpt") or {}).get("rendered", ""))
    if not excerpt:
        yoast = article.get("yoast_head_json") if isinstance(article.get("yoast_head_json"), dict) else {}
        excerpt = _strip_html(yoast.get("description") or yoast.get("og_description") or "")
    return excerpt[:MAX_DESCRIPTION_CHARS]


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


class BrookingsInstitutionConnector(ReportConnector):
    """Mirrors Brookings articles into Reports (source parts only)."""

    NAME = "Brookings Institution"
    AUTHOR_DESCRIPTION = ("American research group and think tank founded in 1916. "
                          "Source organization for ingested reports.")
    FILE_PREFIX = "brookings"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on brookings.edu"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; prepare the REST session and the
                 per-cycle counter used in the run log.
        Output: None.
        """
        self.base_url = get_config_variable(
            "BROOKINGS_INSTITUTION_BASE_URL", ["brookings_institution", "base_url"], config,
            default="https://www.brookings.edu").rstrip("/")
        self.api_url = f"{self.base_url}/wp-json/wp/v2/article"
        self.per_page = get_config_variable(
            "BROOKINGS_INSTITUTION_PER_PAGE", ["brookings_institution", "per_page"], config,
            isNumber=True, default=MAX_PER_PAGE)
        if self.per_page > MAX_PER_PAGE or self.per_page < 1:
            self.per_page = MAX_PER_PAGE
        self.topic_ids = _parse_topic_ids(get_config_variable(
            "BROOKINGS_INSTITUTION_TOPIC_IDS", ["brookings_institution", "topic_ids"], config,
            default=""))
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "application/json, */*"})
        self.listed = 0         # articles in the window (all topics), last fetch

    # ------------------------------------------------------------------ #
    # REST
    # ------------------------------------------------------------------ #

    def _get(self, url, params, label):
        """
        Input:  request URL, query params, a label for logs.
        Process: GET with the REST session. HTTP 400 (past the last page) is
                 an empty list; any other failure is None.
        Output: (parsed JSON, [] or None; total from X-WP-Total or None).
        """
        try:
            resp = self.session.get(url, params=params, timeout=90)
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

    def _list_window(self, now=None):
        """
        Input:  now (for tests).
        Process: read the listing of every article published inside the
                 freshness window, oldest first, one page per request with
                 request_delay between requests. A failure on the first page
                 fails the listing; a later failure keeps the pages read.
        Output: list of listing dicts, or None when nothing could be read.
        """
        after = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).strftime("%Y-%m-%dT%H:%M:%S")
        listings, page = [], 1
        while True:
            params = {"per_page": self.per_page, "page": page, "after": after,
                      "orderby": "date", "order": "asc", "_fields": LISTING_FIELDS}
            batch, _total = self._get(self.api_url, params, f"listing page {page}")
            if not isinstance(batch, list):
                if page == 1:
                    return None
                self.log("warning", f"Listing page {page} failed; using the {len(listings)} articles already read.")
                return listings
            listings.extend(batch)
            if len(batch) < self.per_page:
                return listings
            page += 1
            time.sleep(self.request_delay)

    def _fetch_full_article(self, article_id):
        """
        Input:  a WordPress article id.
        Process: GET the single article (full ACF content).
        Output: article dict, or None on failure.
        """
        data, _total = self._get(f"{self.api_url}/{article_id}", None, f"full article {article_id}")
        return data if isinstance(data, dict) and data else None

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: list the window, keep the articles in the topic scope
                 (all topics by default), re-fetch each written article (not a
                 podcast or video) for its full content (request_delay
                 apart). An article whose re-fetch fails is kept as its
                 listing with an "error" key, so it is skipped this poll and
                 retried on the next.
        Output: list of article dicts, or None when the listing failed.
        """
        listings = self._list_window(now)
        if listings is None:
            return None
        self.listed = len(listings)
        items, fetched = [], 0
        for listing in listings:
            if not _in_topics(listing, self.topic_ids):
                continue
            if _media_kind(listing):
                items.append(listing)       # skipped as podcast/video; no re-fetch needed
                continue
            if fetched:
                time.sleep(self.request_delay)
            fetched += 1
            full = self._fetch_full_article(listing.get("id"))
            items.append(full if full is not None else dict(listing, error="full article fetch failed"))
        return items

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: an article dict. Output: its link ("" when missing)."""
        return item.get("link") or ""

    def item_published(self, item):
        """Input: an article dict. Output: ISO 8601 date, or None."""
        return _published_iso(item)

    def skip_reason(self, item):
        """
        Input:  an article dict.
        Process: a failed re-fetch, a podcast or video, or no ACF body first, then the
                 kit's checks (no URL, freshness).
        Output: a reason string, or None when the article may be written.
        """
        if item.get("error"):
            return item["error"]
        kind = _media_kind(item)
        if kind:
            return kind
        if not _extract_content(item):
            return "no ACF content"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  a full article dict.
        Process: title, description, article body HTML and its plain text.
        Output: Article.
        """
        url = item.get("link") or ""
        body = _extract_content(item)
        return Article(
            url=url,
            title=_post_title(item) or url,
            published=_published_iso(item),
            summary=_build_description(item),
            html=body,
            text=_plain_text(body),
        )

    def describe_cycle(self, items):
        """Input: the kept articles. Output: the window and scope counts, for the log."""
        return (f"{self.listed} articles in the {_window_days()}-day window, "
                f"{len(items)} in scope ({self._scope_label()})")

    def _scope_label(self):
        """Input: none. Output: "all topics" or "topics 69,45" for the log."""
        if not self.topic_ids:
            return "all topics"
        return "topics " + ",".join(str(t) for t in sorted(self.topic_ids))

    def startup_check(self):
        """
        Input:  none.
        Process: probe the endpoint for the site-wide article total
                 (informational, non-fatal).
        Output: None.
        """
        _data, total = self._get(self.api_url, {"per_page": 1, "_fields": "id"}, "probe")
        if total is None:
            self.log("error", f"REST endpoint {self.api_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"REST endpoint reachable: {total} articles site-wide; "
                             f"window {_window_days()} days, {self._scope_label()}.")


if __name__ == "__main__":
    try:
        sys.exit(BrookingsInstitutionConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
