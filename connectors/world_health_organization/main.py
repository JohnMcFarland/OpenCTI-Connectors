"""
World Health Organization OpenCTI connector.

External-import connector that ingests news items from https://www.who.int/news
as OpenCTI Reports, one per item, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Listing: the site's Sitefinity OData API (/api/news/newsitems). It returns
  metadata only (title, URL slug, publication date, news type), never the
  article body. Each poll reads only the items published inside the freshness
  window (CONNECTOR_MAX_AGE_DAYS), oldest first, ODATA_PAGE_SIZE per request
  with CONNECTOR_REQUEST_DELAY seconds between requests. Older items could
  never be written (the gate rejects them), so no cursor is kept; the Report
  id check makes re-reading the window safe.
- Article URL: {base_url}/news/item{ItemDefaultUrl}.
- Scope: every news type except recruitment notices (EXCLUDED_NEWS_TYPES).
- Body: the article page is fetched with a plain HTTP GET (it is server-side
  rendered) and the article container is taken from it (the first
  ARTICLE_CONTENT_SELECTORS match, with STRIP_SELECTORS removed). A page that
  cannot be loaded, or has no article container, is skipped and retried on
  the next poll while it is still inside the window.
- Description: the page's meta description (the API has no summary field).

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import Article, ReportConnector, report_id  # noqa: E402

# Browser User-Agent for the API and page client (the origin is CDN-fronted).
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# Items per OData request (the API default page size).
ODATA_PAGE_SIZE = 50

# Fields read from the OData API. The API has no summary or body field.
ODATA_FIELDS = "Title,ItemDefaultUrl,PublicationDateAndTime,NewsType"

# News types that are not reporting (recruitment notices); skipped.
EXCLUDED_NEWS_TYPES = ("Employment",)

# Article content selectors on the article page (tried in order).
ARTICLE_CONTENT_SELECTORS = [
    ".sf-detail-body-wrapper",
    ".article-body",
    ".content-area",
    "[itemprop='articleBody']",
    "article",
    "main",
]

# Page furniture removed from the article container before it goes into the PDF.
STRIP_SELECTORS = [
    ".sf-share-block",
    ".social-share",
    ".related-posts",
    ".sidebar",
    "nav",
    "footer",
    ".comments",
    "script",
    "style",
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
    return re.sub(r"\s+", " ", html_mod.unescape(no_tags)).strip()


def _published_iso(item):
    """
    Input:  an OData news item.
    Process: parse PublicationDateAndTime (with or without a zone; naive
             values are UTC) and normalise to UTC.
    Output: ISO 8601 string with +00:00, or None when missing or unparseable.
    """
    raw = item.get("PublicationDateAndTime")
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except (TypeError, ValueError, AttributeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _item_url(base_url, item):
    """
    Input:  the site root and an OData news item.
    Process: prefix the item's ItemDefaultUrl ("/<slug>") with /news/item.
    Output: the article URL, or "" when the item has no ItemDefaultUrl.
    """
    slug = item.get("ItemDefaultUrl") or ""
    if not slug:
        return ""
    if not slug.startswith("/"):
        slug = "/" + slug
    return f"{base_url}/news/item{slug}"


def _extract_article(page_html):
    """
    Input:  the full HTML of an article page.
    Process: take the first ARTICLE_CONTENT_SELECTORS match, remove the
             STRIP_SELECTORS furniture from it, and read the page's meta
             description (name="description", else og:description).
    Output: dict {html, text, summary}, or None when no article container
            is found.
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    content = None
    for selector in ARTICLE_CONTENT_SELECTORS:
        content = soup.select_one(selector)
        if content:
            break
    if not content:
        return None
    for sel in STRIP_SELECTORS:
        for el in content.select(sel):
            el.decompose()
    meta = (soup.select_one("meta[name='description']")
            or soup.select_one("meta[property='og:description']"))
    summary = _strip_html(meta.get("content", "")) if meta else ""
    return {
        "html": str(content),
        "text": re.sub(r"\s+", " ", content.get_text(" ", strip=True)).strip(),
        "summary": summary,
    }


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


class WorldHealthOrganizationConnector(ReportConnector):
    """Mirrors WHO news items into Reports (source parts only)."""

    NAME = "World Health Organization"
    AUTHOR_DESCRIPTION = ("The World Health Organization (WHO) is a specialized agency "
                          "of the United Nations responsible for international public "
                          "health. Source organization for ingested reports.")
    FILE_PREFIX = "who"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on who.int"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "WORLD_HEALTH_ORGANIZATION_BASE_URL", ["world_health_organization", "base_url"], config,
            default="https://www.who.int").rstrip("/")
        self.api_url = f"{self.base_url}/api/news/newsitems"
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "application/json, */*"})

    # ------------------------------------------------------------------ #
    # OData listing
    # ------------------------------------------------------------------ #

    def _get_page(self, params, label):
        """
        Input:  OData query params; a label for logs.
        Process: GET the news items endpoint and read its JSON body.
        Output: the response dict, or None on any request, HTTP or JSON error.
        """
        try:
            resp = self.session.get(self.api_url, params=params, timeout=90)
        except Exception as exc:  # noqa: BLE001 - the caller decides
            self.log("error", f"Failed to fetch {label}: {exc}")
            return None
        if resp.status_code != 200:
            self.log("error", f"{label} returned HTTP {resp.status_code}.")
            return None
        try:
            data = resp.json()
        except ValueError as exc:
            self.log("error", f"{label} returned a non-JSON body: {exc}")
            return None
        return data if isinstance(data, dict) else None

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: read every item published inside the freshness window,
                 oldest first, ODATA_PAGE_SIZE per request ($skip paging)
                 with request_delay between requests. A failure on the
                 first page fails the fetch; a later failure keeps the
                 pages already read.
        Output: list of OData item dicts, or None when nothing could be read.
        """
        since = ((now or datetime.now(timezone.utc))
                 - timedelta(days=_window_days())).strftime("%Y-%m-%dT%H:%M:%SZ")
        items, skip = [], 0
        while True:
            params = {
                "$orderby": "PublicationDateAndTime asc",
                "$filter": f"PublicationDateAndTime ge {since}",
                "$top": str(ODATA_PAGE_SIZE),
                "$skip": str(skip),
                "$select": ODATA_FIELDS,
            }
            data = self._get_page(params, f"skip={skip}")
            batch = data.get("value") if data is not None else None
            if not isinstance(batch, list):
                if skip == 0:
                    return None
                self.log("warning", f"Page at skip={skip} failed; using the {len(items)} items already read.")
                return items
            items.extend(batch)
            if len(batch) < ODATA_PAGE_SIZE:
                return items
            skip += len(batch)
            time.sleep(self.request_delay)

    # ------------------------------------------------------------------ #
    # Article page
    # ------------------------------------------------------------------ #

    def _load_page(self, item):
        """
        Input:  an OData item.
        Process: once per item, GET its article page and extract the body;
                 the result (or the error) is kept on the item.
        Output: the extracted dict {html, text, summary}, or None on failure
                (item["error"] then holds the reason).
        """
        if "page" in item or "error" in item:
            return item.get("page")
        url = self.item_url(item)
        try:
            resp = self.session.get(url, timeout=60, headers={"Accept": "text/html"})
        except Exception as exc:  # noqa: BLE001 - retried next poll
            item["error"] = f"{type(exc).__name__}: {exc}"
            return None
        if resp.status_code != 200:
            item["error"] = f"HTTP {resp.status_code}"
            return None
        page = _extract_article(resp.text)
        if page is None:
            item["error"] = "no article content container"
            return None
        item["page"] = page
        return page

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: an OData item. Output: its article URL ("" when missing)."""
        return _item_url(self.base_url, item)

    def item_published(self, item):
        """Input: an OData item. Output: ISO 8601 date, or None."""
        return _published_iso(item)

    def skip_reason(self, item):
        """
        Input:  an OData item.
        Process: the news-type exclusion, then the kit's checks (no URL,
                 freshness); with OpenCTI connected, an item whose Report
                 already exists is passed on (the kit counts it as present)
                 without loading its page; otherwise the article page is
                 loaded, and a page that cannot be read is skipped.
        Output: a reason string, or None when the item may be written.
        """
        news_type = item.get("NewsType") or ""
        if news_type in EXCLUDED_NEWS_TYPES:
            return f"excluded news type ({news_type})"
        why = super().skip_reason(item)
        if why:
            return why
        if self.helper is not None:
            try:
                if self.helper.api.report.read(id=report_id(self.item_url(item))) is not None:
                    return None
            except Exception as exc:  # noqa: BLE001 - retried next poll
                return f"report lookup failed ({exc})"
        if self._load_page(item) is None:
            return f"article page unavailable ({item.get('error')})"
        return None

    def build_article(self, item):
        """
        Input:  an OData item.
        Process: the API title; the cleaned article HTML, its text and the
                 meta description from the article page (loaded here when
                 skip_reason has not loaded it already).
        Output: Article.
        """
        url = self.item_url(item)
        page = self._load_page(item) or {"html": "", "text": "", "summary": ""}
        return Article(
            url=url,
            title=_strip_html(item.get("Title") or "") or url,
            published=_published_iso(item),
            summary=page["summary"],
            html=page["html"],
            text=page["text"],
        )

    def describe_cycle(self, items):
        """Input: the fetched items. Output: counts per news type, for the log."""
        counts = Counter(i.get("NewsType") or "unknown" for i in items)
        return "news types: %s" % dict(sorted(counts.items()))

    def startup_check(self):
        """Input: none. Process: probe the API item count once (non-fatal). Output: None."""
        data = self._get_page({"$count": "true", "$top": "1", "$select": ODATA_FIELDS}, "probe")
        if data is None:
            self.log("error", f"OData endpoint {self.api_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"OData endpoint reachable: {data.get('@odata.count')} news items; "
                             f"window {_window_days()} days.")


if __name__ == "__main__":
    try:
        sys.exit(WorldHealthOrganizationConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
