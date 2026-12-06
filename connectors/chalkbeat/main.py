"""
Chalkbeat OpenCTI connector.

External-import connector that ingests new articles from
https://www.chalkbeat.org as OpenCTI Reports, one per article, each with a
PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Index: the site's Queryly search API (api.queryly.com/json.aspx, the same
  public key the site search uses). It returns the whole article corpus
  newest first, in batches of up to 100. Each poll reads batches until it
  passes the freshness window (CONNECTOR_MAX_AGE_DAYS), so no cursor is kept;
  the Report id check makes re-reading the window safe.
- Article page: for every index entry inside the window, the article page is
  loaded with a plain HTTP client (no browser). Metadata comes from the
  og: meta tags and JSON-LD; the body from the Arc Publishing selectors
  (.article-body-wrapper, .body-paragraph, article) with ads, newsletter,
  related-story, share and comment blocks removed.
- Scope: the site's own event promotions (virtual events, panels, RSVP
  invitations) are skipped by a title rule.

Targets pycti==6.9.13. ASCII only.
"""

import html
import json
import os
import re
import sys
import time
from datetime import datetime, timezone

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import Article, ReportConnector  # noqa: E402

# Browser-like User-Agent for the index and page requests.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

QUERYLY_ENDPOINT = "https://api.queryly.com/json.aspx"
SITE_SEARCH_ID = "12a8b884283a4e73"     # public id the chalkbeat.org search box sends (not a secret)
QUERYLY_BATCH_SIZE = 100        # largest batch the index returns
MAX_INDEX_BATCHES = 10          # hard stop for one poll (1,000 index entries)
INDEX_MARGIN_DAYS = 1           # index dates can trail the page date; load a day more
MIN_VALID_YEAR = 2000           # older dates count as undated

# Arc Publishing content selectors (tried in order).
ARTICLE_CONTENT_SELECTORS = [
    ".article-body-wrapper",
    ".body-paragraph",
    "article",
]

# Blocks removed from the article body before it goes into the PDF.
STRIP_SELECTORS = [
    ".ad-container",
    ".newsletter-signup",
    ".related-stories",
    ".social-share",
    ".comments-section",
    "nav",
    "footer",
    "aside",
]

# The site's own event promotions (not reporting): "Join our virtual event",
# "Join Chalkbeat's ...", "RSVP for ...", "Virtual event: ...", "You're invited".
PROMO_TITLE_RE = re.compile(
    r"\bjoin (?:our|chalkbeat)\b|\brsvp\b|^virtual (?:event|panel)\b|^you.re invited\b",
    re.IGNORECASE)


def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", html.unescape(no_tags)).strip()


def _parse_published(raw):
    """
    Input:  an ISO 8601 date string (a trailing Z is allowed), or None.
    Process: parse; a naive value is UTC; years before MIN_VALID_YEAR or an
             unparseable value count as no date.
    Output: ISO 8601 string in UTC ("...+00:00"), or None.
    """
    if not raw or not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    if dt.year < MIN_VALID_YEAR:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _index_published(entry):
    """
    Input:  a Queryly index entry.
    Process: its pubdateunix (epoch seconds) as a UTC date.
    Output: ISO 8601 string, or None when missing or not a number.
    """
    try:
        ts = int(entry.get("pubdateunix"))
    except (TypeError, ValueError):
        return None
    return _parse_published(datetime.fromtimestamp(ts, tz=timezone.utc).isoformat())


def _index_age_days(entry, now):
    """
    Input:  a Queryly index entry and the current time (epoch seconds).
    Process: age from pubdateunix.
    Output: age in days (float), or None when the entry has no usable date.
    """
    try:
        return (now - int(entry.get("pubdateunix"))) / 86400.0
    except (TypeError, ValueError):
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


def extract_metadata(soup):
    """
    Input:  the parsed article page (BeautifulSoup).
    Process: og:title, og:description, article:published_time; JSON-LD
             headline / datePublished / description fill gaps, and its
             author names give the byline; .b-headline is the last title
             fallback.
    Output: dict with any of title, description, published, byline.
    """
    meta = {}
    og_title = soup.find("meta", property="og:title")
    if og_title and og_title.get("content"):
        meta["title"] = og_title["content"].strip()
    og_desc = soup.find("meta", property="og:description")
    if og_desc and og_desc.get("content"):
        meta["description"] = og_desc["content"].strip()
    pub_time = soup.find("meta", property="article:published_time")
    if pub_time and pub_time.get("content"):
        meta["published"] = pub_time["content"].strip()

    # JSON-LD fills what the meta tags left out.
    for script in soup.find_all("script", type="application/ld+json"):
        try:
            ld = json.loads(script.string or "")
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(ld, list):
            ld = ld[0] if ld else {}
        if not isinstance(ld, dict):
            continue
        if not meta.get("title") and ld.get("headline"):
            meta["title"] = str(ld["headline"]).strip()
        if not meta.get("published") and ld.get("datePublished"):
            meta["published"] = str(ld["datePublished"]).strip()
        if not meta.get("description") and ld.get("description"):
            meta["description"] = str(ld["description"]).strip()
        author = ld.get("author")
        if isinstance(author, dict):
            meta["byline"] = author.get("name", "")
        elif isinstance(author, list) and author:
            names = [a.get("name", "") for a in author if isinstance(a, dict)]
            meta["byline"] = ", ".join(n for n in names if n)

    # Last title fallback: the visible headline.
    if not meta.get("title"):
        headline = soup.select_one(".b-headline")
        if headline:
            meta["title"] = headline.get_text(strip=True)
    return meta


def extract_content(soup):
    """
    Input:  the parsed article page (BeautifulSoup).
    Process: first match of ARTICLE_CONTENT_SELECTORS; remove the
             STRIP_SELECTORS blocks inside it.
    Output: the body element, or None when no selector matched.
    """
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
    return content


def parse_article_page(page_html):
    """
    Input:  the article page HTML.
    Process: parse it; read the metadata and the cleaned body.
    Output: dict {title, description, published, byline, html, text}; html
            and text are "" when no body was found.
    """
    soup = BeautifulSoup(page_html, "lxml")
    meta = extract_metadata(soup)
    content = extract_content(soup)
    body_html = str(content) if content is not None else ""
    meta["html"] = body_html
    meta["text"] = _strip_html(body_html)
    return meta


class ChalkbeatConnector(ReportConnector):
    """Mirrors Chalkbeat articles into Reports (source parts only)."""

    NAME = "Chalkbeat"
    AUTHOR_DESCRIPTION = ("Nonprofit education news organization covering schools "
                          "and education policy across the United States. Source "
                          "organization for ingested reports.")
    FILE_PREFIX = "chalkbeat"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on chalkbeat.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "CHALKBEAT_BASE_URL", ["chalkbeat", "base_url"], config,
            default="https://www.chalkbeat.org").rstrip("/")
        # Empty = the site's own public search key (the one its search box uses).
        self.queryly_key = (get_config_variable(
            "CHALKBEAT_QUERYLY_KEY", ["chalkbeat", "queryly_key"], config,
            default="") or "").strip() or SITE_SEARCH_ID
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "text/html, application/json, */*",
        })
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # Index and pages
    # ------------------------------------------------------------------ #

    def fetch_batch(self, endindex, batchsize=QUERYLY_BATCH_SIZE):
        """
        Input:  index offset and batch size.
        Process: GET one batch from the Queryly index (newest first).
        Output: (list of index entries, total), or (None, None) on any
                fetch, HTTP or JSON error.
        """
        params = {"queryly_key": self.queryly_key, "query": "*",
                  "endindex": endindex, "batchsize": batchsize}
        try:
            resp = self.session.get(QUERYLY_ENDPOINT, params=params, timeout=90)
        except Exception as exc:  # noqa: BLE001 - the caller decides
            self.log("error", f"Index request at offset {endindex} failed: {exc}")
            return None, None
        if resp.status_code != 200:
            self.log("error", f"Index returned HTTP {resp.status_code} at offset {endindex}.")
            return None, None
        try:
            data = resp.json()
        except ValueError as exc:
            self.log("error", f"Index returned a non-JSON body at offset {endindex}: {exc}")
            return None, None
        items = data.get("items")
        total = (data.get("metadata") or {}).get("total")
        return (items if isinstance(items, list) else None), total

    def absolute_url(self, link):
        """
        Input:  an index link (site-relative or absolute).
        Process: prefix site-relative links with base_url.
        Output: absolute URL ("" when the link is empty).
        """
        link = (link or "").strip()
        if link.startswith("/"):
            return self.base_url + link
        return link

    def fetch_page(self, url):
        """
        Input:  an article URL.
        Process: GET the page and parse metadata and body.
        Output: (page dict, None), or (None, error text) on a fetch error or
                when the page has no article body.
        """
        try:
            resp = self.session.get(url, timeout=60, headers={"Accept": "text/html"})
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001 - the item is skipped this poll
            return None, f"{type(exc).__name__}: {exc}"
        page = parse_article_page(resp.text)
        if not page["html"]:
            return None, "no article content found in HTML"
        return page, None

    def is_promo(self, item):
        """
        Input:  an item.
        Process: match the index title (and the page title when loaded)
                 against PROMO_TITLE_RE.
        Output: True for the site's own event promotions.
        """
        titles = [_strip_html((item.get("entry") or {}).get("title"))]
        if item.get("page"):
            titles.append(item["page"].get("title") or "")
        return any(t and PROMO_TITLE_RE.search(t) for t in titles)

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def fetch_items(self):
        """
        Input:  none.
        Process: read index batches newest first until an entry is older
                 than the window (plus INDEX_MARGIN_DAYS) or
                 MAX_INDEX_BATCHES is reached; load the article page of each
                 entry in that range, request_delay seconds apart (event
                 promotions are kept as items, their pages are not loaded).
                 A failure on the first batch fails the fetch; a later one
                 keeps the entries already read.
        Output: list of item dicts {url, entry, page, error}, or None when
                the index could not be read.
        """
        limit = _window_days() + INDEX_MARGIN_DAYS
        now = time.time()
        entries, offset, done = [], 0, False
        for n in range(MAX_INDEX_BATCHES):
            batch, _total = self.fetch_batch(offset)
            if batch is None:
                if n == 0:
                    return None
                self.log("warning", f"Index batch at offset {offset} failed; "
                                    f"using the {len(entries)} entries already read.")
                break
            for entry in batch:
                age = _index_age_days(entry, now)
                if age is not None and age > limit:
                    done = True
                    break
                entries.append(entry)
            if done or len(batch) < QUERYLY_BATCH_SIZE:
                break
            offset += len(batch)
            time.sleep(self.request_delay)

        items, loaded = [], 0
        for entry in entries:
            item = {"url": self.absolute_url(entry.get("link")), "entry": entry,
                    "page": None, "error": None}
            if item["url"] and not self.is_promo(item):
                if loaded:
                    time.sleep(self.request_delay)
                item["page"], item["error"] = self.fetch_page(item["url"])
                loaded += 1
            items.append(item)
        self.last_stats = {"index": len(entries), "loaded": loaded}
        return items

    def item_url(self, item):
        """Input: an item. Output: its absolute article URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """
        Input:  an item.
        Process: the page date (article:published_time or JSON-LD
                 datePublished) when the page was loaded and dated;
                 otherwise the index pubdateunix.
        Output: ISO 8601 string, or None.
        """
        page = item.get("page") or {}
        return _parse_published(page.get("published")) or _index_published(item.get("entry") or {})

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: event promotion first, then a failed page load, then the
                 kit's checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        if self.is_promo(item):
            return "event promotion"
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  an item with its loaded page.
        Process: title (page, then index, then URL), description (page, then
                 index), cleaned body HTML and its text, byline author.
        Output: Article.
        """
        page = item.get("page") or {}
        entry = item.get("entry") or {}
        url = item["url"]
        byline = {"author": page["byline"]} if page.get("byline") else None
        return Article(
            url=url,
            title=page.get("title") or _strip_html(entry.get("title")) or url,
            published=self.item_published(item),
            summary=page.get("description") or _strip_html(entry.get("description")),
            html=page.get("html") or "",
            text=page.get("text") or "",
            byline=byline,
        )

    def describe_cycle(self, items):
        """Input: the fetched items. Output: index and page-load counts, for the log."""
        s = self.last_stats or {}
        return f"{s.get('index', len(items))} index entries in window, {s.get('loaded', 0)} pages loaded"

    def startup_check(self):
        """Input: none. Process: probe the index once (non-fatal). Output: None."""
        _batch, total = self.fetch_batch(0, batchsize=1)
        if total is None:
            self.log("error", "Queryly index unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Queryly index reachable: {total} articles reported.")


if __name__ == "__main__":
    try:
        sys.exit(ChalkbeatConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
