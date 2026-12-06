"""
Southern Poverty Law Center (SPLC) OpenCTI connector.

External-import connector that ingests articles from https://www.splcenter.org
(hate and extremism tracking, civil rights litigation and research) as OpenCTI
Reports, one per article, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the Yoast SEO sitemaps (the WordPress REST API returns nothing and
  the RSS feed answers 403). The sitemap index ({base_url}/sitemap_index.xml)
  lists sub-sitemaps per post type; only the post types in ALLOWED_POST_TYPES
  are read (Hatewatch, stories, reports, press releases, extremist files,
  case docket, Hopewatch, guides, policies).
- Window: a sub-sitemap is read only when its index <lastmod> is inside the
  freshness window (CONNECTOR_MAX_AGE_DAYS), and inside it only URLs whose
  own <lastmod> is inside the window are kept. An article is never published
  after its last modification, so nothing that could pass the gate is missed.
  No cursor is kept; the Report id check makes re-reading the window safe.
- URL scope: English article pages only, /resources/<type>/<slug>/ and
  /presscenter/<slug>/. Language variants (/es/, /zh/, ...) and archive
  listing pages (no slug) are dropped.
- Per article in the window: one plain HTTP GET of the page for its metadata
  (Yoast JSON-LD WebPage first, then Open Graph, then <title>) and its body
  (the .entry-content container, cleaned of navigation, related-content,
  newsletter and alert blocks). Requests are request_delay seconds apart
  (the site's robots.txt asks for 10).
- Published: JSON-LD datePublished, else article:published_time, else
  article:modified_time, else the sitemap <lastmod>.
- Description: "[<post type label>] <page description>".
- PDF: the cleaned article HTML goes to the shared pdf-renderer
  (RENDER_MODE "html"); the byline carries the page author when shown.

Targets pycti==6.9.13. ASCII only.
"""

import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlparse
from xml.etree import ElementTree

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.freshness import is_fresh  # noqa: E402
from microservices.report_connector import Article, ReportConnector  # noqa: E402

# Browser-like User-Agent for the sitemap and article requests.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# Post type prefixes read from the sitemap index.
ALLOWED_POST_TYPES = frozenset({
    "splc_hatewatch",
    "splc_story",
    "splc_report",
    "splc_press",
    "splc_extremist",
    "splc_case",
    "splc_hopewatch",
    "splc_guide",
    "splc_policy",
})

# Human-readable label per post type (prefixed to the Report description).
POST_TYPE_LABELS = {
    "splc_hatewatch": "Hatewatch",
    "splc_story": "Story",
    "splc_report": "Report",
    "splc_press": "Press Release",
    "splc_extremist": "Extremist Profile",
    "splc_case": "Case",
    "splc_hopewatch": "Hopewatch",
    "splc_guide": "Guide",
    "splc_policy": "Policy",
}

# Article body container, first match wins.
CONTENT_SELECTORS = [
    ".entry-content",
    ".wp-block-post-content",
    "article .content",
    "article",
]

# Blocks removed from the body before it is rendered.
STRIP_SELECTORS = [
    "nav",
    ".splc-related-content",
    ".wp-block-splc-alert-bar",
    ".wp-block-splc-newsletter",
    "script",
    "style",
    "iframe",
]

# English article paths: first path segment -> minimum number of segments, so
# that a slug is present (/resources/<type>/<slug>/, /presscenter/<slug>/).
ARTICLE_PREFIXES = {"resources": 3, "presscenter": 2}

# XML namespace used in sitemaps.
SITEMAP_NS = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}

# Ceiling on article pages loaded per poll, newest <lastmod> first, so a
# site-wide bulk edit (which moves thousands of <lastmod> values at once)
# cannot turn one poll into a multi-day crawl.
MAX_PAGE_LOADS = 300

# Dates before this year count as missing.
MIN_VALID_YEAR = 2000

# A long-form date in the page header; the author name follows it.
DATE_IN_HEADER_RE = re.compile(
    r"\b(?:January|February|March|April|May|June|July|August|"
    r"September|October|November|December)\s+\d{1,2},\s+\d{4}\b")


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def extract_post_type(sitemap_url):
    """
    Input:  a sub-sitemap URL, e.g. ".../splc_hatewatch-sitemap2.xml".
    Process: take the "splc_<name>" prefix of the file name.
    Output: the post type ("splc_hatewatch"), or None for other sitemaps.
    """
    filename = urlparse(sitemap_url).path.rsplit("/", 1)[-1]
    match = re.match(r"(splc_\w+)-sitemap", filename)
    return match.group(1) if match else None


def is_article_url(url):
    """
    Input:  a sitemap <loc> URL.
    Process: keep English article pages (/resources/<type>/<slug>/ and
             /presscenter/<slug>/); a language prefix or a listing page with
             no slug fails the test.
    Output: True for an article page.
    """
    segments = [s for s in urlparse(url).path.split("/") if s]
    if not segments:
        return False
    needed = ARTICLE_PREFIXES.get(segments[0])
    return needed is not None and len(segments) >= needed


def parse_published_iso(*candidates):
    """
    Input:  date strings in order of preference (None allowed).
    Process: first one that parses as ISO 8601 with a year from
             MIN_VALID_YEAR on; naive values are taken as UTC.
    Output: ISO 8601 string in UTC ("...+00:00"), or None.
    """
    for raw in candidates:
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError):
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        if dt.year >= MIN_VALID_YEAR:
            return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")
    return None


def _lastmod(el):
    """
    Input:  a <sitemap> or <url> element.
    Process: read its <lastmod> child.
    Output: the stripped text, or None.
    """
    lastmod_el = el.find("sm:lastmod", SITEMAP_NS)
    if lastmod_el is None or not lastmod_el.text:
        return None
    return lastmod_el.text.strip()


def parse_sitemap_index(xml_bytes):
    """
    Input:  the sitemap index XML.
    Process: list every <sitemap> whose post type is allowed.
    Output: list of (sub-sitemap URL, post type, lastmod or None).
    Raises: ElementTree.ParseError on bad XML.
    """
    root = ElementTree.fromstring(xml_bytes)
    out = []
    for el in root.findall("sm:sitemap", SITEMAP_NS):
        loc_el = el.find("sm:loc", SITEMAP_NS)
        if loc_el is None or not loc_el.text:
            continue
        loc = loc_el.text.strip()
        post_type = extract_post_type(loc)
        if post_type in ALLOWED_POST_TYPES:
            out.append((loc, post_type, _lastmod(el)))
    return out


def parse_sub_sitemap(xml_bytes):
    """
    Input:  one sub-sitemap XML.
    Process: list the <url> entries that are English article pages.
    Output: list of (URL, lastmod or None).
    Raises: ElementTree.ParseError on bad XML.
    """
    root = ElementTree.fromstring(xml_bytes)
    entries = []
    for el in root.findall("sm:url", SITEMAP_NS):
        loc_el = el.find("sm:loc", SITEMAP_NS)
        if loc_el is None or not loc_el.text:
            continue
        loc = loc_el.text.strip()
        if is_article_url(loc):
            entries.append((loc, _lastmod(el)))
    return entries


def in_window(lastmod):
    """
    Input:  a <lastmod> string or None.
    Process: a missing or unparseable value counts as in the window (the
             page date decides later); otherwise the shared freshness gate.
    Output: True when the entry may hold a fresh article.
    """
    if not parse_published_iso(lastmod):
        return True
    return is_fresh(lastmod)[0]


def extract_metadata(soup):
    """
    Input:  a parsed article page.
    Process: Yoast JSON-LD WebPage first (name, description,
             datePublished); Open Graph and meta description as fallbacks;
             the <title> last for the title. The author is the text after
             the date in the page header (".topper-watch__details").
    Output: dict {title, description, published, modified, author}; any
            value may be None.
    """
    meta = {"title": None, "description": None, "published": None, "modified": None, "author": None}
    for script in soup.select('script[type="application/ld+json"]'):
        try:
            data = json.loads(script.string or "")
        except (json.JSONDecodeError, TypeError):
            continue
        graph = data.get("@graph", []) if isinstance(data, dict) else []
        for node in graph:
            node_type = node.get("@type") if isinstance(node, dict) else None
            if node_type == "WebPage" or (isinstance(node_type, list) and "WebPage" in node_type):
                meta["title"] = meta["title"] or node.get("name")
                meta["description"] = meta["description"] or node.get("description")
                meta["published"] = meta["published"] or node.get("datePublished")

    def _meta(selector):
        """
        Input:  CSS selector of a meta tag.
        Process: read its content attribute.
        Output: the content, or None.
        """
        el = soup.select_one(selector)
        return el.get("content") if el is not None and el.get("content") else None

    meta["title"] = meta["title"] or _meta('meta[property="og:title"]')
    meta["description"] = (meta["description"] or _meta('meta[property="og:description"]')
                           or _meta('meta[name="description"]'))
    meta["published"] = meta["published"] or _meta('meta[property="article:published_time"]')
    meta["modified"] = _meta('meta[property="article:modified_time"]')
    if not meta["title"] and soup.title and soup.title.string:
        meta["title"] = soup.title.string.strip()

    header = soup.select_one(".topper-watch__details")
    if header is not None:
        # "November 20, 2026 Hatewatch Staff Share ..." -> "Hatewatch Staff"
        before_share = re.split(r"\bShare\b", header.get_text(" ", strip=True), maxsplit=1)[0]
        parts = DATE_IN_HEADER_RE.split(before_share, maxsplit=1)
        if len(parts) > 1 and parts[1].strip():
            meta["author"] = parts[1].strip()
    return meta


def extract_content(soup):
    """
    Input:  a parsed article page.
    Process: first container from CONTENT_SELECTORS; remove STRIP_SELECTORS
             blocks inside it.
    Output: (body HTML, body plain text), or (None, None) when the page has
            no body container.
    """
    content = None
    for selector in CONTENT_SELECTORS:
        content = soup.select_one(selector)
        if content is not None:
            break
    if content is None:
        return None, None
    for selector in STRIP_SELECTORS:
        for el in content.select(selector):
            el.decompose()
    text = " ".join(content.get_text(" ", strip=True).split())
    return str(content), text


def parse_article_page(page_html):
    """
    Input:  HTML of an article page.
    Process: metadata and cleaned body.
    Output: dict of extract_metadata() plus "html" and "text".
    """
    soup = BeautifulSoup(page_html, "lxml")
    page = extract_metadata(soup)
    page["html"], page["text"] = extract_content(soup)
    return page


def build_description(label, description):
    """
    Input:  the post type label and the page description (either may be empty).
    Process: "[label] description", "[label]" alone, or the description alone.
    Output: description string.
    """
    description = (description or "").strip()
    if not label:
        return description
    return f"[{label}] {description}" if description else f"[{label}]"


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class SplcConnector(ReportConnector):
    """Mirrors SPLC articles into Reports (source parts only)."""

    NAME = "Southern Poverty Law Center"
    AUTHOR_DESCRIPTION = ("Southern Poverty Law Center (SPLC). Hate/extremism tracking "
                          "and civil rights organization. Source for ingested reports.")
    FILE_PREFIX = "splc"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on splcenter.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "SPLC_BASE_URL", ["southern_poverty_law_center", "base_url"], config,
            default="https://www.splcenter.org").rstrip("/")
        self.index_url = f"{self.base_url}/sitemap_index.xml"
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "text/html, application/xhtml+xml, application/xml;q=0.9, */*;q=0.8",
        })
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # HTTP
    # ------------------------------------------------------------------ #

    def _get(self, url):
        """
        Input:  a URL.
        Process: GET with the session; any error or a non-200 status is a failure.
        Output: (response, None), or (None, error text).
        """
        try:
            resp = self.session.get(url, timeout=60)
        except Exception as exc:  # noqa: BLE001 - reported to the caller
            return None, f"{type(exc).__name__}: {exc}"
        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code}"
        return resp, None

    def fetch_index(self):
        """
        Input:  none.
        Process: GET and parse the sitemap index.
        Output: list of (sub-sitemap URL, post type, lastmod), or None on failure.
        """
        resp, err = self._get(self.index_url)
        if err:
            self.log("error", f"Failed to fetch sitemap index {self.index_url}: {err}")
            return None
        try:
            return parse_sitemap_index(resp.content)
        except ElementTree.ParseError as exc:
            self.log("error", f"Failed to parse sitemap index XML: {exc}")
            return None

    def fetch_sub_sitemap(self, url):
        """
        Input:  a sub-sitemap URL.
        Process: GET and parse it.
        Output: list of (article URL, lastmod), or None on failure.
        """
        resp, err = self._get(url)
        if err:
            self.log("warning", f"Failed to fetch sub-sitemap {url}: {err}")
            return None
        try:
            return parse_sub_sitemap(resp.content)
        except ElementTree.ParseError as exc:
            self.log("warning", f"Failed to parse sub-sitemap XML {url}: {exc}")
            return None

    def fetch_page(self, url):
        """
        Input:  an article URL.
        Process: GET the page and parse its metadata and body.
        Output: (page dict, None), or (None, error text) on a fetch error.
        """
        resp, err = self._get(url)
        if err:
            return None, err
        return parse_article_page(resp.text), None

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def fetch_items(self):
        """
        Input:  none.
        Process: read the sitemap index; read each allowed sub-sitemap whose
                 index lastmod is in the window; keep its article URLs whose
                 lastmod is in the window (a URL in two sitemaps is kept
                 once); load each kept page, newest lastmod first, at most
                 MAX_PAGE_LOADS. request_delay seconds between requests. A
                 failed sub-sitemap is logged and skipped.
        Output: list of item dicts {url, lastmod, post_type, page, error},
                or None when the index could not be read.
        """
        index = self.fetch_index()
        if index is None:
            return None
        wanted = [(url, post_type) for url, post_type, lastmod in index if in_window(lastmod)]
        candidates, seen, read, failed = [], set(), 0, 0
        for sitemap_url, post_type in wanted:
            time.sleep(self.request_delay)
            entries = self.fetch_sub_sitemap(sitemap_url)
            if entries is None:
                failed += 1
                continue
            read += 1
            for url, lastmod in entries:
                if url in seen or not in_window(lastmod):
                    continue
                seen.add(url)
                candidates.append({"url": url, "lastmod": lastmod, "post_type": post_type,
                                   "page": None, "error": None})
        # Newest lastmod first; entries without one go last.
        candidates.sort(key=lambda it: parse_published_iso(it["lastmod"]) or "", reverse=True)
        if len(candidates) > MAX_PAGE_LOADS:
            self.log("warning", f"{len(candidates)} URLs in the window; loading the newest "
                                f"{MAX_PAGE_LOADS} (MAX_PAGE_LOADS) this poll.")
            candidates = candidates[:MAX_PAGE_LOADS]
        for item in candidates:
            time.sleep(self.request_delay)
            item["page"], item["error"] = self.fetch_page(item["url"])
        self.last_stats = {"sitemaps_in_window": len(wanted), "sitemaps_read": read,
                           "sitemaps_failed": failed, "pages_loaded": len(candidates)}
        return candidates

    def item_url(self, item):
        """
        Input:  an item.
        Process: read its URL.
        Output: the article URL ("" when missing).
        """
        return item.get("url") or ""

    def item_published(self, item):
        """
        Input:  an item.
        Process: the page dates (datePublished, article:published_time,
                 article:modified_time), then the sitemap lastmod.
        Output: ISO 8601 string, or None.
        """
        page = item.get("page") or {}
        return parse_published_iso(page.get("published"), page.get("modified"), item.get("lastmod"))

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: a failed page load or a page without a body container
                 first, then the kit's checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        if item.get("page") is not None and item["page"].get("html") is None:
            return "no article content container"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  an item with its loaded page.
        Process: title (the URL when the page has none), "[label] description",
                 cleaned body HTML and its text, page author in the byline.
        Output: Article.
        """
        page = item.get("page") or {}
        url = item["url"]
        label = POST_TYPE_LABELS.get(item.get("post_type"), item.get("post_type") or "")
        article = Article(
            url=url,
            title=(page.get("title") or "").strip() or url,
            published=self.item_published(item),
            summary=build_description(label, page.get("description")),
            html=page.get("html") or "",
            text=page.get("text") or "",
        )
        if page.get("author"):
            article["byline"] = {"author": page["author"]}
        return article

    def describe_cycle(self, items):
        """
        Input:  the items.
        Process: format the sitemap and page-load counts of this fetch.
        Output: text for the "Fetched" log line.
        """
        s = self.last_stats
        return (f"{s.get('sitemaps_read', 0)}/{s.get('sitemaps_in_window', 0)} sub-sitemaps "
                f"in window read, {s.get('pages_loaded', 0)} article pages loaded")

    def startup_check(self):
        """
        Input:  none.
        Process: probe the sitemap index once (non-fatal).
        Output: None.
        """
        index = self.fetch_index()
        if index is None:
            self.log("error", f"Sitemap index {self.index_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Sitemap index reachable: {len(index)} sub-sitemaps for allowed post types.")


if __name__ == "__main__":
    try:
        sys.exit(SplcConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
