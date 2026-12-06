"""
Carnegie Endowment for International Peace OpenCTI connector.

External-import connector that ingests new research articles from
https://carnegieendowment.org as OpenCTI Reports, one per article, each with
a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the research sitemap ({base_url}/sitemaps/research-0.xml). There is
  no RSS feed; the sitemap is the only enumeration surface.
- Scope: English articles only. Language variants under /ru/, /zh/, /ar/,
  /fr/ and /hi/ are dropped.
- Window: only sitemap entries whose <lastmod> falls inside the freshness
  window (CONNECTOR_MAX_AGE_DAYS) are loaded; an article cannot be published
  after it was last modified, so older entries could never pass the gate.
  The Report id check makes re-reading the window safe, so no cursor is kept.
- Per article page (plain HTTP, no challenge): title, description, author and
  published date from the page metadata (JSON-LD, Open Graph, citation tags),
  and the article body from the first content container that holds text.
- When the article links a full-text PDF on assets.carnegieendowment.org, its
  URL is added as a second External Reference.

Targets pycti==6.9.13. ASCII only.
"""

import json
import os
import re
import sys
import time
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urlparse
from xml.etree import ElementTree

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import Article, ReportConnector  # noqa: E402

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

# Browser-like User-Agent for the sitemap and article requests.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# Path prefixes of non-English duplicates of English articles.
SKIP_LANG_PREFIXES = ("/ru/", "/zh/", "/ar/", "/fr/", "/hi/")

# CSS selectors tried in order for the article body container. On the current
# site ".cms-html.html-block" marks chart and table embeds inside the body
# (".white-scheme"), so a match nested in a later selector's match gives way to
# that enclosing element; "article" marks related-content cards and is only
# the last resort.
CONTENT_SELECTORS = [
    ".cms-html.html-block",
    ".white-scheme",
    "article",
]

# Elements removed from the extracted body before it goes into the PDF.
STRIP_SELECTORS = [
    "nav",
    "script",
    "style",
    "iframe",
    ".share-buttons",
    ".social-share",
    ".related-content",
]

# Host that serves the publisher's own full-text PDFs.
PDF_HOST = "assets.carnegieendowment.org"

# XML namespace used in sitemaps.
SITEMAP_NS = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}

# JSON-LD types that describe the article itself.
LD_ARTICLE_TYPES = ("Article", "ScholarlyArticle", "NewsArticle", "WebPage", "Report")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _is_english_url(url):
    """
    Input:  an article URL from the sitemap.
    Process: compare its path with the language prefixes.
    Output: True for an English article, False for a translated variant.
    """
    path = urlparse(url).path
    return not any(path.startswith(prefix) for prefix in SKIP_LANG_PREFIXES)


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


def _url_month(url):
    """
    Input:  an article URL such as /research/2012/02/<slug>.
    Process: find the /YYYY/MM/ segment in the path.
    Output: (year, month) tuple, or None when the path has none.
    """
    m = re.search(r"/(\d{4})/(0[1-9]|1[0-2])(?:/|$)", urlparse(url).path)
    if not m:
        return None
    year, month = int(m.group(1)), int(m.group(2))
    return (year, month) if 1900 <= year <= 2099 else None


def _date_from_url(url):
    """
    Input:  an article URL.
    Process: the /YYYY/MM/ path segment as the first day of that month.
    Output: ISO 8601 string, or None when the path has no month.
    """
    ym = _url_month(url)
    return f"{ym[0]:04d}-{ym[1]:02d}-01T00:00:00+00:00" if ym else None


def _parse_date(value):
    """
    Input:  a date string from the page (ISO 8601, "2026-12-04T08:48:33.021Z",
            or the JSON-LD form "Dec 4, 2026").
    Process: ISO 8601 first, then the month-name forms; naive values are UTC.
    Output: ISO 8601 string with +00:00, or None when unparseable.
    """
    raw = (value or "").strip()
    if not raw:
        return None
    dt = None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        for fmt in ("%b %d, %Y", "%B %d, %Y"):
            try:
                dt = datetime.strptime(raw, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _in_window(lastmod, url, start):
    """
    Input:  the sitemap <lastmod> text (or None), the article URL, and the
            first day of the window (a date).
    Process: lastmod on or after the start; without a usable lastmod, the
             URL month on or after the start month (no month: load it).
    Output: True when the article page should be loaded.
    """
    try:
        return date.fromisoformat((lastmod or "").strip()[:10]) >= start
    except ValueError:
        ym = _url_month(url)
        return ym is None or ym >= (start.year, start.month)


def _ld_items(soup):
    """
    Input:  a parsed article page.
    Process: decode every JSON-LD block; unwrap lists and @graph.
    Output: list of JSON-LD dicts.
    """
    out = []
    for script in soup.select('script[type="application/ld+json"]'):
        try:
            data = json.loads(script.string or "")
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(data, dict) and isinstance(data.get("@graph"), list):
            data = data["@graph"]
        if isinstance(data, dict):
            data = [data]
        if isinstance(data, list):
            out.extend(d for d in data if isinstance(d, dict))
    return out


def _ld_author(value):
    """
    Input:  a JSON-LD author value (dict, list of dicts/strings, or string).
    Process: collect the names.
    Output: comma-separated names, or None.
    """
    if isinstance(value, dict):
        return value.get("name") or None
    if isinstance(value, str):
        return value or None
    if isinstance(value, list):
        names = [a.get("name") if isinstance(a, dict) else a for a in value]
        names = [n for n in names if isinstance(n, str) and n]
        return ", ".join(names) or None
    return None


def _meta(soup, attr, key):
    """
    Input:  a parsed page, the attribute ("property" or "name") and its value.
    Process: read the content of the first matching <meta>.
    Output: stripped content string ("" when absent).
    """
    tag = soup.find("meta", attrs={attr: key})
    return (tag.get("content") or "").strip() if tag else ""


def extract_metadata(soup):
    """
    Input:  a parsed article page.
    Process: title, description and author from schema.org JSON-LD first,
             then Open Graph / meta tags, then <title>. The published date is
             the first parseable of article:published_time,
             citation_publication_date and JSON-LD datePublished.
    Output: dict {title, description, author, published} (values may be None).
    """
    title = description = author = ld_published = None
    for item in _ld_items(soup):
        types = item.get("@type", "")
        types = types if isinstance(types, list) else [types]
        if not any(t in LD_ARTICLE_TYPES for t in types):
            continue
        title = title or item.get("headline") or item.get("name")
        description = description or item.get("description")
        ld_published = ld_published or item.get("datePublished")
        author = author or _ld_author(item.get("author"))

    title = title or _meta(soup, "property", "og:title")
    description = (description or _meta(soup, "property", "og:description")
                   or _meta(soup, "name", "description"))
    if not title and soup.title and soup.title.string:
        title = soup.title.string.strip()

    published = None
    for raw in (_meta(soup, "property", "article:published_time"),
                _meta(soup, "name", "citation_publication_date"),
                ld_published):
        published = _parse_date(raw if isinstance(raw, str) else "")
        if published:
            break
    return {"title": (title or "").strip() or None, "description": (description or "").strip(),
            "author": author, "published": published}


def extract_content(soup):
    """
    Input:  a parsed article page.
    Process: the first CONTENT_SELECTORS selector with a match that holds
             text, taking its largest match; when that element sits inside a
             match of a later selector (a chart embed inside the body), the
             enclosing element is used instead. STRIP_SELECTORS removed from it.
    Output: (body HTML, plain text); ("", "") when no container holds text.
    """
    content, rest = None, []
    for n, selector in enumerate(CONTENT_SELECTORS):
        matches = [el for el in soup.select(selector) if el.get_text(" ", strip=True)]
        if matches:
            content = max(matches, key=lambda el: len(el.get_text(" ", strip=True)))
            rest = CONTENT_SELECTORS[n + 1:]
            break
    if content is None:
        return "", ""
    for selector in rest:
        enclosing = {id(el): el for el in soup.select(selector)}
        for parent in content.parents:
            if id(parent) in enclosing:
                content = parent
                break
    for sel in STRIP_SELECTORS:
        for el in content.select(sel):
            el.decompose()
    text = " ".join(content.get_text(" ", strip=True).split())
    return str(content), text


def find_native_pdf(soup):
    """
    Input:  a parsed article page.
    Process: the citation_pdf_url meta tag, then .carnegieDownload links, then
             any link to a .pdf under /static/files/ or /files/ on PDF_HOST.
    Output: the publisher's full-text PDF URL, or None.
    """
    url = _meta(soup, "name", "citation_pdf_url")
    if url.lower().endswith(".pdf"):
        return url
    for a_tag in soup.select("a.carnegieDownload[href]"):
        if a_tag["href"].lower().endswith(".pdf"):
            return a_tag["href"]
    for a_tag in soup.find_all("a", href=True):
        parsed = urlparse(a_tag["href"])
        path = parsed.path.lower()
        if (parsed.netloc == PDF_HOST and path.endswith(".pdf")
                and (path.startswith("/static/files/") or path.startswith("/files/"))):
            return a_tag["href"]
    return None


def parse_article_page(page_html):
    """
    Input:  the HTML of an article page.
    Process: metadata, native PDF link, then the cleaned body.
    Output: dict {title, description, author, published, pdf_url, html, text}.
    """
    soup = BeautifulSoup(page_html, "lxml")
    page = extract_metadata(soup)
    page["pdf_url"] = find_native_pdf(soup)
    page["html"], page["text"] = extract_content(soup)
    return page


def _slug(url):
    """Input: an article URL. Output: its last path segment, as a fallback title."""
    return urlparse(url).path.rstrip("/").rsplit("/", 1)[-1] or url


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class CarnegieEndowmentConnector(ReportConnector):
    """Mirrors Carnegie Endowment research articles into Reports (source parts only)."""

    NAME = "Carnegie Endowment for International Peace"
    AUTHOR_DESCRIPTION = ("Carnegie Endowment for International Peace. Global think tank "
                          "focused on international affairs and public policy. Source for "
                          "ingested reports.")
    FILE_PREFIX = "carnegie"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on carnegieendowment.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "CARNEGIE_ENDOWMENT_BASE_URL", ["carnegie_endowment", "base_url"], config,
            default="https://carnegieendowment.org").rstrip("/")
        self.sitemap_url = f"{self.base_url}/sitemaps/research-0.xml"
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "text/html, application/xhtml+xml, application/xml;q=0.9, */*;q=0.8",
        })
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # Source
    # ------------------------------------------------------------------ #

    def fetch_sitemap(self):
        """
        Input:  none.
        Process: GET and parse the research sitemap; keep English entries.
        Output: list of (url, lastmod or None), or None on a fetch/parse error.
        """
        try:
            resp = self.session.get(self.sitemap_url, timeout=60)
            resp.raise_for_status()
            root = ElementTree.fromstring(resp.content)
        except Exception as exc:  # noqa: BLE001 - cycle is skipped
            self.log("error", f"Failed to read research sitemap {self.sitemap_url}: {exc}")
            return None
        entries = []
        for url_el in root.findall("sm:url", SITEMAP_NS):
            loc = (url_el.findtext("sm:loc", default="", namespaces=SITEMAP_NS) or "").strip()
            if loc and _is_english_url(loc):
                lastmod = (url_el.findtext("sm:lastmod", default="", namespaces=SITEMAP_NS) or "").strip()
                entries.append((loc, lastmod or None))
        return entries

    def fetch_page(self, url):
        """
        Input:  an article URL.
        Process: GET the page and parse it.
        Output: (page dict from parse_article_page, None) or (None, error text).
        """
        try:
            resp = self.session.get(url, timeout=60)
        except Exception as exc:  # noqa: BLE001 - retried next poll
            return None, f"{type(exc).__name__}: {exc}"
        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code}"
        return parse_article_page(resp.text), None

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: read the sitemap; load each English article whose lastmod is
                 inside the freshness window, request_delay seconds apart.
        Output: list of item dicts {url, lastmod, page, error}, or None when
                the sitemap could not be read.
        """
        entries = self.fetch_sitemap()
        if entries is None:
            return None
        start = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).date()
        items = []
        for url, lastmod in entries:
            if not _in_window(lastmod, url, start):
                continue
            if items:
                time.sleep(self.request_delay)
            page, error = self.fetch_page(url)
            items.append({"url": url, "lastmod": lastmod, "page": page, "error": error})
        self.last_stats = {"english": len(entries), "loaded": len(items)}
        return items

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: an item. Output: its article URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """
        Input:  an item.
        Process: the page's published date; without one, the first day of
                 the URL month.
        Output: ISO 8601 string, or None.
        """
        page = item.get("page") or {}
        return page.get("published") or _date_from_url(item.get("url") or "")

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: a failed page load first, then the kit's checks (no URL,
                 freshness).
        Output: a reason string, or None when the item may be written.
        """
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  an item with its loaded page.
        Process: title (slug when empty), description, article body HTML and
                 text, author byline, and the native PDF as a second reference.
        Output: Article.
        """
        page = item.get("page") or {}
        url = item["url"]
        extra_refs = []
        if page.get("pdf_url"):
            extra_refs.append((self.author_name, page["pdf_url"],
                               "Full-text PDF on carnegieendowment.org"))
        return Article(
            url=url,
            title=page.get("title") or _slug(url),
            published=self.item_published(item),
            summary=page.get("description") or "",
            html=page.get("html") or "",
            text=page.get("text") or page.get("description") or "",
            byline={"author": page["author"]} if page.get("author") else None,
            extra_refs=extra_refs,
        )

    def describe_cycle(self, items):
        """Input: the items. Output: sitemap and page-load counts, for the log."""
        s = self.last_stats
        return (f"{s.get('english', 0)} English sitemap entries, "
                f"{s.get('loaded', len(items))} inside the {_window_days()}-day window loaded")

    def startup_check(self):
        """Input: none. Process: probe the sitemap once (non-fatal). Output: None."""
        entries = self.fetch_sitemap()
        if entries is None:
            self.log("error", f"Sitemap {self.sitemap_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Sitemap reachable at {self.sitemap_url}: {len(entries)} English entries.")


if __name__ == "__main__":
    try:
        sys.exit(CarnegieEndowmentConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
