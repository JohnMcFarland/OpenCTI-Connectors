"""
Organized Crime and Corruption Reporting Project (OCCRP) OpenCTI connector.

External-import connector that ingests English articles from
https://www.occrp.org as OpenCTI Reports, one per article, each with a PDF of
the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the XML sitemaps. Every poll reads the sitemap index and all
  sitemap_articles_N.xml files in full, and takes the /en/ URLs whose lastmod
  is inside the freshness window, newest first. No position is kept between
  polls: a saved position runs off the end of the list once the archive has
  been walked, after which nothing new is ever read.
- Per article: one plain HTTP GET of the page for its title, description,
  publish date and body.
- PDF: that article body, sent to the shared pdf-renderer (RENDER_MODE "html").
- A page with fewer than MIN_BODY_WORDS words of body is not written (no
  headline-only PDFs); the count is logged as a warning and the page is tried
  again at the next poll.
- Skipped: institutional, job and event sections, and the publisher's own
  fundraising and event posts (ORGANIZED_CRIME_CORRUPTION_REPORTING_PROMO_EXCLUDE).

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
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

# User-Agent for the sitemap and article requests.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# File name prefix of the article sub-sitemaps in the sitemap index.
ARTICLE_SITEMAP_PREFIX = "sitemap_articles_"

# Most article pages loaded in one poll (newest lastmod first). Guards against
# a site-wide lastmod refresh turning into an archive crawl.
MAX_CANDIDATES = 100

# Below this many words the page body counts as missing.
MIN_BODY_WORDS = 100

# Article body containers, most specific first.
CONTENT_SELECTORS = [
    ".article-template__content-generator",
    ".article-template__content",
    "article .content",
    "article",
]

# Blocks removed from the body before rendering.
STRIP_SELECTORS = [
    "nav", "footer", ".article-sidebar", ".related-articles", ".newsletter-signup",
    ".share-buttons", "script", "style", "iframe",
]

# /en/<section>/ paths that hold the publisher's own notices, not reporting.
SKIP_SECTIONS = frozenset({"announcement", "announcements", "event", "events", "job", "jobs"})

# Default promotion rule, matched case-insensitively against the title and the
# URL slug with hyphens read as spaces. "off" turns the rule off (an empty
# value falls back to the config.yml default).
DEFAULT_PROMO_EXCLUDE = (
    r"\b(support|donate to) occrp\b|\boccrp is (hiring|looking for)\b|\bwebinar\b|"
    r"\bregister (now|today)\b|\bcall for applications\b"
)

# Date forms looked for in the page's date element: "December 9, 2026" / "9 December 2026".
DATE_PATTERNS = [
    (re.compile(r"\b([A-Z][a-z]{2,8})\.? (\d{1,2}),? (\d{4})\b"), "{0} {1} {2}"),
    (re.compile(r"\b(\d{1,2}) ([A-Z][a-z]{2,8})\.? (\d{4})\b"), "{1} {0} {2}"),
]


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    return re.sub(r"\s+", " ", html_mod.unescape(re.sub(r"<[^>]+>", " ", value))).strip()


def parse_date(raw):
    """
    Input:  a date string (ISO 8601, or text holding an English date), or None.
    Process: try ISO 8601, then the DATE_PATTERNS with full and short month
             names; no time zone means UTC; a year before 2000 is no date.
    Output: ISO 8601 string in UTC, or None.
    """
    raw = (raw or "").strip()
    dt = None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        for pattern, template in DATE_PATTERNS:
            match = pattern.search(raw)
            if not match:
                continue
            for fmt in ("%B %d %Y", "%b %d %Y"):
                try:
                    dt = datetime.strptime(template.format(*match.groups()), fmt)
                    break
                except ValueError:
                    continue
            if dt is not None:
                break
    if dt is None or dt.year < 2000:
        return None
    dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def parse_sitemap(content):
    """
    Input:  bytes of a sitemap or of a sitemap index.
    Process: read the <loc> and <lastmod> of every <url> or <sitemap> entry.
    Output: list of (loc, lastmod or ""), or None when the XML cannot be parsed.
    """
    try:
        root = ElementTree.fromstring(content)
    except ElementTree.ParseError:
        return None
    entries = []
    for node in root:
        fields = {child.tag.rsplit("}", 1)[-1]: (child.text or "").strip() for child in node}
        if fields.get("loc"):
            entries.append((fields["loc"], fields.get("lastmod", "")))
    return entries


def _jsonld_published(soup):
    """
    Input:  BeautifulSoup of an article page.
    Process: first datePublished in any JSON-LD block (node, list or @graph).
    Output: the raw date string, or None.
    """
    for script in soup.find_all("script", type="application/ld+json"):
        try:
            data = json.loads(script.string or "")
        except (json.JSONDecodeError, TypeError):
            continue
        nodes = data if isinstance(data, list) else [data]
        for node in nodes:
            if not isinstance(node, dict):
                continue
            for sub in [node] + [n for n in node.get("@graph") or [] if isinstance(n, dict)]:
                if sub.get("datePublished"):
                    return sub["datePublished"]
    return None


def extract_body(soup):
    """
    Input:  BeautifulSoup of an article page.
    Process: for each selector, join all its outermost matches after removing
             the STRIP_SELECTORS blocks; use the first selector that gives
             MIN_BODY_WORDS words, else the one that gives the most.
    Output: (html, text); both "" when nothing matches.
    """
    for sel in STRIP_SELECTORS:
        for el in soup.select(sel):
            el.decompose()
    best = ("", "")
    for selector in CONTENT_SELECTORS:
        found = soup.select(selector)
        ids = {id(el) for el in found}
        outer = [el for el in found if not any(id(p) in ids for p in el.parents)]
        text = " ".join(" ".join(el.get_text(" ").split()) for el in outer).strip()
        markup = "".join(str(el) for el in outer)
        if len(text.split()) >= MIN_BODY_WORDS:
            return markup, text
        if len(text.split()) > len(best[1].split()):
            best = (markup, text)
    return best


def parse_article(content):
    """
    Input:  article page HTML (bytes or str).
    Process: title (og:title, the template title, <title>); description
             (og:description, meta description); publish date (the page's date
             element, article:published_time, JSON-LD); body.
    Output: dict {title, description, published (ISO or None), html, text}.
    """
    soup = BeautifulSoup(content or "", "lxml")

    def _meta(selector):
        """Input: a CSS selector. Output: the tag's content attribute, or ""."""
        tag = soup.select_one(selector)
        return (tag.get("content") or "").strip() if tag else ""

    title_el = soup.select_one(".article-template__title")
    title = (_meta('meta[property="og:title"]')
             or (title_el.get_text(" ", strip=True) if title_el else "")
             or (soup.title.get_text() if soup.title else ""))
    description = _meta('meta[property="og:description"]') or _meta('meta[name="description"]')
    date_el = soup.select_one(".article-details__date")
    published = (parse_date(date_el.get_text(" ", strip=True) if date_el else "")
                 or parse_date(_meta('meta[property="article:published_time"]'))
                 or parse_date(_jsonld_published(soup)))
    body_html, text = extract_body(soup)
    return {"title": _strip_html(title), "description": _strip_html(description),
            "published": published, "html": body_html, "text": text}


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class OccrpConnector(ReportConnector):
    """Mirrors OCCRP articles into Reports (source parts only)."""

    NAME = "Organized Crime and Corruption Reporting Project"
    AUTHOR_DESCRIPTION = ("Organized Crime and Corruption Reporting Project (OCCRP). "
                          "Investigative journalism network covering organized crime, "
                          "corruption, and related threats. Source for ingested reports.")
    FILE_PREFIX = "occrp"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on occrp.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "ORGANIZED_CRIME_CORRUPTION_REPORTING_BASE_URL",
            ["organized_crime_corruption_reporting", "base_url"], config,
            default="https://www.occrp.org").rstrip("/")
        raw = (get_config_variable(
            "ORGANIZED_CRIME_CORRUPTION_REPORTING_PROMO_EXCLUDE",
            ["organized_crime_corruption_reporting", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE) or "").strip()
        if raw.lower() == "off":
            raw = ""  # rule turned off
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw else None
        except re.error as exc:
            raise RuntimeError("ORGANIZED_CRIME_CORRUPTION_REPORTING_PROMO_EXCLUDE is not a valid "
                               f"regex ({exc}): {raw!r}. Refusing to start.")
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "text/html, application/xhtml+xml, application/xml;q=0.9, */*;q=0.8",
        })

    # ------------------------------------------------------------------ #
    # Sitemaps and article pages
    # ------------------------------------------------------------------ #

    def load_sitemap(self, url):
        """
        Input:  sitemap URL.
        Process: GET and parse it.
        Output: list of (loc, lastmod), or None on any fetch, HTTP or parse error.
        """
        try:
            resp = self.session.get(url, timeout=60)
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001 - the caller decides
            self.log("error", f"Failed to fetch sitemap {url}: {exc}")
            return None
        entries = parse_sitemap(resp.content)
        if entries is None:
            self.log("error", f"Failed to parse sitemap {url}.")
        return entries

    def recent_urls(self):
        """
        Input:  none.
        Process: read the index and every article sub-sitemap; keep English
                 URLs outside SKIP_SECTIONS whose lastmod is inside the
                 freshness window. One failed sub-sitemap is passed over.
        Output: unique URLs, newest lastmod first, at most MAX_CANDIDATES; or
                None when the index or every sub-sitemap failed.
        """
        index = self.load_sitemap(f"{self.base_url}/sitemap.xml")
        if index is None:
            return None
        sitemaps = [loc for loc, _ in index
                    if urlparse(loc).path.rsplit("/", 1)[-1].startswith(ARTICLE_SITEMAP_PREFIX)]
        found, loaded = {}, 0
        for sitemap in sitemaps:
            time.sleep(self.request_delay)
            entries = self.load_sitemap(sitemap)
            if entries is None:
                continue
            loaded += 1
            for loc, lastmod in entries:
                parts = urlparse(loc).path.strip("/").split("/")
                if parts[0] != "en" or len(parts) < 2 or parts[1] in SKIP_SECTIONS:
                    continue
                if is_fresh(lastmod)[0]:
                    found[loc] = max(parse_date(lastmod) or "", found.get(loc, ""))
        if not loaded:
            self.log("error", f"No article sub-sitemap could be read ({len(sitemaps)} in the index).")
            return None
        urls = sorted(found, key=found.get, reverse=True)
        if len(urls) > MAX_CANDIDATES:
            self.log("warning", f"{len(urls)} recently changed articles; reading the newest {MAX_CANDIDATES}.")
        return urls[:MAX_CANDIDATES]

    def load_article(self, url):
        """
        Input:  an article URL.
        Process: GET the article page and parse it.
        Output: item dict {url, meta, error}; error holds the reason when the
                page could not be read.
        """
        try:
            resp = self.session.get(url, timeout=60)
            resp.raise_for_status()
            return {"url": url, "meta": parse_article(resp.content), "error": None}
        except Exception as exc:  # noqa: BLE001 - the item is skipped this poll
            return {"url": url, "meta": {}, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def fetch_items(self):
        """
        Input:  none.
        Process: find the recently changed articles and load each page,
                 request_delay seconds apart.
        Output: list of item dicts, or None when the sitemaps could not be read.
        """
        urls = self.recent_urls()
        if urls is None:
            return None
        items = []
        for url in urls:
            time.sleep(self.request_delay)
            items.append(self.load_article(url))
        return items

    def item_url(self, item):
        """Input: an item. Output: its sitemap URL, unchanged."""
        return item.get("url") or ""

    def item_published(self, item):
        """Input: an item. Output: the page's publish date (ISO 8601), or None."""
        return (item.get("meta") or {}).get("published")

    def has_body(self, item):
        """Input: an item. Output: True when its body has MIN_BODY_WORDS words."""
        return len(((item.get("meta") or {}).get("text") or "").split()) >= MIN_BODY_WORDS

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: a failed page load, no title, a publisher promotion post
                 (title or slug), the kit's checks (no URL, freshness), then a
                 missing article body.
        Output: a reason string, or None when the item may be written.
        """
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        meta = item.get("meta") or {}
        if not meta.get("title"):
            return "no title in page metadata"
        if self.promo_re is not None:
            slug = urlparse(self.item_url(item)).path.rstrip("/").rsplit("/", 1)[-1].replace("-", " ")
            if self.promo_re.search(meta["title"]) or self.promo_re.search(slug):
                return "publisher promotion"
        why = super().skip_reason(item)
        if why:
            return why
        if not self.has_body(item):
            return f"no usable article body ({len((meta.get('text') or '').split())} words)"
        return None

    def build_article(self, item):
        """
        Input:  an item with its page metadata and body.
        Process: copy the page fields; the body goes to the PDF and classifier.
        Output: Article.
        """
        meta = item["meta"]
        return Article(url=item["url"], title=meta["title"], published=meta["published"],
                       summary=meta["description"], html=meta["html"], text=meta["text"])

    def describe_cycle(self, items):
        """
        Input:  the fetched items.
        Process: warn when pages came back without an article body (the sign
                 that the page template changed or the body needs a browser).
        Output: counts for the log.
        """
        thin = sum(1 for i in items if not i.get("error") and not self.has_body(i))
        if thin:
            self.log("warning", f"{thin} of {len(items)} article pages came back without a usable body; "
                                "not written.")
        failed = sum(1 for i in items if i.get("error"))
        return f"recent in sitemaps: {len(items)}, pages failed: {failed}, without a body: {thin}"


if __name__ == "__main__":
    try:
        sys.exit(OccrpConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
