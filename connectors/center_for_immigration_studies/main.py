"""
Center for Immigration Studies OpenCTI connector.

External-import connector that ingests publications and blog posts from
https://cis.org as OpenCTI Reports, one per article, each with a PDF of the
article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the XML sitemap ({base_url}/sitemap.xml, a sitemap index whose
  pages are followed). The RSS feed (/rss.xml -> /sitefeed) sits behind a
  bot challenge and cannot be read with a plain HTTP client; the sitemap and
  the article pages can.
- Window: only sitemap entries whose <lastmod> falls inside the freshness
  window (CONNECTOR_MAX_AGE_DAYS) are loaded; an article cannot be published
  after it was last modified, so older entries could never pass the gate.
  Entries without a lastmod are not loaded. The Report id check makes
  re-reading the window safe, so no cursor is kept.
- Scope: every publication type and blog post. Paths of podcasts, videos,
  topic hubs and map index pages are excluded before any page is loaded.
- Per article page (plain HTTP, no challenge): title (og:title, else
  citation_title), description, author (citation_author) and the published
  date (citation_publication_date, else JSON-LD datePublished), and the body
  from the article's body field. Pages that are not a full article (author
  profiles, listings) are skipped.
- The publisher's own fundraising, event and job posts are skipped by a
  title/slug regex (CENTER_FOR_IMMIGRATION_STUDIES_PROMO_EXCLUDE).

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

# XML namespace used in sitemaps.
SITEMAP_NS = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}

# Most sub-sitemaps of the index that are read in one poll (safety cap).
MAX_SUB_SITEMAPS = 20

# First path segments (lower case) that are never written articles: podcasts,
# videos, topic hubs, map indexes and site sections.
EXCLUDED_SECTIONS = {
    "parsing-immigration-policy": "podcast",
    "podcasts": "podcast",
    "video": "video",
    "videos": "video",
    "immigration-topic": "topic page",
    "immigration-maps": "map index",
    "publicationauthors": "site page",
    "donate": "site page",
    "careers-center-immigration-studies": "site page",
    "email-updates": "site page",
    "contact": "site page",
}

# Default promotion rule: the publisher's own fundraising, event and job posts.
# Matched case-insensitively against the title and against the URL slug with
# hyphens read as spaces. Override with CENTER_FOR_IMMIGRATION_STUDIES_PROMO_EXCLUDE;
# "off" turns the rule off (an empty value falls back to this default).
DEFAULT_PROMO_EXCLUDE = (
    r"giving tuesday|\bdonat(e|ion|ions)\b|year[- ]end (appeal|giving)|"
    r"^(event|panel|webinar|livestream|save the date)\s*:|"
    r"\binternships?\b|job (opening|posting)|now hiring"
)

# JSON-LD types that describe the article itself.
LD_ARTICLE_TYPES = ("BlogPosting", "Report", "Article", "NewsArticle", "ScholarlyArticle")

# Elements removed from the extracted body before it goes into the PDF.
STRIP_SELECTORS = ["script", "style", "iframe", "noscript", "nav", "form", ".social", ".share"]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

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


def _in_window(lastmod, start):
    """
    Input:  the sitemap <lastmod> text (or None) and the first day of the
            window (a date).
    Process: lastmod on or after the start; a missing or unparseable lastmod
             is outside the window (the sitemap holds over 14,000 entries).
    Output: True when the article page should be loaded.
    """
    try:
        return date.fromisoformat((lastmod or "").strip()[:10]) >= start
    except ValueError:
        return False


def _section(url):
    """
    Input:  an article URL.
    Process: first path segment, lower case.
    Output: section string ("" for the site root).
    """
    parts = [p for p in urlparse(url).path.split("/") if p]
    return parts[0].lower() if parts else ""


def excluded_kind(url):
    """
    Input:  an article URL from the sitemap.
    Process: compare the first path segment with EXCLUDED_SECTIONS; the site
             root is excluded too.
    Output: the exclusion reason ("podcast", "video", ...), or "" when in scope.
    """
    section = _section(url)
    if not section:
        return "site page"
    return EXCLUDED_SECTIONS.get(section, "")


def _slug(url):
    """Input: an article URL. Output: its last path segment, as a fallback title."""
    return urlparse(url).path.rstrip("/").rsplit("/", 1)[-1] or url


def _parse_date(value):
    """
    Input:  a date string from the page: "2026-12-03" (citation tag), an ISO
            8601 timestamp, or the JSON-LD form "December 3, 2026 - 11:32am".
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
        for fmt in ("%B %d, %Y - %I:%M%p", "%B %d, %Y", "%b %d, %Y"):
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


def _meta(soup, attr, key):
    """
    Input:  a parsed page, the attribute ("property" or "name") and its value.
    Process: read the content of the first matching <meta>.
    Output: stripped content string ("" when absent).
    """
    tag = soup.find("meta", attrs={attr: key})
    return (tag.get("content") or "").strip() if tag else ""


def _ld_items(soup):
    """
    Input:  a parsed page.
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


def extract_metadata(soup):
    """
    Input:  a parsed article page.
    Process: title from og:title, citation_title or <title>; description from
             og:description or the description meta; authors from the
             citation_author tags; published from citation_publication_date,
             else JSON-LD datePublished of the article item.
    Output: dict {title, description, author, published} (values may be None).
    """
    title = _meta(soup, "property", "og:title") or _meta(soup, "name", "citation_title")
    if not title and soup.title and soup.title.string:
        title = soup.title.string.split("|")[0].strip()
    description = _meta(soup, "property", "og:description") or _meta(soup, "name", "description")
    authors = [(t.get("content") or "").strip()
               for t in soup.find_all("meta", attrs={"name": "citation_author"})]
    authors = [a for a in authors if a]
    published = _parse_date(_meta(soup, "name", "citation_publication_date"))
    if not published:
        for item in _ld_items(soup):
            types = item.get("@type", "")
            types = types if isinstance(types, list) else [types]
            if any(t in LD_ARTICLE_TYPES for t in types):
                published = _parse_date(item.get("datePublished") if isinstance(item.get("datePublished"), str) else "")
                if published:
                    break
    return {"title": (title or "").strip() or None, "description": (description or "").strip(),
            "author": ", ".join(authors) or None, "published": published}


def extract_content(soup):
    """
    Input:  a parsed article page.
    Process: find the full article (<article class="... full ...">); its
             largest body field (.field--name-body) is the body, else the
             article itself; STRIP_SELECTORS are removed from it.
    Output: (body HTML, plain text, is_article); ("", "", False) when the page
            holds no full article (author profile, listing).
    """
    article = None
    for el in soup.select("article"):
        if "full" in (el.get("class") or []):
            article = el
            break
    if article is None:
        return "", "", False
    fields = [el for el in article.select(".field--name-body") if el.get_text(" ", strip=True)]
    content = max(fields, key=lambda el: len(el.get_text(" ", strip=True))) if fields else article
    for sel in STRIP_SELECTORS:
        for el in content.select(sel):
            el.decompose()
    text = " ".join(content.get_text(" ", strip=True).split())
    return str(content), text, True


def parse_article_page(page_html):
    """
    Input:  the HTML of an article page.
    Process: metadata, then the cleaned body.
    Output: dict {title, description, author, published, html, text, is_article}.
    """
    soup = BeautifulSoup(page_html, "lxml")
    page = extract_metadata(soup)
    page["html"], page["text"], page["is_article"] = extract_content(soup)
    return page


def parse_sitemap(xml_bytes):
    """
    Input:  the bytes of a sitemap or sitemap index.
    Process: parse the XML; collect <sitemap><loc> (index) and
             <url><loc>/<lastmod> (url set) entries.
    Output: (list of sub-sitemap URLs, list of (url, lastmod or None)).
    Raises: ElementTree.ParseError on malformed XML.
    """
    root = ElementTree.fromstring(xml_bytes)
    subs = [(el.findtext("sm:loc", default="", namespaces=SITEMAP_NS) or "").strip()
            for el in root.findall("sm:sitemap", SITEMAP_NS)]
    entries = []
    for url_el in root.findall("sm:url", SITEMAP_NS):
        loc = (url_el.findtext("sm:loc", default="", namespaces=SITEMAP_NS) or "").strip()
        if loc:
            lastmod = (url_el.findtext("sm:lastmod", default="", namespaces=SITEMAP_NS) or "").strip()
            entries.append((loc, lastmod or None))
    return [s for s in subs if s], entries


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class CenterForImmigrationStudiesConnector(ReportConnector):
    """
    Input:  config.yml / environment settings.
    Process: mirrors cis.org publications and blog posts into Reports
             (source parts only; the kit does the rest).
    Output: a ReportConnector.
    """

    NAME = "Center for Immigration Studies"
    AUTHOR_DESCRIPTION = ("Center for Immigration Studies. Washington, D.C. research "
                          "organization that favors lower immigration levels and stricter "
                          "enforcement (restrictionist). Source organization for ingested reports.")
    FILE_PREFIX = "cis"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on cis.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "CENTER_FOR_IMMIGRATION_STUDIES_BASE_URL", ["center_for_immigration_studies", "base_url"],
            config, default="https://cis.org").rstrip("/")
        self.sitemap_url = f"{self.base_url}/sitemap.xml"
        raw = get_config_variable(
            "CENTER_FOR_IMMIGRATION_STUDIES_PROMO_EXCLUDE",
            ["center_for_immigration_studies", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE)
        raw = (raw or "").strip() or DEFAULT_PROMO_EXCLUDE
        if raw.lower() == "off":
            raw = ""  # rule turned off
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw else None
        except re.error as exc:
            raise RuntimeError(f"CENTER_FOR_IMMIGRATION_STUDIES_PROMO_EXCLUDE is not a valid regex "
                               f"({exc}): {raw!r}. Refusing to start.")
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "text/html, application/xhtml+xml, application/xml;q=0.9, */*;q=0.8",
        })
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # Source
    # ------------------------------------------------------------------ #

    def _get_xml(self, url):
        """
        Input:  a sitemap URL.
        Process: GET and parse it.
        Output: (sub-sitemap URLs, entries), or None on a fetch/parse error.
        """
        try:
            resp = self.session.get(url, timeout=90)
            resp.raise_for_status()
            return parse_sitemap(resp.content)
        except Exception as exc:  # noqa: BLE001 - cycle is skipped
            self.log("error", f"Failed to read sitemap {url}: {exc}")
            return None

    def fetch_sitemap(self):
        """
        Input:  none.
        Process: read the sitemap; when it is an index, read each of its
                 pages (request_delay apart, at most MAX_SUB_SITEMAPS). Any
                 failure fails the whole read, so a partial list is never
                 taken for the full one.
        Output: list of (url, lastmod or None), or None on any failure.
        """
        top = self._get_xml(self.sitemap_url)
        if top is None:
            return None
        subs, entries = top
        for sub in subs[:MAX_SUB_SITEMAPS]:
            time.sleep(self.request_delay)
            part = self._get_xml(sub)
            if part is None:
                return None
            entries.extend(part[1])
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
        Process: read the sitemap; keep the entries whose lastmod is inside
                 the freshness window, oldest first; load each in-scope one
                 (request_delay apart). Excluded paths are kept without a
                 page load so the run log counts them.
        Output: list of item dicts {url, lastmod, page, error, excluded}, or
                None when the sitemap could not be read.
        """
        entries = self.fetch_sitemap()
        if entries is None:
            return None
        start = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).date()
        window = sorted(((u, m) for u, m in entries if _in_window(m, start)), key=lambda e: e[1])
        items, loaded, seen = [], 0, set()
        for url, lastmod in window:
            if url in seen:
                continue
            seen.add(url)
            kind = excluded_kind(url)
            if kind:
                items.append({"url": url, "lastmod": lastmod, "page": None, "error": None, "excluded": kind})
                continue
            if loaded:
                time.sleep(self.request_delay)
            loaded += 1
            page, error = self.fetch_page(url)
            items.append({"url": url, "lastmod": lastmod, "page": page, "error": error, "excluded": ""})
        self.last_stats = {"entries": len(entries), "window": len(items), "loaded": loaded}
        return items

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: an item. Output: its article URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """Input: an item. Output: the page's published date (ISO 8601), or None."""
        return (item.get("page") or {}).get("published")

    def is_promotion(self, item):
        """
        Input:  an item with its page.
        Process: test the promotion regex against the title and against the
                 URL slug with hyphens read as spaces.
        Output: True when the item is a publisher promotion post.
        """
        if self.promo_re is None:
            return False
        title = (item.get("page") or {}).get("title") or ""
        slug = _slug(self.item_url(item)).replace("-", " ")
        return bool(self.promo_re.search(title) or self.promo_re.search(slug))

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: an excluded path, a failed page load, a page that is not a
                 full article, or a publisher promotion first, then the kit's
                 checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        if item.get("excluded"):
            return item["excluded"]
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        page = item.get("page") or {}
        if not page.get("is_article"):
            return "not an article page"
        if self.is_promotion(item):
            return "publisher promotion"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  an item with its loaded page.
        Process: title (slug when empty), description, body HTML and text,
                 author byline.
        Output: Article.
        """
        page = item.get("page") or {}
        url = item["url"]
        return Article(
            url=url,
            title=page.get("title") or _slug(url),
            published=self.item_published(item),
            summary=page.get("description") or "",
            html=page.get("html") or "",
            text=page.get("text") or page.get("description") or "",
            byline={"author": page["author"]} if page.get("author") else None,
        )

    def describe_cycle(self, items):
        """Input: the items. Output: sitemap and page-load counts, for the log."""
        s = self.last_stats
        return (f"{s.get('entries', 0)} sitemap entries, {s.get('window', len(items))} inside the "
                f"{_window_days()}-day window, {s.get('loaded', 0)} pages loaded")

    def startup_check(self):
        """Input: none. Process: probe the sitemap index once (non-fatal). Output: None."""
        top = self._get_xml(self.sitemap_url)
        if top is None:
            self.log("error", f"Sitemap {self.sitemap_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Sitemap reachable at {self.sitemap_url}: {len(top[0])} sitemap pages.")


if __name__ == "__main__":
    try:
        sys.exit(CenterForImmigrationStudiesConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
