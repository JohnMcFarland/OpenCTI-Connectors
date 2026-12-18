"""
Migration Observatory (University of Oxford) OpenCTI connector.

External-import connector that ingests briefings, commentaries and reports
from https://migrationobservatory.ox.ac.uk as OpenCTI Reports, one per
article, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the Yoast sitemaps of the publication types
  ({base_url}/{name}-sitemap.xml for each name in
  MIGRATION_OBSERVATORY_SECTIONS, default "briefing,commentary,report"),
  then one plain HTTP GET per article page. The WordPress REST API does not
  expose these post types and the RSS feed only carries an old placeholder
  post, so neither is used.
- Window: only sitemap entries whose <lastmod> falls inside the freshness
  window (CONNECTOR_MAX_AGE_DAYS) are loaded, oldest first. The Report id
  check makes re-reading the window safe, so no cursor is kept.
- Dates: briefings and many commentaries are revised in place. The page
  shows the date of its current edition under the title; that date is the
  Report's published date, with JSON-LD datePublished as the fallback. The
  Report id is the URL, so a later revision is not written a second time.
- Per article page: title (<h1> in the title block, else og:title),
  description (og:description), authors (the "by ..." people links) and the
  body (<article>), with scripts and chart embeds removed.
- robots.txt asks for a 600-second crawl delay; CONNECTOR_REQUEST_DELAY
  defaults to 600 for this connector (config.yml / docker-compose.yml).
- Event, webinar, vacancy, newsletter, podcast and video posts are skipped by
  a title/slug regex (MIGRATION_OBSERVATORY_PROMO_EXCLUDE).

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

DEFAULT_SECTIONS = "briefing,commentary,report"

# Elements removed from the extracted body before it goes into the PDF
# (scripts, interactive chart embeds, share widgets).
STRIP_SELECTORS = ["script", "style", "iframe", "noscript", "object", "form",
                   ".tableauPlaceholder", ".share"]

# Default promotion rule. Matched case-insensitively against the title and the
# URL slug with hyphens read as spaces. Override with
# MIGRATION_OBSERVATORY_PROMO_EXCLUDE; "off" turns the rule off (an empty
# value falls back to this default).
DEFAULT_PROMO_EXCLUDE = (
    r"^(event|webinar|conference|video)\b|\bwebinar\b|\bjoin us\b|\bjob (opening|posting)s?\b|"
    r"\bvacanc(y|ies)\b|we.re hiring|\bnewsletter\b|\bpodcast\b"
)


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
             is loaded (the sitemaps are small).
    Output: True when the article page should be loaded.
    """
    try:
        return date.fromisoformat((lastmod or "").strip()[:10]) >= start
    except ValueError:
        return True


def _parse_sections(value):
    """
    Input:  the SECTIONS setting (e.g. "briefing,commentary").
    Process: split on commas, keep sitemap-safe names, drop duplicates.
    Output: list of section names (the default list when none are valid).
    """
    out = []
    for part in str(value or "").split(","):
        part = part.strip().lower()
        if re.fullmatch(r"[a-z0-9_-]+", part) and part not in out:
            out.append(part)
    return out or DEFAULT_SECTIONS.split(",")


def is_index_page(url):
    """
    Input:  a sitemap URL.
    Process: an article sits three path segments deep
             (/resources/briefings/<slug>/); fewer is a section index.
    Output: True for a section index page.
    """
    return len([p for p in urlparse(url).path.split("/") if p]) < 3


def _slug(url):
    """Input: an article URL. Output: its last path segment, as a fallback title."""
    return urlparse(url).path.rstrip("/").rsplit("/", 1)[-1] or url


def _parse_date(value):
    """
    Input:  a date string: the visible "27 Nov 2026" / "27 November 2026", or
            an ISO 8601 timestamp.
    Process: the day-month-year forms first, then ISO 8601; naive values are UTC.
    Output: ISO 8601 string with +00:00, or None when unparseable.
    """
    raw = " ".join((value or "").split())
    if not raw:
        return None
    dt = None
    for fmt in ("%d %b %Y", "%d %B %Y"):
        try:
            dt = datetime.strptime(raw, fmt)
            break
        except ValueError:
            continue
    if dt is None:
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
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


def _ld_published(soup):
    """
    Input:  a parsed page.
    Process: datePublished of the first JSON-LD item that has one (@graph unwrapped).
    Output: the raw date string, or "".
    """
    for script in soup.select('script[type="application/ld+json"]'):
        try:
            data = json.loads(script.string or "")
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(data, dict) and isinstance(data.get("@graph"), list):
            data = data["@graph"]
        for item in data if isinstance(data, list) else [data]:
            if isinstance(item, dict) and isinstance(item.get("datePublished"), str):
                return item["datePublished"]
    return ""


def extract_metadata(soup):
    """
    Input:  a parsed article page.
    Process: title from the title block's <h1> (else og:title without the
             site suffix); the edition date shown in the title block (else
             JSON-LD datePublished); description from og:description; authors
             from the people links of the "by ..." line in the article.
    Output: dict {title, description, author, published} (values may be None).
    """
    block = soup.select_one("#title")
    h1 = block.select_one("h1") if block else None
    title = h1.get_text(" ", strip=True) if h1 else ""
    if not title:
        title = re.sub(r"\s+-\s+Migration Observatory\s*$", "", _meta(soup, "property", "og:title"))
    published = None
    if block:
        for p in block.find_all("p"):
            published = _parse_date(p.get_text(" ", strip=True))
            if published:
                break
    published = published or _parse_date(_ld_published(soup))
    authors = []
    article = soup.select_one("article")
    if article:
        for p in article.find_all("p", limit=3):
            if p.get_text(" ", strip=True).lower().startswith("by "):
                authors = [a.get_text(" ", strip=True) for a in p.find_all("a")
                           if "/people/" in (a.get("href") or "")]
                break
    return {"title": title.strip() or None,
            "description": _meta(soup, "property", "og:description") or _meta(soup, "name", "description"),
            "author": ", ".join(a for a in authors if a) or None,
            "published": published}


def extract_content(soup):
    """
    Input:  a parsed article page.
    Process: the <article> element with STRIP_SELECTORS removed.
    Output: (body HTML, plain text); ("", "") when the page has no article.
    """
    content = soup.select_one("article")
    if content is None:
        return "", ""
    for sel in STRIP_SELECTORS:
        for el in content.select(sel):
            el.decompose()
    text = " ".join(content.get_text(" ", strip=True).split())
    return str(content), text


def parse_article_page(page_html):
    """
    Input:  the HTML of an article page.
    Process: metadata, then the cleaned body.
    Output: dict {title, description, author, published, html, text}.
    """
    soup = BeautifulSoup(page_html, "lxml")
    page = extract_metadata(soup)
    page["html"], page["text"] = extract_content(soup)
    return page


def parse_sitemap(xml_bytes):
    """
    Input:  the bytes of a url-set sitemap.
    Process: parse the XML; collect <url><loc>/<lastmod> entries.
    Output: list of (url, lastmod or None).
    Raises: ElementTree.ParseError on malformed XML.
    """
    root = ElementTree.fromstring(xml_bytes)
    entries = []
    for url_el in root.findall("sm:url", SITEMAP_NS):
        loc = (url_el.findtext("sm:loc", default="", namespaces=SITEMAP_NS) or "").strip()
        if loc:
            lastmod = (url_el.findtext("sm:lastmod", default="", namespaces=SITEMAP_NS) or "").strip()
            entries.append((loc, lastmod or None))
    return entries


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class MigrationObservatoryConnector(ReportConnector):
    """
    Input:  config.yml / environment settings.
    Process: mirrors Migration Observatory briefings, commentaries and reports
             into Reports (source parts only; the kit does the rest).
    Output: a ReportConnector.
    """

    NAME = "Migration Observatory"
    AUTHOR_DESCRIPTION = ("The Migration Observatory at the University of Oxford. Independent, "
                          "non-partisan data analysis of international migration and migrants "
                          "in the UK. Source organization for ingested reports.")
    FILE_PREFIX = "migobs"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on migrationobservatory.ox.ac.uk"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "MIGRATION_OBSERVATORY_BASE_URL", ["migration_observatory", "base_url"], config,
            default="https://migrationobservatory.ox.ac.uk").rstrip("/")
        self.sections = _parse_sections(get_config_variable(
            "MIGRATION_OBSERVATORY_SECTIONS", ["migration_observatory", "sections"], config,
            default=DEFAULT_SECTIONS))
        raw = get_config_variable(
            "MIGRATION_OBSERVATORY_PROMO_EXCLUDE", ["migration_observatory", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE)
        raw = (raw or "").strip() or DEFAULT_PROMO_EXCLUDE
        if raw.lower() == "off":
            raw = ""  # rule turned off
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw else None
        except re.error as exc:
            raise RuntimeError(f"MIGRATION_OBSERVATORY_PROMO_EXCLUDE is not a valid regex ({exc}): "
                               f"{raw!r}. Refusing to start.")
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "text/html, application/xhtml+xml, application/xml;q=0.9, */*;q=0.8",
        })
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # Source
    # ------------------------------------------------------------------ #

    def sitemap_url(self, section):
        """Input: a section name. Output: its Yoast sitemap URL."""
        return f"{self.base_url}/{section}-sitemap.xml"

    def fetch_sitemap(self, section):
        """
        Input:  a section name.
        Process: GET and parse that section's sitemap.
        Output: list of (url, lastmod or None), or None on a fetch/parse error.
        """
        url = self.sitemap_url(section)
        try:
            resp = self.session.get(url, timeout=60)
            resp.raise_for_status()
            return parse_sitemap(resp.content)
        except Exception as exc:  # noqa: BLE001 - section skipped this poll
            self.log("error", f"Failed to read sitemap {url}: {exc}")
            return None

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
        Process: read each section sitemap (request_delay apart); keep the
                 article entries whose lastmod is inside the freshness
                 window, oldest first; load each page (request_delay apart).
        Output: list of item dicts {url, lastmod, section, page, error}, or
                None when every sitemap failed.
        """
        start = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).date()
        window, failed, total, requests_made = [], [], 0, 0
        for section in self.sections:
            if requests_made:
                time.sleep(self.request_delay)
            requests_made += 1
            entries = self.fetch_sitemap(section)
            if entries is None:
                failed.append(section)
                continue
            total += len(entries)
            window.extend((url, lastmod, section) for url, lastmod in entries
                          if not is_index_page(url) and _in_window(lastmod, start))
        if len(failed) == len(self.sections):
            return None
        window.sort(key=lambda e: e[1] or "")
        items, seen = [], set()
        for url, lastmod, section in window:
            if url in seen:
                continue
            seen.add(url)
            time.sleep(self.request_delay)
            page, error = self.fetch_page(url)
            items.append({"url": url, "lastmod": lastmod, "section": section, "page": page, "error": error})
        self.last_stats = {"entries": total, "loaded": len(items), "failed": failed}
        return items

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: an item. Output: its article URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """Input: an item. Output: the page's edition date (ISO 8601), or None."""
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
        Process: a failed page load or a publisher promotion first, then the
                 kit's checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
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
        failed = s.get("failed") or []
        return (f"{s.get('entries', 0)} sitemap entries in {','.join(self.sections)}, "
                f"{s.get('loaded', len(items))} inside the {_window_days()}-day window loaded"
                + (f"; failed: {','.join(failed)}" if failed else ""))

    def startup_check(self):
        """Input: none. Process: probe the first section sitemap (non-fatal). Output: None."""
        entries = self.fetch_sitemap(self.sections[0])
        if entries is None:
            self.log("error", f"Sitemap {self.sitemap_url(self.sections[0])} unreachable at startup; "
                              "retrying next cycle.")
        else:
            self.log("info", f"Sitemap reachable: {len(entries)} '{self.sections[0]}' entries; "
                             f"request delay {self.request_delay} s.")


if __name__ == "__main__":
    try:
        sys.exit(MigrationObservatoryConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
