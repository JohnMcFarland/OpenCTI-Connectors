"""
404 Media OpenCTI connector.

External-import connector that ingests 404 Media journalism from
https://www.404media.co as OpenCTI Reports, one per article, each with a PDF
of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the public front-end listing of the Ghost site (the Ghost Content
  API needs a key that is not public). The listing is walked page by page:
  {base_url}/, then {base_url}/page/N/, until an HTTP 404 (end of
  pagination), a page with no new article links, or a page whose new
  articles are all outside the freshness window (CONNECTOR_MAX_AGE_DAYS).
- Article permalinks come from the listing HTML: the Ghost theme's card links
  (a.post-card__image, .post-card__title a), or, when the theme has none, any
  single-segment link on the site host that is not a known non-article path.
  A URL listed on more than one page is read once.
- Per article: one plain HTTP GET of the article page for its metadata
  (og:title, else <title>; og:description; article:published_time with a
  JSON-LD datePublished fallback) and its body: the first matching content
  container, with the member call-to-action blocks removed.
- PDF: the shared pdf-renderer renders that cleaned body HTML (RENDER_MODE
  "html"), so no PDF library runs in this container.
- Reports written by earlier versions of this connector (Report ids derived
  from name and date) are recognised by their External Reference URL and
  skipped, so they are not written a second time.
- The publisher's own subscription and sale posts are skipped by a title/slug
  regex (FOUR04MEDIA_PROMO_EXCLUDE).

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
import json
import os
import re
import sys
import time
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.freshness import is_fresh  # noqa: E402
from microservices.report_connector import Article, ReportConnector, report_id  # noqa: E402

# Browser User-Agent for the listing and article requests.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# Hard stop for the listing walk (the freshness window normally ends it early).
MAX_LISTING_PAGES = 500

# Single-segment site paths that are never articles (used by the generic-link fallback).
NON_ARTICLE_SLUGS = frozenset({
    "tag", "author", "page", "ghost", "members", "email",
    "archive", "about", "faq", "contact", "privacy", "subscribe",
    "podcast", "membership", "tips", "signup", "signin", "rss",
    "feed", "sitemap", "r", "webmentions", "404",
})

# Article body containers, most specific first; the first match is the PDF body.
CONTENT_SELECTORS = [
    ".post__content",
    ".gh-content",
    ".post-content",
    ".post-full-content",
    "article .kg-canvas",
    "article",
]

# Blocks removed from the body before rendering (member sign-up call-to-action).
STRIP_SELECTORS = [".outpost-pub-container"]

# Default promotion rule: the publisher's own subscription and sale posts.
# Matched case-insensitively against the title and against the URL slug with
# hyphens read as spaces. Override with FOUR04MEDIA_PROMO_EXCLUDE; "off" turns
# the rule off (an empty value falls back to the config.yml default).
DEFAULT_PROMO_EXCLUDE = (
    r"support (cyber )?journalism|cyber monday sale|black friday sale|"
    r"subscription sale|gift (a )?subscription"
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


def _slug(url):
    """
    Input:  an article URL.
    Process: last non-empty path segment.
    Output: the slug, or "article" for a bare host URL.
    """
    path = urlparse(url).path.strip("/")
    return path.split("/")[-1] if path else "article"


def extract_metadata(soup):
    """
    Input:  BeautifulSoup of an article page.
    Process: title from og:title, else the <title> tag; description from
             og:description; published from article:published_time, else the
             first JSON-LD node with datePublished.
    Output: dict {title, published (str or None), description}; title and
            description are plain text.
    """
    def _meta(prop):
        """Input: an Open Graph property name. Output: its content, or None."""
        tag = soup.find("meta", property=prop)
        return tag["content"].strip() if tag and tag.get("content") else None

    title = _meta("og:title") or (soup.title.string if soup.title else None)
    description = _meta("og:description") or ""
    published = _meta("article:published_time")

    if not published:
        # JSON-LD fallback: a single node, a list of nodes, or an @graph.
        for script in soup.find_all("script", type="application/ld+json"):
            try:
                data = json.loads(script.string or "")
                nodes = data if isinstance(data, list) else data.get("@graph", [data])
                for node in nodes:
                    if isinstance(node, dict) and node.get("datePublished"):
                        published = node["datePublished"]
                        break
            except (json.JSONDecodeError, TypeError, AttributeError):
                continue
            if published:
                break

    return {
        "title": _strip_html(title or ""),
        "published": published,
        "description": _strip_html(description),
    }


def extract_content(soup):
    """
    Input:  BeautifulSoup of an article page.
    Process: take the first container in CONTENT_SELECTORS and remove the
             STRIP_SELECTORS blocks from it.
    Output: the content Tag, or None when no container matches.
    """
    for selector in CONTENT_SELECTORS:
        content = soup.select_one(selector)
        if content:
            for strip in STRIP_SELECTORS:
                for block in content.select(strip):
                    block.decompose()
            return content
    return None


def parse_article(page_html):
    """
    Input:  article page HTML.
    Process: metadata, then the cleaned body as HTML and as collapsed text.
    Output: dict {title, published, description, html, text}; html and text
            are "" when the page has no content container.
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    meta = extract_metadata(soup)
    content = extract_content(soup)
    meta["html"] = str(content) if content is not None else ""
    meta["text"] = " ".join(content.get_text(" ").split()) if content is not None else ""
    return meta


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class FourZeroFourMediaConnector(ReportConnector):
    """Mirrors 404 Media articles into Reports (source parts only)."""

    NAME = "404 Media"
    AUTHOR_DESCRIPTION = ("Independent technology and science journalism outlet "
                          "founded in 2023. Source organization for ingested reports.")
    FILE_PREFIX = "404media"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on 404media.co"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "FOUR04MEDIA_BASE_URL", ["four04media", "base_url"], config,
            default="https://www.404media.co").rstrip("/")
        raw = get_config_variable(
            "FOUR04MEDIA_PROMO_EXCLUDE", ["four04media", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE)
        raw = (raw or "").strip()
        if raw.lower() == "off":
            raw = ""  # rule turned off
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw else None
        except re.error as exc:
            raise RuntimeError(f"FOUR04MEDIA_PROMO_EXCLUDE is not a valid regex ({exc}): {raw!r}. "
                               "Refusing to start.")
        self.host = urlparse(self.base_url).netloc
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA})
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # Listing walk and article pages
    # ------------------------------------------------------------------ #

    def extract_article_urls(self, page_html):
        """
        Input:  listing page HTML.
        Process: take the Ghost card links; when the page has none, take every
                 link and drop known non-article paths. Relative links are made
                 absolute; only single-segment paths on the site host are kept.
        Output: unique article URLs ({base_url}/<slug>/) in first-seen order.
        """
        soup = BeautifulSoup(page_html or "", "lxml")
        seen, ordered = set(), []
        card_links = soup.select("a.post-card__image[href]") + soup.select(".post-card__title a[href]")
        targets = card_links if card_links else soup.find_all("a", href=True)
        for a_tag in targets:
            href = a_tag["href"]
            if href.startswith("/") and not href.startswith("//"):
                href = f"{self.base_url}{href}"
            parsed = urlparse(href)
            if parsed.netloc != self.host:
                continue
            path = parsed.path.strip("/")
            if not path or "/" in path:
                continue  # home page, tag/author pages and other nested paths
            if not card_links and path.lower() in NON_ARTICLE_SLUGS:
                continue
            url = f"{self.base_url}/{path}/"
            if url not in seen:
                seen.add(url)
                ordered.append(url)
        return ordered

    def load_article(self, url):
        """
        Input:  an article URL.
        Process: GET the article page and parse it.
        Output: item dict {url, meta, error}; meta is None and error holds the
                reason when the page could not be read.
        """
        try:
            resp = self.session.get(url, timeout=60)
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001 - the item is skipped this poll
            return {"url": url, "meta": None, "error": f"{type(exc).__name__}: {exc}"}
        return {"url": url, "meta": parse_article(resp.text), "error": None}

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def fetch_items(self):
        """
        Input:  none.
        Process: walk the listing pages; load every article not seen on an
                 earlier page, request_delay seconds apart; stop at a 404, a
                 page with no new article links, a page whose new articles are
                 all outside the freshness window, or MAX_LISTING_PAGES.
        Output: list of item dicts {url, meta, error}, or None when the first
                listing page could not be read.
        """
        items, seen, pages = [], set(), 0
        for page in range(1, MAX_LISTING_PAGES + 1):
            url = f"{self.base_url}/" if page == 1 else f"{self.base_url}/page/{page}/"
            if page > 1:
                time.sleep(self.request_delay)
            try:
                resp = self.session.get(url, timeout=60)
                if resp.status_code == 404 and page > 1:
                    break  # end of pagination
                resp.raise_for_status()
            except Exception as exc:  # noqa: BLE001 - this cycle is skipped or cut short
                if page == 1:
                    self.log("error", f"Failed to fetch listing {url}: {exc}")
                    return None
                self.log("warning", f"Listing page {page} failed ({exc}); using the items already read.")
                break
            pages += 1
            # The featured post repeats on every page; read each URL once.
            new_urls = [u for u in self.extract_article_urls(resp.text) if u not in seen]
            if not new_urls:
                if page == 1:
                    self.log("warning", "Listing page 1 has no article links "
                                        "(listing template changed?).")
                break
            any_fresh = False
            for article_url in new_urls:
                seen.add(article_url)
                time.sleep(self.request_delay)
                item = self.load_article(article_url)
                items.append(item)
                any_fresh = any_fresh or is_fresh(self.item_published(item))[0]
            if not any_fresh:
                break  # everything further down the listing is older
        else:
            self.log("warning", f"Hit MAX_LISTING_PAGES={MAX_LISTING_PAGES} without an end.")
        self.last_stats = {"pages": pages, "loaded": len(items)}
        return items

    def item_url(self, item):
        """Input: an item. Output: its article URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """Input: an item. Output: the page's published date string, or None."""
        return (item.get("meta") or {}).get("published")

    def is_promotion(self, item):
        """
        Input:  an item with its page metadata.
        Process: test the promotion regex against the title and against the
                 URL slug with hyphens read as spaces.
        Output: True when the item is a publisher promotion post.
        """
        if self.promo_re is None:
            return False
        title = (item.get("meta") or {}).get("title") or ""
        slug = _slug(self.item_url(item)).replace("-", " ")
        return bool(self.promo_re.search(title) or self.promo_re.search(slug))

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: a failed page load, a page without a title, or a publisher
                 promotion post first, then the kit's checks (no URL, freshness), then a page without a
                 content container; with OpenCTI connected, an article already
                 held by a Report from an earlier version of this connector
                 (its External Reference URL exists but the kit's Report id
                 does not).
        Output: a reason string, or None when the item may be written.
        """
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        meta = item.get("meta") or {}
        if not meta.get("title"):
            return "no title in page metadata"
        if self.is_promotion(item):
            return "publisher promotion"
        why = super().skip_reason(item)
        if why:
            return why
        if not meta.get("html"):
            return "no article content container"
        if self.helper is None:
            return None
        url = self.item_url(item)
        try:
            if self.helper.api.report.read(id=report_id(url)) is not None:
                return None  # the kit counts it as already present
            ref = self.helper.api.external_reference.read(filters={
                "mode": "and", "filterGroups": [],
                "filters": [{"key": "url", "values": [url]}]})
        except Exception as exc:  # noqa: BLE001 - retried next poll, never duplicated
            return f"reference lookup failed ({exc})"
        return "already ingested by an earlier version" if ref else None

    def build_article(self, item):
        """
        Input:  an item with its page metadata and body.
        Process: title (slug when empty), og:description as the summary, the
                 cleaned body HTML for the PDF and its text for the classifier
                 (the description when the body is empty).
        Output: Article.
        """
        meta = item.get("meta") or {}
        url = item["url"]
        description = meta.get("description") or ""
        return Article(
            url=url,
            title=meta.get("title") or _slug(url),
            published=meta.get("published"),
            summary=description,
            html=meta.get("html") or "",
            text=meta.get("text") or description,
        )

    def describe_cycle(self, items):
        """Input: the fetched items. Output: listing pages read and articles loaded, for the log."""
        return "listing pages: %s, articles loaded: %s" % (
            self.last_stats.get("pages", 0), self.last_stats.get("loaded", 0))

    def startup_check(self):
        """Input: none. Process: probe the site root once (non-fatal). Output: None."""
        try:
            resp = self.session.get(self.base_url, timeout=30)
        except Exception as exc:  # noqa: BLE001 - informational only
            self.log("error", f"Site {self.base_url} unreachable at startup ({exc}); retrying next cycle.")
            return
        if resp.status_code != 200:
            self.log("error", f"Site {self.base_url} returned HTTP {resp.status_code} at startup; "
                              "retrying next cycle.")
        else:
            self.log("info", f"Site reachable: {self.base_url}")


if __name__ == "__main__":
    try:
        sys.exit(FourZeroFourMediaConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
