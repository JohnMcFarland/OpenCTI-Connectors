"""
Trellix blog OpenCTI connector.

External-import connector that ingests posts from the Trellix blog
(https://www.trellix.com/blogs/) as OpenCTI Reports, one per post, each with
a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Enumeration: the site's English sitemap (the only listing surface; the
  origin publishes no RSS feed). Post URLs have the form
  /blogs/<category>/<slug>/ and only the configured categories are kept
  (TRELLIX_CATEGORIES, default research and platform), newest lastmod first.
- Page loads: the origin rejects plain HTTP clients, so pages are fetched with
  curl_cffi impersonating a desktop browser. Only posts whose sitemap lastmod
  falls inside the freshness window are loaded (a post is never modified
  before it is published, so an older lastmod cannot belong to a fresh post).
- Per post: title (og:title, else the article heading), description (meta
  description), published date (the article dateline, ignoring an "Updated"
  date; else the releaseDate meta tag), the canonical URL, and the article
  container (.stories-category) as the PDF body.

Targets pycti==6.9.13. ASCII only.
"""

import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from xml.etree import ElementTree as ET

from bs4 import BeautifulSoup
from curl_cffi import requests as cfreq
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import Article, ReportConnector  # noqa: E402

MIN_VALID_YEAR = 2000           # earlier years in a dateline are parse noise
ARTICLE_SELECTOR = ".stories-category"
LASTMOD_SLACK_DAYS = 1          # lastmod is a date only; allow one day of slack

# Blog post URL: /blogs/<category>/<slug>/ on any host.
_POST_URL_RE = re.compile(
    r"^https?://[^/]+/blogs/(?P<category>[a-z0-9][a-z0-9-]*)/(?P<slug>[^/]+)/?$",
    re.IGNORECASE,
)

# "Month D, YYYY" (full or abbreviated month name, optional dot) in a dateline.
_DATELINE_DATE_RE = re.compile(r"\b([A-Za-z]{3,9})\.?\s+(\d{1,2}),\s*(\d{4})(?!\d)")
# An "Updated" label right before a date marks a revision date, not publication.
_UPDATED_PREFIX_RE = re.compile(r"updated\W*$", re.IGNORECASE)

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}


# ---------------------------------------------------------------------- #
# Parsing helpers (pure functions, tested offline)
# ---------------------------------------------------------------------- #

def _local_name(tag):
    """
    Input:  an XML tag, possibly namespaced ("{ns}url").
    Process: drop the namespace part.
    Output: the local tag name ("url").
    """
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _date_from_dateline(dateline):
    """
    Input:  the article dateline text, e.g. "By A. Author - November 18, 2026".
    Process: take the first "Month D, YYYY" date that is not preceded by an
             "Updated" label and whose year is plausible.
    Output: aware UTC datetime at midnight, or None.
    """
    if not dateline:
        return None
    for match in _DATELINE_DATE_RE.finditer(dateline):
        month = _MONTHS.get(match.group(1)[:3].lower())
        if month is None:
            continue
        # Skip "Updated <date>": that is a revision date, not publication.
        preceding = dateline[max(0, match.start() - 14):match.start()]
        if _UPDATED_PREFIX_RE.search(preceding):
            continue
        day, year = int(match.group(2)), int(match.group(3))
        if not MIN_VALID_YEAR <= year <= datetime.now(timezone.utc).year + 1:
            continue
        try:
            return datetime(year, month, day, tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _date_from_release_meta(raw):
    """
    Input:  the releaseDate meta value (ISO 8601, e.g. "2026-11-18T12:51:00.000Z").
    Process: parse it; naive values count as UTC; implausible years are dropped.
    Output: aware UTC datetime, or None.
    """
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    if parsed.year < MIN_VALID_YEAR:
        return None
    return parsed.astimezone(timezone.utc)


def published_iso(meta):
    """
    Input:  page metadata dict (dateline, release_date).
    Process: the dateline date first, then the releaseDate meta tag.
    Output: ISO 8601 string with +00:00, or None when neither gives a date
            (the kit then skips the post as undated).
    """
    dt = _date_from_dateline(meta.get("dateline")) or _date_from_release_meta(meta.get("release_date"))
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00") if dt else None


def _meta_content(soup, selector):
    """
    Input:  parsed page and a CSS selector for a <meta> tag.
    Process: read its content attribute.
    Output: stripped content, or None when the tag or attribute is missing.
    """
    tag = soup.select_one(selector)
    if tag and tag.get("content"):
        return tag["content"].strip()
    return None


def parse_article_page(page_html):
    """
    Input:  article page HTML.
    Process: read the canonical URL, og:title, the article heading, the meta
             description, the releaseDate meta tag, the dateline (only from
             inside the article container), and the article container itself
             (its HTML for the PDF, its text for the classifier).
    Output: metadata dict; "body_html" is "" when the container is absent.
    """
    soup = BeautifulSoup(page_html or "", "html.parser")
    article = soup.select_one(ARTICLE_SELECTOR)

    canonical_tag = soup.select_one('link[rel="canonical"]')
    canonical = canonical_tag["href"].strip() if canonical_tag and canonical_tag.get("href") else None

    heading = dateline = None
    if article is not None:
        h1 = article.select_one("h1")
        heading = h1.get_text(strip=True) if h1 else None
        dl = article.select_one("p.dateline")
        if dl:
            dateline = " ".join(dl.get_text().split())

    return {
        "canonical": canonical,
        "title": _meta_content(soup, 'meta[property="og:title"]'),
        "heading": heading,
        "description": (_meta_content(soup, 'meta[name="description"]')
                        or _meta_content(soup, 'meta[property="og:description"]')),
        "release_date": _meta_content(soup, 'meta[name="releaseDate"]'),
        "dateline": dateline,
        # The whole article container goes into the PDF, as it always has.
        "body_html": str(article) if article is not None else "",
        "text": " ".join(article.get_text(" ").split()) if article is not None else "",
    }


def parse_sitemap(xml_text, categories):
    """
    Input:  sitemap XML text and the allowed category slugs.
    Process: collect every <url> whose <loc> is a blog post in an allowed
             category (first occurrence wins), with its <lastmod>.
    Output: list of (lastmod, url), newest lastmod first.
    Raises: ET.ParseError on malformed XML.
    """
    root = ET.fromstring(xml_text)
    entries, seen = [], set()
    for url_el in root.iter():
        if _local_name(url_el.tag) != "url":
            continue
        loc = lastmod = ""
        for child in url_el:
            name = _local_name(child.tag)
            if name == "loc":
                loc = (child.text or "").strip()
            elif name == "lastmod":
                lastmod = (child.text or "").strip()
        if not loc or loc in seen:
            continue
        match = _POST_URL_RE.match(loc)
        if not match or match.group("category").lower() not in categories:
            continue
        seen.add(loc)
        entries.append((lastmod, loc))
    entries.sort(key=lambda e: (e[0], e[1]), reverse=True)
    return entries


def _lastmod_date(raw):
    """
    Input:  a sitemap lastmod value ("YYYY-MM-DD" or a full ISO 8601 time).
    Process: parse its date part.
    Output: a date, or None when missing or unparseable.
    """
    try:
        return datetime.fromisoformat((raw or "").strip()[:10]).date()
    except ValueError:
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


def lastmod_in_window(raw, now=None):
    """
    Input:  a sitemap lastmod value; now (for tests).
    Process: compare with the freshness window plus one day of slack. A
             missing or unparseable lastmod counts as inside, so the page is
             loaded and the real date decides.
    Output: bool.
    """
    day = _lastmod_date(raw)
    if day is None:
        return True
    start = (now or datetime.now(timezone.utc)).date() - timedelta(days=_window_days() + LASTMOD_SLACK_DAYS)
    return day >= start


# ---------------------------------------------------------------------- #
# Connector
# ---------------------------------------------------------------------- #

class TrellixBlogConnector(ReportConnector):
    """Mirrors Trellix blog posts into Reports (source parts only)."""

    NAME = "Trellix"
    AUTHOR_DESCRIPTION = "Trellix threat intelligence and research."
    FILE_PREFIX = "trellix"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on www.trellix.com"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on an empty category
                 list); prepare the browser-impersonating HTTP session.
        Output: None.
        Raises: ValueError when TRELLIX_CATEGORIES resolves to nothing.
        """
        self.base_url = (get_config_variable(
            "TRELLIX_BASE_URL", ["trellix_blog", "base_url"], config,
            default="https://www.trellix.com") or "https://www.trellix.com").rstrip("/")
        # The English sitemap declared in robots.txt; empty = derived from base_url.
        self.sitemap_url = get_config_variable(
            "TRELLIX_SITEMAP_URL", ["trellix_blog", "sitemap_url"], config,
            default="") or f"{self.base_url}/en.sitemap.xml"
        categories_raw = get_config_variable(
            "TRELLIX_CATEGORIES", ["trellix_blog", "categories"], config,
            default="research,platform")
        self.categories = [
            slug.strip().strip("/").lower()
            for slug in str(categories_raw).split(",")
            if slug.strip().strip("/")
        ]
        if not self.categories:
            raise ValueError("TRELLIX_CATEGORIES resolved to an empty list")
        # Tries per article page load, with a doubling back-off between them.
        self.page_retries = max(1, get_config_variable(
            "TRELLIX_PAGE_RETRIES", ["trellix_blog", "page_retries"], config,
            isNumber=True, default=3))
        self.session = cfreq.Session(impersonate="chrome")
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # Sitemap and page loads
    # ------------------------------------------------------------------ #

    def enumerate_posts(self):
        """
        Input:  none.
        Process: GET the sitemap and keep the in-scope blog posts.
        Output: list of (lastmod, url) newest first, or None on any fetch,
                HTTP or parse error.
        """
        try:
            resp = self.session.get(self.sitemap_url, timeout=90,
                                    headers={"Accept": "application/xml, text/xml, */*"})
        except Exception as exc:  # noqa: BLE001 - the cycle is skipped
            self.log("error", f"Sitemap fetch failed ({self.sitemap_url}): {exc}")
            return None
        if resp.status_code != 200 or not resp.content.strip():
            self.log("error", f"Sitemap {self.sitemap_url} returned HTTP {resp.status_code}.")
            return None
        try:
            return parse_sitemap(resp.text, self.categories)
        except ET.ParseError as exc:
            self.log("error", f"Sitemap XML parse error: {exc}")
            return None

    def load_page(self, url):
        """
        Input:  an article URL.
        Process: GET the page and parse it; an HTTP error, a missing article
                 container or a missing title is a failed try. Up to
                 page_retries tries, request_delay seconds before the second
                 and doubling (at most 60) after that.
        Output: (meta dict, None), or (None, error text) after the last try.
        """
        delay, error = self.request_delay, None
        for attempt in range(1, self.page_retries + 1):
            try:
                resp = self.session.get(url, timeout=60)
                if resp.status_code != 200:
                    raise RuntimeError(f"HTTP {resp.status_code}")
                meta = parse_article_page(resp.text)
                if not meta["body_html"]:
                    raise RuntimeError("article container absent")
                if not (meta["title"] or meta["heading"]):
                    raise RuntimeError("article carries no title")
                return meta, None
            except Exception as exc:  # noqa: BLE001 - retried, then skipped this poll
                error = f"{type(exc).__name__}: {exc}"
                self.log("warning", f"Attempt {attempt}/{self.page_retries} failed for {url}: {error}")
                if attempt < self.page_retries:
                    time.sleep(delay)
                    delay = min(delay * 2, 60)
        return None, error

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def fetch_items(self):
        """
        Input:  none.
        Process: enumerate the sitemap; load the page of every post whose
                 lastmod is inside the window, request_delay seconds apart.
                 Posts outside the window are returned unloaded (the kit
                 skips them as stale from their lastmod date).
        Output: list of item dicts {url, lastmod, meta, error}, or None when
                the sitemap could not be read.
        """
        entries = self.enumerate_posts()
        if entries is None:
            return None
        items, loaded, failed = [], 0, 0
        for lastmod, url in entries:
            item = {"url": url, "lastmod": lastmod, "meta": None, "error": None}
            if lastmod_in_window(lastmod):
                if loaded:
                    time.sleep(self.request_delay)
                item["meta"], item["error"] = self.load_page(url)
                loaded += 1
                failed += int(item["error"] is not None)
            items.append(item)
        self.last_stats = {"posts": len(entries), "loaded": loaded, "failed": failed}
        return items

    def item_url(self, item):
        """
        Input:  an item.
        Process: the page's canonical URL when it is a blog post URL (the
                 Report id is made from it), else the sitemap URL.
        Output: URL string ("" when missing).
        """
        canonical = ((item.get("meta") or {}).get("canonical") or "").strip()
        if canonical and _POST_URL_RE.match(canonical):
            return canonical
        return item.get("url") or ""

    def item_published(self, item):
        """
        Input:  an item.
        Process: the page date when the page was loaded; otherwise the sitemap
                 lastmod date (such posts are outside the window).
        Output: ISO 8601 string, or None.
        """
        if item.get("meta") is not None:
            return published_iso(item["meta"])
        day = _lastmod_date(item.get("lastmod"))
        return day.isoformat() + "T00:00:00+00:00" if day else None

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: a failed page load first, then the kit's checks (no URL,
                 freshness).
        Output: a reason string, or None when the post may be written.
        """
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  a loaded item.
        Process: title (og:title, else the heading, else the URL), the meta
                 description as summary, the article container HTML for the
                 PDF and its text for the classifier.
        Output: Article.
        """
        meta = item.get("meta") or {}
        url = self.item_url(item)
        return Article(
            url=url,
            title=meta.get("title") or meta.get("heading") or url,
            published=self.item_published(item),
            summary=meta.get("description") or "",
            html=meta.get("body_html") or "",
            text=meta.get("text") or meta.get("description") or "",
        )

    def describe_cycle(self, items):
        """Input: the items. Output: sitemap and page-load counts, for the log."""
        s = self.last_stats
        return (f"{s.get('posts', 0)} in-scope posts (categories={','.join(self.categories)}), "
                f"{s.get('loaded', 0)} pages loaded, {s.get('failed', 0)} failed")

    def startup_check(self):
        """Input: none. Process: probe the sitemap once (non-fatal). Output: None."""
        entries = self.enumerate_posts()
        if entries is None:
            self.log("error", f"Sitemap {self.sitemap_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Sitemap reachable at {self.sitemap_url}: {len(entries)} in-scope posts "
                             f"(categories={','.join(self.categories)}).")


if __name__ == "__main__":
    try:
        sys.exit(TrellixBlogConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
