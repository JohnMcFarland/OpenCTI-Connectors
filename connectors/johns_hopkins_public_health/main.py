"""
Johns Hopkins Bloomberg School of Public Health OpenCTI connector.

External-import connector that ingests news articles from
https://publichealth.jhu.edu as OpenCTI Reports, one per article, each with a
PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Discovery: /sitemap.xml and its sub-sitemaps, read with a plain HTTP client,
  else with the browser. In scope: /{year}/... and /{center}/{year}/...
- Article pages need a browser: they are opened in headless Chromium, in a
  child process with a time limit (browser_fetch.py). The browser is used only
  to fetch; the shared pdf-renderer makes the PDF (RENDER_MODE "html").
- Only pages that can be inside the freshness window are opened, judged by the
  sitemap's lastmod and the year in the URL.
- When bot protection refuses the sitemap or the pages, nothing tries to get
  past it: the run is recorded in OpenCTI as a work item in error.

Targets pycti==6.9.13. ASCII only.
"""

import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse
from xml.etree import ElementTree as ET

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.freshness import is_fresh  # noqa: E402
from microservices.report_connector import Article, ReportConnector  # noqa: E402
from browser_fetch import BROWSER_UA, fetch_pages, is_challenge  # noqa: E402

SITEMAP_DEPTH = 3           # nested sitemap levels followed
MAX_PAGE_LOADS = 50         # article pages opened per run, newest change first

# /{year}/{slug} or /{center}/{year}/{slug}
ARTICLE_PATH_RE = re.compile(r"^/(?:[a-z][a-z0-9-]+/)?(20\d{2})/.")

# Article body containers (Drupal), most specific first.
CONTENT_SELECTORS = [
    ".field-name--body.field-type--text-with-summary", ".field--name-body.field--type-text-with-summary",
    ".field-name--body", ".field--name-body", "article .content", "article .node__content",
    ".node__content", ".page-content", "article", "[role='main']", "main",
]
STRIP_SELECTORS = [
    "nav", "header", "footer", ".cookie-banner", ".cookie-consent", ".social-share",
    ".share-buttons", ".related-articles", ".related-content", ".newsletter-signup", ".sidebar",
    "aside", "script", "style", "iframe", ".breadcrumb", ".breadcrumbs",
    ".field-name--field-tags", ".field--name-field-tags", ".contextual",
]
SITE_SUFFIX_RE = re.compile(r"\s*[-|]\s*Johns Hopkins.*$", re.IGNORECASE)
# The school's own event, fundraising, admissions and ceremony posts (titles).
DEFAULT_PROMO_EXCLUDE = (
    r"register (now|today)|registration (is )?(now )?open|save the date|call for applications|"
    r"giving (tuesday|day)|open house|information session|apply (now|today)|"
    r"commencement|convocation|alumni (weekend|reunion)|career fair"
)


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def _text(element):
    """Input: a Tag or None. Process: collapse its whitespace. Output: plain text."""
    return " ".join(element.get_text(" ").split()) if element is not None else ""


def _meta(soup, **attrs):
    """Input: page soup, <meta> attributes. Output: the tag's content, or ""."""
    tag = soup.find("meta", attrs=attrs)
    return (tag.get("content") or "").strip() if tag is not None else ""


def _parse_date(raw):
    """
    Input:  a date string (ISO 8601, or "December 5, 2026" style), or None.
    Process: parse; a value without a zone is UTC.
    Output: aware UTC datetime, or None.
    """
    raw = (raw or "").strip()
    try:
        # Python 3.10 reads "+00:00" but neither "Z" nor "+0000".
        dt = datetime.fromisoformat(re.sub(r"(T.*[+-]\d\d)(\d\d)$", r"\1:\2", raw.replace("Z", "+00:00")))
    except ValueError:
        dt = None
        for pattern in ("%B %d, %Y", "%b %d, %Y", "%d %B %Y"):
            try:
                dt = datetime.strptime(raw, pattern)
                break
            except ValueError:
                continue
    if dt is None:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _iso(dt):
    """Input: aware datetime or None. Output: ISO 8601 UTC string, or None."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00") if dt else None


def url_year(url):
    """Input: URL. Output: the article year in its path, or None when it is not an article."""
    match = ARTICLE_PATH_RE.match(urlparse(url).path)
    return int(match.group(1)) if match else None


def in_scope(url, host):
    """Input: URL, site host. Output: True for an article URL on the site."""
    return urlparse(url).netloc == host and url_year(url) is not None


def may_be_fresh(url, lastmod):
    """
    Input:  article URL and its sitemap lastmod text.
    Process: a page changed last before the freshness window cannot hold a new
             article, nor can one whose URL year ended before it. A page
             without a lastmod is left out.
    Output: True when the page is worth opening.
    """
    # One more day, so the whole of December 31 counts.
    year_end = datetime(url_year(url), 12, 31, tzinfo=timezone.utc) + timedelta(days=1)
    return is_fresh(_parse_date(lastmod))[0] and is_fresh(year_end)[0]


def news_schema(soup):
    """
    Input:  page soup.
    Process: find the JSON-LD NewsArticle object (single, list or @graph).
    Output: that dict, or {}.
    """
    for script in soup.select('script[type="application/ld+json"]'):
        try:
            data = json.loads(script.string or "")
        except (ValueError, TypeError):
            continue
        nodes = data.get("@graph", [data]) if isinstance(data, dict) else data
        for node in nodes if isinstance(nodes, list) else []:
            if not isinstance(node, dict):
                continue
            kinds = node.get("@type") or []
            if "NewsArticle" in (kinds if isinstance(kinds, list) else [kinds]):
                return node
    return {}


def extract_content(soup):
    """
    Input:  page soup.
    Process: take the first CONTENT_SELECTORS block with more than 100
             characters and remove the STRIP_SELECTORS parts from it.
    Output: the Tag, or None.
    """
    for selector in CONTENT_SELECTORS:
        content = soup.select_one(selector)
        if content is not None and len(content.get_text(strip=True)) > 100:
            for strip in STRIP_SELECTORS:
                for element in content.select(strip):
                    element.decompose()
            return content
    return None


def parse_page(page_html, url, lastmod):
    """
    Input:  article page HTML, its URL and sitemap lastmod (not used as a
            date: an edit to an old article changes it).
    Process: title, summary, topics and date from the JSON-LD NewsArticle,
             else from the page's own fields and meta tags; then the cleaned
             body.
    Output: dict {title, summary, published, html, text}.
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    schema = news_schema(soup)
    title = (schema.get("headline") or _text(soup.select_one(".field-name--title"))
             or _meta(soup, property="og:title") or _text(soup.find("h1")) or _text(soup.find("title")))
    title = SITE_SUFFIX_RE.sub("", title).strip() or url.rstrip("/").rsplit("/", 1)[-1]

    time_tag = soup.find("time", attrs={"datetime": True})
    published = (_parse_date(schema.get("datePublished"))
                 or _parse_date(_text(soup.select_one(".field-name--field-publish-date")))
                 or _parse_date(_meta(soup, property="article:published_time"))
                 or _parse_date(time_tag["datetime"] if time_tag else ""))

    summary = (schema.get("description") or _meta(soup, property="og:description")
               or _meta(soup, name="description"))
    about = schema.get("about") or []
    topics = [t.get("name") if isinstance(t, dict) else t
              for t in (about if isinstance(about, list) else [about])]
    topics = ", ".join(t for t in topics if isinstance(t, str) and t)
    if topics:
        summary = f"[{topics}] {summary}" if summary else topics
    content = extract_content(soup)
    return {"title": title, "summary": summary, "published": _iso(published),
            "html": str(content) if content is not None else "", "text": _text(content)}


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class JohnsHopkinsPublicHealthConnector(ReportConnector):
    """Mirrors Johns Hopkins public health articles into Reports (source parts only)."""

    NAME = "Johns Hopkins Bloomberg School of Public Health"
    AUTHOR_DESCRIPTION = ("Johns Hopkins Bloomberg School of Public Health. "
                          "Leading public health research and education institution. "
                          "Source organization for ingested reports.")
    FILE_PREFIX = "jhsph"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on publichealth.jhu.edu"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "JOHNS_HOPKINS_PUBLIC_HEALTH_BASE_URL", ["johns_hopkins_public_health", "base_url"], config,
            default="https://publichealth.jhu.edu").rstrip("/")
        self.nav_timeout_ms = get_config_variable(
            "JOHNS_HOPKINS_PUBLIC_HEALTH_PLAYWRIGHT_NAV_TIMEOUT", ["johns_hopkins_public_health", "playwright_nav_timeout"], config,
            isNumber=True, default=60000)
        self.nav_retries = max(1, get_config_variable(
            "JOHNS_HOPKINS_PUBLIC_HEALTH_RENDER_RETRIES", ["johns_hopkins_public_health", "render_retries"], config,
            isNumber=True, default=3))
        raw = (get_config_variable(
            "JOHNS_HOPKINS_PUBLIC_HEALTH_PROMO_EXCLUDE", ["johns_hopkins_public_health", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE) or "").strip()
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw and raw.lower() != "off" else None
        except re.error as exc:
            raise RuntimeError(f"JOHNS_HOPKINS_PUBLIC_HEALTH_PROMO_EXCLUDE is not a valid regex ({exc}): {raw!r}. "
                               "Refusing to start.")
        self.host = urlparse(self.base_url).netloc
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "*/*"})
        self.fetch_error = ""
        self.plain_refused = self.blocked = False
        self.stats = {}

    # ------------------------------------------------------------------ #
    # Sitemap
    # ------------------------------------------------------------------ #

    def _get_xml(self, url):
        """
        Input:  a sitemap URL.
        Process: plain GET; when it fails, load it in the browser, as the
                 rest of the run then does too. A refusal there as well is
                 recorded, never worked around.
        Output: XML bytes, or None with fetch_error set.
        """
        if self.blocked:                    # both ways refused already this run
            return None
        if not self.plain_refused:
            try:
                resp = self.session.get(url, timeout=60)
                if resp.status_code == 200 and not is_challenge(resp.text[:2000]):
                    return resp.content
                reason = f"HTTP {resp.status_code}"
            except requests.RequestException as exc:
                reason = f"{type(exc).__name__}: {exc}"
            self.log("warning", f"Plain read of {url} failed ({reason}); trying the browser.")
            self.plain_refused = True
        pages, error = fetch_pages([url], self.nav_timeout_ms, self.nav_retries,
                                   self.request_delay, raw=True)
        record = pages.get(url) or {"error": error or "no answer"}
        if not record.get("error"):
            return record["html"].encode("utf-8")
        if record["error"] == "blocked":
            self.blocked = True
            self.fetch_error = f"{url} refused by the site's bot protection"
        else:
            self.fetch_error = f"{url}: {record['error']}"
        return None

    def sitemap_entries(self, url, depth=SITEMAP_DEPTH):
        """
        Input:  a sitemap URL and how many more levels may be followed.
        Process: read it; follow the sitemaps of an index on the same host.
        Output: list of (page URL, lastmod text). A failure is put in
                fetch_error; what could be read is still returned.
        """
        xml = self._get_xml(url)
        if xml is None:
            return []
        try:
            root = ET.fromstring(xml)
        except ET.ParseError as exc:
            self.fetch_error = f"{url} is not valid XML ({exc})"
            return []
        out = []
        if root.tag.endswith("sitemapindex"):
            for loc in root.iterfind("{*}sitemap/{*}loc"):
                child = (loc.text or "").strip()
                if depth > 0 and urlparse(child).netloc == self.host:
                    time.sleep(min(1, self.request_delay))
                    out += self.sitemap_entries(child, depth - 1)
            return out
        for entry in root.iterfind("{*}url"):
            loc = (entry.findtext("{*}loc") or "").strip()
            if loc:
                out.append((loc, (entry.findtext("{*}lastmod") or "").strip()))
        return out

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def fetch_items(self):
        """
        Input:  none.
        Process: read the sitemap, keep the in-scope URLs that can be inside
                 the freshness window, and open those pages in the browser
                 (newest change first, at most MAX_PAGE_LOADS).
        Output: list of item dicts, or None with fetch_error set when the
                source could not be read.
        """
        self.fetch_error, self.stats = "", {}
        self.plain_refused = self.blocked = False
        entries = self.sitemap_entries(f"{self.base_url}/sitemap.xml")
        scoped = [(url, lastmod) for url, lastmod in dict(entries).items() if in_scope(url, self.host)]
        if not scoped:
            self.fetch_error = self.fetch_error or "the sitemap lists no article URLs"
            return None
        if self.fetch_error:
            self.log("warning", f"Part of the sitemap was not read: {self.fetch_error}")
            self.fetch_error = ""
        wanted = [pair for pair in scoped if may_be_fresh(*pair)]
        wanted.sort(key=lambda pair: pair[1], reverse=True)
        if len(wanted) > MAX_PAGE_LOADS:
            self.log("warning", f"{len(wanted)} pages changed recently; opening the newest {MAX_PAGE_LOADS}.")
            wanted = wanted[:MAX_PAGE_LOADS]
        pages, error = fetch_pages([url for url, _ in wanted], self.nav_timeout_ms,
                                   self.nav_retries, self.request_delay)
        if error:
            self.log("error", error)
        items, reasons = [], []
        for url, lastmod in wanted:
            record = pages.get(url) or {"error": error or "not opened after an earlier page was blocked"}
            problem = record.get("error")
            if not problem and urlparse(record["final_url"]).netloc != self.host:
                problem = "redirected to another site"
            if problem:
                reasons.append(problem)
                self.log("warning", f"Could not read {url}: {problem}")
            items.append({"url": url, "error": problem,
                          "meta": {} if problem else parse_page(record["html"], url, lastmod)})
        self.stats = {"articles": len(scoped), "opened": len(items) - len(reasons), "failed": len(reasons)}
        if items and len(reasons) == len(items):
            self.fetch_error = f"none of {len(items)} article pages could be read ({reasons[0]})"
            return None
        return items

    def process(self):
        """
        Input:  none.
        Process: the kit's run. When the source could not be read the kit
                 opens no work item, which looks the same as an idle
                 connector; so record the failure as a work item in error.
        Output: the kit's counts, or None.
        """
        counts = super().process()
        if counts is None:
            message = f"Source not read: {self.fetch_error or 'unknown reason'}"
            self.log("error", message)
            work_id = self.helper.api.work.initiate_work(self.helper.connect_id, f"{self.NAME} poll")
            self.helper.api.work.to_processed(work_id, message, in_error=True)
        return counts

    def dry_run(self):
        """Input: none. Process: the kit's dry run, then the fetch error if any. Output: totals."""
        totals = super().dry_run()
        if self.fetch_error:
            print(f"source not read: {self.fetch_error}")
        return totals

    def item_url(self, item):
        """Input: an item. Output: its article URL."""
        return item["url"]

    def item_published(self, item):
        """Input: an item. Output: ISO 8601 date, or None."""
        return item["meta"].get("published")

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: unread page, promotion post, the kit's checks, no body.
        Output: a reason string, or None when the item may be written.
        """
        meta = item["meta"]
        if item["error"]:
            return f"page unavailable ({item['error']})"
        if self.promo_re and self.promo_re.search(meta["title"]):
            return "publisher promotion"
        why = super().skip_reason(item)
        if why:
            return why
        return None if meta["html"] else "no article content on the page"

    def build_article(self, item):
        """Input: an item. Process: take the parsed page fields. Output: Article."""
        meta = item["meta"]
        return Article(url=item["url"], title=meta["title"], published=meta["published"],
                       summary=meta["summary"], html=meta["html"], text=meta["text"])

    def describe_cycle(self, items):
        """Input: the fetched items. Output: sitemap and page counts, for the log."""
        return ("sitemap articles: {articles}, pages opened: {opened}, "
                "pages failed: {failed}").format(**self.stats)


if __name__ == "__main__":
    try:
        sys.exit(JohnsHopkinsPublicHealthConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
