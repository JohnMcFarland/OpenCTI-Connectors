"""
IISS (International Institute for Strategic Studies) OpenCTI connector.

External-import connector that ingests articles from https://www.iiss.org as
OpenCTI Reports, one per article, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Discovery: /sitemap.xml, read with a plain HTTP client. In scope:
  /online-analysis/, /publications/ and /research/.
- Article pages need a browser: they are opened in headless Chromium, in a
  child process with a time limit (browser_fetch.py). The browser is used only
  to fetch; the shared pdf-renderer makes the PDF (RENDER_MODE "html").
- Only pages that can be inside the freshness window are opened, judged by the
  sitemap's lastmod and the year and month in the URL.
- When bot protection refuses the sitemap or the pages, nothing tries to get
  past it: the run is recorded in OpenCTI as a work item in error.

Targets pycti==6.9.13. ASCII only.
"""

import calendar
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
from browser_fetch import BLOCK_STATUSES, BROWSER_UA, fetch_pages, is_challenge  # noqa: E402

SITEMAP_DEPTH = 3           # nested sitemap levels followed
MAX_PAGE_LOADS = 50         # article pages opened per run, newest change first

KEEP_PATH_PREFIXES = ("/online-analysis/", "/publications/", "/research/")
URL_MONTH_RE = re.compile(r"/(20\d{2})/(\d{2})/")

# Article body containers, most specific first.
CONTENT_SELECTORS = [
    "article .content-area", "article .article-content", ".article-body", ".article-content",
    ".content-area", ".page-content", "main .content", "[role='main'] .content",
    "article", "[role='main']", "main",
]
STRIP_SELECTORS = [
    "nav", "header", "footer", ".cookie-banner", ".cookie-consent", ".social-share",
    ".share-buttons", ".related-articles", ".newsletter-signup", ".sidebar", "aside",
    "script", "style", "iframe", ".breadcrumb", ".breadcrumbs",
]
PAYWALL_MARKERS = (
    "paywall", "subscribe to read", "sign in to continue", "login to access", "members only",
    "premium content", "purchase this", "subscription required", "sign in to read", "access denied",
)
PAYWALL_SELECTORS = (
    "h1", "h2", "h3", ".paywall", ".login-gate", ".access-denied",
    "[class*='paywall']", "[class*='login']", "[class*='subscribe']",
)
# The institute's own event, recruitment and sales posts (titles).
DEFAULT_PROMO_EXCLUDE = (
    r"register now|registration (is )?(now )?open|save the date|call for (papers|applications)|"
    r"vacanc(y|ies)|job opening|we are hiring|subscribe (now|today)|black friday|"
    r"(christmas|winter|summer) sale\b|\d% off"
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


def in_scope(url, host):
    """Input: URL, site host. Output: True for an article section on the site."""
    parsed = urlparse(url)
    return parsed.netloc == host and parsed.path.lower().startswith(KEEP_PATH_PREFIXES)


def url_month(url):
    """Input: URL. Output: (year, month) from a /YYYY/MM/ path part, or None."""
    match = URL_MONTH_RE.search(urlparse(url).path)
    if match and 1 <= int(match.group(2)) <= 12:
        return int(match.group(1)), int(match.group(2))
    return None


def may_be_fresh(url, lastmod):
    """
    Input:  URL and its sitemap lastmod text.
    Process: a page changed last before the freshness window cannot hold a new
             article, nor can one whose URL month ended before it. With
             neither date the page is left out.
    Output: True when the page is worth opening.
    """
    month, changed = url_month(url), _parse_date(lastmod)
    if month is None and changed is None:
        return False
    if changed is not None and not is_fresh(changed)[0]:
        return False
    if month is None:
        return True
    last_day = calendar.monthrange(*month)[1]
    # One more day, so the whole of the month's last day counts.
    return is_fresh(datetime(*month, last_day, tzinfo=timezone.utc) + timedelta(days=1))[0]


def is_paywalled(soup):
    """
    Input:  page soup.
    Process: look for a paywall marker in the first heading of each level
             and the first gate or login block (a passing mention in the text
             does not count).
    Output: bool.
    """
    blocks = [_text(soup.select_one(css)).lower() for css in PAYWALL_SELECTORS]
    return any(marker in block for block in blocks for marker in PAYWALL_MARKERS)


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
    Input:  article page HTML, its URL and sitemap lastmod.
    Process: title from og:title, h1 or <title>; summary from og:description
             or the description tag, prefixed with the byline and the series
             (second URL path part); date from article:published_time or the
             first <time>, else the lastmod when its month is the URL's month;
             then the cleaned body.
    Output: dict {title, summary, published, html, text, paywalled}.
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    title = _meta(soup, property="og:title") or _text(soup.find("h1")) or _text(soup.find("title"))
    title = re.sub(r"\s*[-|]\s*IISS\s*$", "", title, flags=re.IGNORECASE).strip()
    parts = [p for p in urlparse(url).path.split("/") if p]

    time_tag = soup.find("time", attrs={"datetime": True})
    published = (_parse_date(_meta(soup, property="article:published_time"))
                 or _parse_date(time_tag["datetime"] if time_tag else ""))
    changed = _parse_date(lastmod)
    if published is None and changed is not None and (changed.year, changed.month) == url_month(url):
        published = changed

    summary = _meta(soup, property="og:description") or _meta(soup, name="description")
    if len(parts) >= 2:
        series = parts[1].replace("-", " ").title()
        summary = f"[{series}] {summary}" if summary else series
    byline = _meta(soup, property="article:author")
    if byline:
        summary = f"By {byline}. {summary}".strip()
    paywalled = is_paywalled(soup)      # before extract_content removes parts of the page
    content = extract_content(soup)
    return {"title": title or (parts[-1] if parts else "article"), "summary": summary,
            "published": _iso(published), "html": str(content) if content is not None else "",
            "text": _text(content), "paywalled": paywalled}


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class IISSConnector(ReportConnector):
    """Mirrors IISS articles into Reports (source parts only)."""

    NAME = "International Institute for Strategic Studies"
    AUTHOR_DESCRIPTION = ("International Institute for Strategic Studies. London-based "
                          "think tank covering defence, security, and geopolitical analysis. "
                          "Source organization for ingested reports.")
    FILE_PREFIX = "iiss"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on iiss.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "IISS_BASE_URL", ["international_institute_for_strategic_studies", "base_url"], config,
            default="https://www.iiss.org").rstrip("/")
        self.nav_timeout_ms = get_config_variable(
            "IISS_PLAYWRIGHT_NAV_TIMEOUT", ["international_institute_for_strategic_studies", "playwright_nav_timeout"], config,
            isNumber=True, default=60000)
        self.nav_retries = max(1, get_config_variable(
            "IISS_RENDER_RETRIES", ["international_institute_for_strategic_studies", "render_retries"], config,
            isNumber=True, default=3))
        raw = (get_config_variable(
            "IISS_PROMO_EXCLUDE", ["international_institute_for_strategic_studies", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE) or "").strip()
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw and raw.lower() != "off" else None
        except re.error as exc:
            raise RuntimeError(f"IISS_PROMO_EXCLUDE is not a valid regex ({exc}): {raw!r}. "
                               "Refusing to start.")
        self.host = urlparse(self.base_url).netloc
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "*/*"})
        self.fetch_error = ""
        self.stats = {}

    # ------------------------------------------------------------------ #
    # Sitemap
    # ------------------------------------------------------------------ #

    def _get_xml(self, url):
        """
        Input:  a sitemap URL.
        Process: plain GET. A refusal by the site's bot protection is
                 recorded, never worked around.
        Output: XML bytes, or None with fetch_error set.
        """
        try:
            resp = self.session.get(url, timeout=60)
        except requests.RequestException as exc:
            self.fetch_error = f"{url}: {exc}"
            return None
        if resp.status_code in BLOCK_STATUSES or is_challenge(resp.text[:2000]):
            self.fetch_error = f"{url} refused by the site's bot protection (HTTP {resp.status_code})"
            return None
        if resp.status_code != 200:
            self.fetch_error = f"{url} returned HTTP {resp.status_code}"
            return None
        return resp.content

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
        Process: unread page, paywall, promotion post, the kit's checks, no body.
        Output: a reason string, or None when the item may be written.
        """
        meta = item["meta"]
        if item["error"]:
            return f"page unavailable ({item['error']})"
        if meta["paywalled"]:
            return "paywalled"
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
        sys.exit(IISSConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
