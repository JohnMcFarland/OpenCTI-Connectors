"""
Policy Exchange OpenCTI connector.

External-import connector that ingests new Policy Exchange (UK) publications
on immigration, crime, policing and security from https://policyexchange.org.uk
as OpenCTI Reports, one per publication, each with a PDF of the publication
page attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Discovery: the Yoast publications sitemap
  ({base_url}/publications-sitemap.xml; POLICY_EXCHANGE_SITEMAP_URLS). The
  publications post type is not exposed by the WordPress REST API, and the
  RSS feed and the REST "posts" type carry only a few legacy entries.
- Window: only sitemap entries whose <lastmod> falls inside the freshness
  window (CONNECTOR_MAX_AGE_DAYS) are loaded; a publication cannot be
  published after it was last modified. No cursor is kept; the Report id
  check makes re-reading the window safe.
- Per publication page (plain HTTP): the title (heading, else og:title), the
  subtitle, the publication date (the date shown on the page, else JSON-LD
  datePublished), the summary text (the page's text-editor blocks before the
  "Related Publications" block) and the full-report PDF link, which becomes a
  second External Reference.
- Scope: a publication is kept when its title or subtitle matches
  POLICY_EXCHANGE_SCOPE_REGEX (immigration, crime, policing, security and
  related terms), or its text matches it at least
  POLICY_EXCHANGE_SCOPE_MIN_BODY_HITS times. "off" keeps every publication.
- Promotion: events, podcasts, vacancies and similar notices are skipped by a
  title/URL regex (POLICY_EXCHANGE_PROMO_EXCLUDE).

Targets pycti==6.9.13. ASCII only.
"""

import json
import os
import re
import sys
import time
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urljoin, urlparse
from xml.etree import ElementTree

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import (  # noqa: E402
    MAX_DESCRIPTION_CHARS,
    Article,
    ReportConnector,
)

# Identifying User-Agent (override: POLICY_EXCHANGE_USER_AGENT). The site's
# edge drops some browser-like agents; an honest client name is accepted.
DEFAULT_USER_AGENT = "OpenCTI-Connector/1.0 (article import; +https://github.com/OpenCTI-Platform/connectors)"

DEFAULT_SITEMAPS = "https://policyexchange.org.uk/publications-sitemap.xml"

DEFAULT_SCOPE_REGEX = (
    r"immigra|migrant|migration|asylum|refugee|deport|small[- ]boats?|\bborders?\b|"
    r"\bcrimes?\b|criminal|polic(e|ing)|prison|sentenc|justice system|"
    r"terror|extremis|islamis|grooming|\bgangs?\b|knife|security"
)
DEFAULT_MIN_BODY_HITS = 3

DEFAULT_PROMO_EXCLUDE = (
    r"/events?/|/espresso|\bpodcast\b|\bwebinar\b|\bvacanc(y|ies)\b|\binternships?\b|"
    r"\bjob opening|\bdonate\b|\bmailing list\b|\bannual (dinner|lecture)\b"
)

SITEMAP_NS = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
TITLE_SUFFIX = re.compile(r"\s*[-|]\s*Policy Exchange\s*$", re.I)
SUMMARY_CHARS = 600
MIN_BLOCK_CHARS = 40            # text-editor blocks shorter than this are labels


# --------------------------------------------------------------------------- #
# Pure helpers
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


def _compile(raw, setting):
    """
    Input:  a regex setting value and the setting name (for the error).
    Process: "off" or empty turns the rule off; otherwise compile it
             case-insensitively (fail-closed on a bad pattern).
    Output: compiled regex, or None when the rule is off.
    Raises: RuntimeError on an invalid regex.
    """
    raw = (raw or "").strip()
    if not raw or raw.lower() == "off":
        return None
    try:
        return re.compile(raw, re.IGNORECASE)
    except re.error as exc:
        raise RuntimeError(f"{setting} is not a valid regex ({exc}): {raw!r}. Refusing to start.")


def _split_urls(value):
    """
    Input:  a comma-separated list of URLs (or empty).
    Process: split and trim.
    Output: list of non-empty URLs.
    """
    return [u.strip() for u in str(value or "").split(",") if u.strip()]


def _parse_date(value):
    """
    Input:  a date string (ISO 8601, or "December 4, 2026").
    Process: ISO 8601 first, then the month-name forms; naive values are UTC.
    Output: ISO 8601 string with +00:00, or None when unparseable.
    """
    raw = " ".join((value or "").split())
    if not raw:
        return None
    dt = None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        for fmt in ("%B %d, %Y", "%b %d, %Y", "%d %B %Y"):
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


def in_window(lastmod, start):
    """
    Input:  the sitemap <lastmod> text (or None) and the first day of the
            window (a date).
    Process: lastmod on or after the start; no usable lastmod: load it.
    Output: True when the page should be loaded.
    """
    try:
        return date.fromisoformat((lastmod or "").strip()[:10]) >= start
    except ValueError:
        return True


def parse_sitemap(content):
    """
    Input:  sitemap XML bytes.
    Process: read every <url> entry.
    Output: list of (loc, lastmod or None).
    Raises: ElementTree.ParseError on bad XML.
    """
    root = ElementTree.fromstring(content)
    out = []
    for url_el in root.findall("sm:url", SITEMAP_NS):
        loc = (url_el.findtext("sm:loc", default="", namespaces=SITEMAP_NS) or "").strip()
        if loc:
            lastmod = (url_el.findtext("sm:lastmod", default="", namespaces=SITEMAP_NS) or "").strip()
            out.append((loc, lastmod or None))
    return out


def _ld_date(soup):
    """
    Input:  a parsed page.
    Process: the first datePublished in any JSON-LD block (lists and @graph unwrapped).
    Output: ISO 8601 string, or None.
    """
    for script in soup.select('script[type="application/ld+json"]'):
        try:
            data = json.loads(script.string or "")
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(data, dict) and isinstance(data.get("@graph"), list):
            data = data["@graph"]
        for node in data if isinstance(data, list) else [data]:
            if isinstance(node, dict) and node.get("datePublished"):
                parsed = _parse_date(str(node["datePublished"]))
                if parsed:
                    return parsed
    return None


def parse_page(page_html, page_url=""):
    """
    Input:  a publication page's HTML and its URL (to resolve the PDF link).
    Process: walk the Elementor widgets in page order up to the first
             "Related" heading or post grid: headings give title and
             subtitle, a text-editor block that is only a date gives the
             date, longer text-editor blocks form the body. Fallbacks:
             og:title, JSON-LD datePublished, og:description.
    Output: dict {title, subtitle, published, html, text, summary, pdf_url}.
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    headings, blocks, shown_date = [], [], None
    for widget in soup.select(".elementor-widget"):
        kind = widget.get("data-widget_type") or ""
        text = " ".join(widget.get_text(" ", strip=True).split())
        if kind.startswith("posts") or (kind.startswith("heading") and text.lower().startswith("related")):
            break
        if kind.startswith("heading") and text:
            headings.append(text)
        elif kind.startswith("text-editor") and text:
            as_date = _parse_date(text) if len(text) <= 30 else None
            if as_date and not shown_date:
                shown_date = as_date
            elif len(text) >= MIN_BLOCK_CHARS:
                container = widget.select_one(".elementor-widget-container") or widget
                blocks.append(container.decode_contents().strip())
    og = soup.find("meta", attrs={"property": "og:title"})
    og_title = TITLE_SUFFIX.sub("", (og.get("content") or "") if og else "").strip()
    title = headings[0] if headings else og_title
    subtitle = headings[1] if len(headings) > 1 else ""
    body = "\n".join(blocks)
    text = " ".join(BeautifulSoup(body, "lxml").get_text(" ", strip=True).split()) if body else ""
    desc = soup.find("meta", attrs={"property": "og:description"})
    summary = text[:SUMMARY_CHARS] or ((desc.get("content") or "") if desc else "")[:SUMMARY_CHARS]
    pdf_url = ""
    for link in soup.select('a[href$=".pdf"], a[href*=".pdf?"]'):
        pdf_url = urljoin(page_url, link.get("href"))
        break
    return {"title": title, "subtitle": subtitle, "published": shown_date or _ld_date(soup),
            "html": body, "text": text, "summary": summary, "pdf_url": pdf_url}


def in_scope(page, scope_re, min_body_hits):
    """
    Input:  a parsed page dict, the scope regex (None = all) and the minimum
            number of body matches.
    Process: a title/subtitle match keeps it; otherwise count body matches.
    Output: True when the publication is in scope.
    """
    if scope_re is None:
        return True
    if scope_re.search(f"{page.get('title', '')} {page.get('subtitle', '')}"):
        return True
    return len(scope_re.findall(page.get("text") or "")) >= max(1, min_body_hits)


def is_promotion(url, title, promo_re):
    """
    Input:  a page URL, its title and the promotion regex (None = rule off).
    Process: search the title and the URL path.
    Output: True when the page is a publisher promotion.
    """
    if promo_re is None:
        return False
    return bool(promo_re.search(title or "") or promo_re.search(urlparse(url or "").path))


def _slug(url):
    """Input: a URL. Output: its last path segment ("" when none)."""
    return urlparse(url or "").path.rstrip("/").rsplit("/", 1)[-1]


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class PolicyExchangeConnector(ReportConnector):
    """
    Input:  config.yml and environment settings.
    Process: mirrors Policy Exchange publications in scope into Reports (source parts only).
    Output: a kit connector.
    """

    NAME = "Policy Exchange"
    AUTHOR_DESCRIPTION = ("British centre-right think tank founded in 2002. "
                          "Source organization for ingested reports.")
    FILE_PREFIX = "policy-exchange"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source publication on policyexchange.org.uk"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad regex);
                 prepare the HTTP session and the per-cycle counters.
        Output: None.
        """
        self.sitemap_urls = _split_urls(get_config_variable(
            "POLICY_EXCHANGE_SITEMAP_URLS", ["policy_exchange", "sitemap_urls"], config,
            default=DEFAULT_SITEMAPS)) or _split_urls(DEFAULT_SITEMAPS)
        self.scope_re = _compile(get_config_variable(
            "POLICY_EXCHANGE_SCOPE_REGEX", ["policy_exchange", "scope_regex"], config,
            default=DEFAULT_SCOPE_REGEX), "POLICY_EXCHANGE_SCOPE_REGEX")
        self.min_body_hits = get_config_variable(
            "POLICY_EXCHANGE_SCOPE_MIN_BODY_HITS", ["policy_exchange", "scope_min_body_hits"], config,
            isNumber=True, default=DEFAULT_MIN_BODY_HITS)
        self.promo_re = _compile(get_config_variable(
            "POLICY_EXCHANGE_PROMO_EXCLUDE", ["policy_exchange", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE), "POLICY_EXCHANGE_PROMO_EXCLUDE")
        user_agent = get_config_variable(
            "POLICY_EXCHANGE_USER_AGENT", ["policy_exchange", "user_agent"], config,
            default=DEFAULT_USER_AGENT) or DEFAULT_USER_AGENT
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # Source
    # ------------------------------------------------------------------ #

    def fetch_sitemap(self, sitemap_url):
        """
        Input:  a sitemap URL.
        Process: GET and parse it.
        Output: list of (loc, lastmod or None), or None on a fetch/parse error.
        """
        try:
            resp = self.session.get(sitemap_url, timeout=60)
            resp.raise_for_status()
            return parse_sitemap(resp.content)
        except Exception as exc:  # noqa: BLE001 - sitemap skipped this cycle
            self.log("error", f"Failed to read sitemap {sitemap_url}: {exc}")
            return None

    def fetch_page(self, url):
        """
        Input:  a publication URL.
        Process: GET the page and parse it.
        Output: (page dict, None) or (None, error text).
        """
        try:
            resp = self.session.get(url, timeout=60)
        except Exception as exc:  # noqa: BLE001 - retried next poll
            return None, f"{type(exc).__name__}: {exc}"
        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code}"
        return parse_page(resp.text, url), None

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: read every sitemap; load each entry whose lastmod is inside
                 the window (request_delay apart); keep pages in scope and
                 failed loads (skipped, retried next poll).
        Output: list of item dicts {url, lastmod, page, error}, or None when
                no sitemap could be read.
        """
        start = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).date()
        entries, ok, seen = [], 0, set()
        for sitemap_url in self.sitemap_urls:
            got = self.fetch_sitemap(sitemap_url)
            if got is None:
                continue
            ok += 1
            for loc, lastmod in got:
                if loc not in seen:
                    seen.add(loc)
                    entries.append((loc, lastmod))
        if not ok:
            return None
        items, loaded = [], 0
        for url, lastmod in entries:
            if not in_window(lastmod, start):
                continue
            if loaded:
                time.sleep(self.request_delay)
            loaded += 1
            page, error = self.fetch_page(url)
            if page is not None and not in_scope(page, self.scope_re, self.min_body_hits):
                continue
            items.append({"url": url, "lastmod": lastmod, "page": page, "error": error})
        self.last_stats = {"entries": len(entries), "loaded": loaded}
        return items

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: an item. Output: its publication URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """Input: an item. Output: the page's publication date (ISO 8601), or None."""
        return (item.get("page") or {}).get("published")

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: a failed page load, a page without a title, a publisher
                 promotion, then the kit's checks (no URL, freshness).
        Output: a reason string, or None when the item may be written.
        """
        if item.get("error"):
            return f"publication page unavailable ({item['error']})"
        page = item.get("page") or {}
        if not page.get("title"):
            return "no title on page"
        if is_promotion(item.get("url"), page.get("title"), self.promo_re):
            return "publisher promotion"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  an item with its loaded page.
        Process: title (with subtitle), summary, body HTML and text, and the
                 full-report PDF as a second External Reference.
        Output: Article.
        """
        page = item.get("page") or {}
        url = item["url"]
        title = page.get("title") or _slug(url)
        if page.get("subtitle"):
            title = f"{title}: {page['subtitle']}"
        extra_refs = []
        if page.get("pdf_url"):
            extra_refs.append((self.author_name, page["pdf_url"], "Full publication PDF on policyexchange.org.uk"))
        return Article(
            url=url,
            title=title,
            published=page.get("published"),
            summary=(page.get("summary") or "")[:MAX_DESCRIPTION_CHARS],
            html=page.get("html") or "",
            text=page.get("text") or "",
            extra_refs=extra_refs,
        )

    def describe_cycle(self, items):
        """Input: the kept items. Output: sitemap, page-load and scope counts, for the log."""
        s = self.last_stats
        scope = "all publications" if self.scope_re is None else "topic scope"
        return (f"{s.get('entries', 0)} sitemap entries, {s.get('loaded', 0)} inside the "
                f"{_window_days()}-day window loaded, {len(items)} in {scope}")

    def startup_check(self):
        """Input: none. Process: probe the first sitemap once (non-fatal). Output: None."""
        entries = self.fetch_sitemap(self.sitemap_urls[0])
        if entries is None:
            self.log("error", f"Sitemap {self.sitemap_urls[0]} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Sitemap reachable at {self.sitemap_urls[0]}: {len(entries)} entries.")


if __name__ == "__main__":
    try:
        sys.exit(PolicyExchangeConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
