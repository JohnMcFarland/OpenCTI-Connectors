"""
NATO CCDCOE OpenCTI connector.

External-import connector that ingests news, publications and the national
strategy database from https://ccdcoe.org as OpenCTI Reports, one per page,
each with a PDF attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- News: the per-year listing /news/{year} (title, date, excerpt on each card).
- Publications: the single listing /library/publications. It gives only the
  year; the month comes from the upload path of the publisher's PDF.
- Strategies: /library/strategy-and-governance, one Report per country section.
- The site renders its pages on the server, so a plain HTTP client reads them;
  no browser is used.
- A date known only to the month or year counts as fresh until
  CONNECTOR_MAX_AGE_DAYS after that month or year ends; the stored date is its
  first day.
- News and publication bodies come from the detail page, read only for items
  that are fresh and not yet in OpenCTI.
- PDF: the shared pdf-renderer renders the body HTML (RENDER_MODE "html"). A
  publication's own PDF is downloaded and attached as a second file.
- The Centre's own call-for-papers, registration and recruitment posts are
  skipped by a title regex (CCDCOE_PROMO_EXCLUDE).

Targets pycti==6.9.13. ASCII only.
"""

import calendar
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.freshness import is_fresh  # noqa: E402
from microservices.make_pdf import ContentUnavailable, attach_pdf  # noqa: E402
from microservices.report_connector import Article, ReportConnector, report_id  # noqa: E402

BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
MAX_PDF_BYTES = 50 * 1024 * 1024    # larger publisher PDFs are not attached
NEWS_DATE_RE = re.compile(r"(\d{2})\.(\d{2})\.(\d{4})")
UPLOAD_MONTH_RE = re.compile(r"/uploads/(\d{4})/(\d{2})/")
# The Centre's own call, registration and recruitment posts (news titles).
DEFAULT_PROMO_EXCLUDE = (
    r"applications? (are )?(now )?open|registrations? (is )?(now )?open|"
    r"last call for|call for (papers|workshops|proposals|abstracts|speakers)|"
    r"register now|vacanc(y|ies)|job opening|we are hiring"
)


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def _canonical(base, href):
    """Input: base URL, link. Process: make absolute, drop the trailing slash. Output: URL."""
    return urljoin(base + "/", href).rstrip("/")


def _slugify(text):
    """Input: free text. Process: lower-case ASCII slug. Output: string."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _text(element):
    """Input: a Tag or None. Process: collapse its whitespace. Output: plain text."""
    return " ".join(element.get_text(" ").split()) if element is not None else ""


def _year(element):
    """Input: a Tag or None. Output: the 4-digit year it holds, or None."""
    text = _text(element)
    return int(text) if re.fullmatch(r"(19|20)\d{2}", text) else None


def _iso(dt):
    """Input: aware datetime or None. Output: ISO 8601 UTC string, or None."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00") if dt else None


def _day(year, month=1, day=1):
    """Input: year, month, day numbers. Output: aware UTC datetime, or None when impossible."""
    try:
        return datetime(year, month, day, tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _period_end(year, month=None):
    """
    Input:  a year and, when known, a month.
    Process: last day of that month, or of the year without a month.
    Output: aware UTC datetime: the latest the item can have been published.
    """
    month = month or 12
    return _day(year, month, calendar.monthrange(year, month)[1])


def parse_news(page_html, base_url):
    """
    Input:  a /news/{year} listing page, site root.
    Process: read every article card; a card without a date is left undated.
    Output: list of item dicts.
    """
    items, seen = [], set()
    for card in BeautifulSoup(page_html or "", "html.parser").select("a.common-item__link"):
        href = card.get("href", "")
        if not re.search(r"/news/\d{4}/[^/]", href):
            continue
        url = _canonical(base_url, href)
        if url in seen:
            continue
        seen.add(url)
        match = NEWS_DATE_RE.search(_text(card.select_one("time.common-item__time")))
        dt = _day(int(match.group(3)), int(match.group(2)), int(match.group(1))) if match else None
        items.append({
            "kind": "news", "url": url, "published": _iso(dt), "gate": dt,
            "title": _text(card.select_one(".common-item__title")) or url.rsplit("/", 1)[-1],
            "summary": _text(card.select_one(".common-item__description")),
        })
    return items


def parse_publications(page_html, base_url):
    """
    Input:  the publications listing page, site root.
    Process: read every publication row: link, title, excerpt, year, authors,
             focus areas and the publisher's PDF. The month comes from the
             PDF's upload path when that path is in the listed year or later.
    Output: list of item dicts.
    """
    items, seen = [], set()
    for row in BeautifulSoup(page_html or "", "html.parser").select(".research-items-item"):
        link = row.select_one("a.research-items-item__link")
        if link is None or not link.get("href"):
            continue
        url = _canonical(base_url, link["href"])
        if url in seen:
            continue
        seen.add(url)
        pdf_url = None
        for anchor in row.select(".research-items-item__files-list a.tag-item--file"):
            if urlparse(anchor.get("href", "")).path.lower().endswith(".pdf"):
                pdf_url = _canonical(base_url, anchor["href"])
                break
        year, month = _year(row.select_one(".research-items-item__year h6")), None
        match = UPLOAD_MONTH_RE.search(pdf_url or "")
        # A paper dated to one year may be posted in the next; the upload says when.
        if match and (year is None or int(match.group(1)) >= year) and 1 <= int(match.group(2)) <= 12:
            year, month = int(match.group(1)), int(match.group(2))
        summary = _text(row.select_one(".research-items-item__excerpt"))
        for label, css in (("Authors", ".tag-item--authors"), ("Focus areas", ".tag-item--tags")):
            names = [n for n in (_text(tag) for tag in row.select(css)) if n]
            if names:
                summary += f"\n\n{label}: {', '.join(names)}"
        items.append({
            "kind": "publication", "url": url, "summary": summary.strip(), "pdf_url": pdf_url,
            "published": _iso(_day(year, month or 1)) if year else None,
            "gate": _period_end(year, month) if year else None,
            "title": _text(row.select_one("h3.research-items-item__title")) or url.rsplit("/", 1)[-1],
        })
    return items


def parse_strategies(page_html, page_url):
    """
    Input:  the strategy database page and its URL.
    Process: one item per country section; the date is the newest document
             year in it; the section HTML is the body.
    Output: list of item dicts.
    """
    items, seen = [], set()
    for section in BeautifulSoup(page_html or "", "html.parser").select(
            ".research-items-item--strategy-documents"):
        country = _text(section.select_one("h3.research-items-item__title"))
        url = f"{page_url}#{_slugify(country)}"
        if not country or url in seen:
            continue
        seen.add(url)
        documents = section.select(".strategy-documents-files__document-item")
        years = [y for y in (_year(d.select_one("time.strategy-documents-files__document-year"))
                             for d in documents) if y]
        names = [n for n in (_text(d.select_one("p.strategy-documents-files__document-name"))
                             for d in documents) if n]
        # Leaf tags only: each tag is a span inside a span.
        tags = [_text(t) for t in section.select(".tag-item span") if t.find("span") is None]
        lines = [f"Memberships: {', '.join(tags)}"] if tags else []
        lines.append(f"{len(documents)} strategy and policy document{'' if len(documents) == 1 else 's'}.")
        lines += [f"- {name}" for name in names[:10]]
        items.append({
            "kind": "strategy", "url": url, "title": f"National Cyber Strategy: {country}",
            "summary": "\n".join(lines), "html": str(section), "text": _text(section),
            "published": _iso(_day(max(years))) if years else None,
            "gate": _period_end(max(years)) if years else None,
        })
    return items


def parse_detail(page_html):
    """
    Input:  a news or publication page.
    Process: take the heading and the article block.
    Output: dict {title, html, text}; "" for a part the page does not have.
    """
    soup = BeautifulSoup(page_html or "", "html.parser")
    block = soup.select_one("article.content-block__wrapper")
    return {"title": _text(soup.select_one("h1")),
            "html": str(block) if block is not None else "", "text": _text(block)}


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class CcdcoeConnector(ReportConnector):
    """Mirrors CCDCOE news, publications and strategies into Reports (source parts only)."""

    NAME = "NATO CCDCOE"
    AUTHOR_DESCRIPTION = ("NATO Cooperative Cyber Defence Centre of Excellence -- "
                          "multinational cyber defence research, training and exercises.")
    FILE_PREFIX = "nato-ccdcoe"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source page on ccdcoe.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "CCDCOE_BASE_URL", ["ccdcoe", "base_url"], config,
            default="https://ccdcoe.org").rstrip("/")
        raw = (get_config_variable(
            "CCDCOE_PROMO_EXCLUDE", ["ccdcoe", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE) or "").strip()
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw and raw.lower() != "off" else None
        except re.error as exc:
            raise RuntimeError(f"CCDCOE_PROMO_EXCLUDE is not a valid regex ({exc}): {raw!r}. "
                               "Refusing to start.")
        self.download_retries = max(1, get_config_variable(
            "CCDCOE_RENDER_RETRIES", ["ccdcoe", "render_retries"], config,
            isNumber=True, default=3))
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA})
        self.counts = {}

    # ------------------------------------------------------------------ #
    # Site reads
    # ------------------------------------------------------------------ #

    def _get(self, url):
        """
        Input:  page URL.
        Process: wait request_delay seconds, then GET it.
        Output: page HTML, or None when it could not be read (logged).
        """
        time.sleep(self.request_delay)
        try:
            resp = self.session.get(url, timeout=60)
            resp.raise_for_status()
        except requests.RequestException as exc:
            self.log("warning", f"Could not read {url}: {exc}")
            return None
        # The pages are UTF-8 but the response header names no charset.
        return resp.content.decode("utf-8", "replace")

    def _download_pdf(self, url):
        """
        Input:  a publisher PDF URL.
        Process: GET it, retrying with a growing wait; require a real PDF of
                 at most MAX_PDF_BYTES.
        Output: PDF bytes, or None (logged).
        """
        reason = ""
        for attempt in range(1, self.download_retries + 1):
            if attempt > 1:
                time.sleep(min(self.request_delay * 2 ** (attempt - 2), 60))
            try:
                resp = self.session.get(url, timeout=120)
                resp.raise_for_status()
            except requests.RequestException as exc:
                reason = str(exc)
                continue
            if not resp.content.startswith(b"%PDF"):
                reason = "not a PDF"
            elif len(resp.content) > MAX_PDF_BYTES:
                reason = f"larger than {MAX_PDF_BYTES} bytes"
            else:
                return resp.content
            break
        self.log("warning", f"Publisher PDF not attached ({reason}): {url}")
        return None

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def fetch_items(self):
        """
        Input:  none.
        Process: read the news listing of this year (and last year in early
                 January), the publications list and the strategy database.
        Output: list of item dicts, or None when no listing could be read.
        """
        now = datetime.now(timezone.utc)
        years = sorted({now.year, (now - timedelta(days=14)).year}, reverse=True)
        strategy_url = f"{self.base_url}/library/strategy-and-governance"
        sources = [("news", f"{self.base_url}/news/{year}", parse_news, self.base_url) for year in years]
        sources.append(("publications", f"{self.base_url}/library/publications",
                        parse_publications, self.base_url))
        sources.append(("strategies", strategy_url, parse_strategies, strategy_url))
        items, read_any, self.counts = [], False, {}
        for label, url, parse, base in sources:
            page = self._get(url)
            if page is None:
                continue
            read_any = True
            found = parse(page, base)
            if not found:
                self.log("warning", f"No items found on {url} (page layout changed?).")
            self.counts[label] = self.counts.get(label, 0) + len(found)
            items += found
        return items if read_any else None

    def item_url(self, item):
        """Input: an item. Output: its page URL."""
        return item["url"]

    def item_published(self, item):
        """Input: an item. Output: ISO 8601 date, or None when the site gives none."""
        return item.get("published")

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: publisher promotion post (news only), then the freshness gate
                 on the latest date the item can have; then, unless OpenCTI
                 already holds it, read its detail page.
        Output: a reason string, or None when the item may be written.
        """
        if item["kind"] == "news" and self.promo_re and self.promo_re.search(item["title"]):
            return "publisher promotion"
        fresh, why = is_fresh(item.get("gate"))
        if not fresh:
            return why
        if self.helper is not None and self.helper.api.report.read(id=report_id(item["url"])) is not None:
            return None  # the kit counts it as already present
        if item["kind"] != "strategy" and "detail" not in item:
            page = self._get(item["url"])
            if page is None:
                return "detail page unavailable"
            item["detail"] = parse_detail(page)
        return None

    def build_article(self, item):
        """
        Input:  an item, with its detail page when it was read.
        Process: title from the page heading (listing title otherwise), the
                 listing excerpt as the summary, the body, the publisher PDF.
        Output: Article, with "publisher_pdf" set to a URL or None.
        """
        detail = item.get("detail") or {}
        return Article(
            url=item["url"],
            title=detail.get("title") or item["title"],
            published=item["published"],
            summary=item["summary"],
            html=detail.get("html") or item.get("html") or "",
            text=detail.get("text") or item.get("text") or item["summary"],
            publisher_pdf=item.get("pdf_url"),
        )

    def render(self, article):
        """
        Input:  an Article.
        Process: the kit's PDF, then the publisher's PDF when there is one,
                 kept on the Article for create_report. When the renderer
                 refuses the page, the publisher's PDF takes its place.
        Output: (PDF bytes, short), as in the kit.
        Raises: RendererUnavailable, ContentUnavailable.
        """
        url = article.get("publisher_pdf")
        try:
            result = super().render(article)
        except ContentUnavailable:
            data = self._download_pdf(url) if url else None
            if data is None:
                raise
            return data, False
        article["publisher_pdf_data"] = self._download_pdf(url) if url else None
        return result

    def create_report(self, article, pdf_bytes):
        """
        Input:  an Article and its rendered PDF.
        Process: the kit's Report, then the publisher's PDF attached as a
                 second file under its own name with the same marking.
        Output: the created Report.
        """
        report = super().create_report(article, pdf_bytes)
        data = article.get("publisher_pdf_data")
        if data:
            name = urlparse(article["publisher_pdf"]).path.rsplit("/", 1)[-1]
            try:
                attach_pdf(self.helper, report["id"], name, data, self.marking_id)
            except Exception as exc:  # noqa: BLE001 - the Report and its PDF are written
                self.log("warning", f"Could not attach {name}: {exc}")
        return report

    def describe_cycle(self, items):
        """Input: the fetched items. Output: per-section counts, for the log."""
        return ", ".join(f"{label}={count}" for label, count in self.counts.items())


if __name__ == "__main__":
    try:
        sys.exit(CcdcoeConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
