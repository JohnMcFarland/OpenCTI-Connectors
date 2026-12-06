"""
Microsoft Security Research OpenCTI connector.

External-import connector that ingests research articles from the Microsoft
Security Blog (https://www.microsoft.com/en-us/security/blog/content-type/research/)
as OpenCTI Reports, one per post, each with a PDF of the live article page
attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress REST API (/wp-json/wp/v2/posts), open and without an
  API key. Research posts are the ones tagged with the custom taxonomy
  "content-type" term 3663 ("Research"), filtered server-side.
- Window: each poll reads only the research posts published inside the
  freshness window (CONNECTOR_MAX_AGE_DAYS, plus one day of margin for the
  site's local-time "after" filter), oldest first, up to
  MICROSOFT_SECURITY_RESEARCH_PER_PAGE per request with CONNECTOR_REQUEST_DELAY
  seconds between requests. Older posts could never be written (the gate
  rejects them), so no cursor is kept; the Report id check makes re-reading
  the window safe.
- Per post: title, excerpt (description), publication date (date_gmt, else
  modified_gmt) and link come from the REST payload; the article body
  (content.rendered) is read as plain text for the report-type classifier.
- PDF: the shared pdf-renderer loads and prints the live article page
  (RENDER_MODE "url"), keeping the post body (.entry-content) and dropping
  the in-article table of contents.

Targets pycti==6.9.13. ASCII only.
"""

import html
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone

import requests
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import Article, ReportConnector  # noqa: E402

# Browser-like User-Agent for the REST client and the live page load (the
# origin refuses some non-browser clients).
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
MAX_PER_PAGE = 100              # WordPress REST cap
MIN_VALID_YEAR = 2000           # older dates are placeholders, treated as undated
WINDOW_MARGIN_DAYS = 1          # "after" is in site-local time; the gate decides exactly
REST_FIELDS = "id,date_gmt,modified_gmt,link,title,excerpt,content"

# pdf-renderer selectors for the live page: the post body first, then the
# page's main region as a fallback. The table of contents is navigation only.
CONTENT_SELECTORS = [".entry-content", "main"]
STRIP_SELECTORS = [".table-of-contents-block"]


def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, strip surrounding whitespace
             (the title and description keep their inner spacing as published).
    Output: plain text.
    """
    if not value:
        return ""
    return html.unescape(re.sub(r"<[^>]+>", "", value)).strip()


def _plain_text(value):
    """
    Input:  article HTML (or None).
    Process: replace tags with spaces, decode entities, collapse whitespace.
    Output: plain text of the article body.
    """
    if not value:
        return ""
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", value)).split())


def _published_iso(post):
    """
    Input:  a REST post dict.
    Process: date_gmt, else modified_gmt (both naive UTC); a year below
             MIN_VALID_YEAR or an unparseable value counts as no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    for key in ("date_gmt", "modified_gmt"):
        raw = post.get(key)
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(raw)
        except (TypeError, ValueError):
            continue
        if dt.year >= MIN_VALID_YEAR:
            return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    return None


def _post_title(post):
    """
    Input:  a REST post dict.
    Process: plain text of title.rendered.
    Output: title string ("" when missing).
    """
    return _strip_html((post.get("title") or {}).get("rendered", ""))


def _post_description(post):
    """
    Input:  a REST post dict.
    Process: plain text of excerpt.rendered.
    Output: description string ("" when missing).
    """
    return _strip_html((post.get("excerpt") or {}).get("rendered", ""))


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


class MicrosoftSecurityResearchConnector(ReportConnector):
    """Mirrors Microsoft Security Blog research posts into Reports (source parts only)."""

    NAME = "Microsoft Security Research"
    AUTHOR_DESCRIPTION = ("Microsoft's security research division. Publishes threat "
                          "intelligence, vulnerability research, and defense strategies "
                          "on the Microsoft Security Blog.")
    FILE_PREFIX = "msft-research"
    RENDER_MODE = "url"
    REFERENCE_DESCRIPTION = "Source article on the Microsoft Security Blog"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (base URL, research term id, page
                 size clamped to 1..100); prepare the REST session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "MICROSOFT_SECURITY_RESEARCH_BASE_URL", ["microsoft_security_research", "base_url"], config,
            default="https://www.microsoft.com/en-us/security/blog").rstrip("/")
        self.api_url = f"{self.base_url}/wp-json/wp/v2/posts"
        # WordPress custom taxonomy "content-type": term 3663 is "Research".
        self.content_type_id = get_config_variable(
            "MICROSOFT_SECURITY_RESEARCH_CONTENT_TYPE_ID", ["microsoft_security_research", "content_type_id"],
            config, isNumber=True, default=3663)
        self.per_page = get_config_variable(
            "MICROSOFT_SECURITY_RESEARCH_PER_PAGE", ["microsoft_security_research", "per_page"], config,
            isNumber=True, default=MAX_PER_PAGE)
        if self.per_page > MAX_PER_PAGE or self.per_page < 1:
            self.per_page = MAX_PER_PAGE
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "application/json, */*"})

    # ------------------------------------------------------------------ #
    # REST
    # ------------------------------------------------------------------ #

    def _get(self, params, label):
        """
        Input:  REST query params; a label for logs.
        Process: GET the posts endpoint. HTTP 400 (past the last page) is an
                 empty list; any other failure, a non-JSON body or a non-list
                 body is None.
        Output: (list of post dicts, [] or None; total from X-WP-Total or None).
        """
        try:
            resp = self.session.get(self.api_url, params=params, timeout=90)
        except Exception as exc:  # noqa: BLE001
            self.log("error", f"Failed to fetch {label}: {exc}")
            return None, None
        if resp.status_code == 400:
            return [], 0
        if resp.status_code != 200:
            self.log("error", f"{label} returned HTTP {resp.status_code}.")
            return None, None
        try:
            data = resp.json()
        except ValueError as exc:
            self.log("error", f"{label} returned a non-JSON body: {exc}")
            return None, None
        total = resp.headers.get("X-WP-Total")
        return (data if isinstance(data, list) else None), (int(total) if total and total.isdigit() else None)

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: read every research post published inside the freshness
                 window (plus margin), oldest first, one page per request
                 with request_delay between requests. A failure on the first
                 page fails the fetch; a later failure keeps the pages
                 already read.
        Output: list of post dicts, or None when nothing could be read.
        """
        start = (now or datetime.now(timezone.utc)) - timedelta(days=_window_days() + WINDOW_MARGIN_DAYS)
        after = start.strftime("%Y-%m-%dT%H:%M:%S")
        posts, page = [], 1
        while True:
            params = {"content-type": self.content_type_id, "per_page": self.per_page, "page": page,
                      "after": after, "orderby": "date", "order": "asc", "_fields": REST_FIELDS}
            batch, _total = self._get(params, f"page {page}")
            if batch is None:
                if page == 1:
                    return None
                self.log("warning", f"Page {page} failed; using the {len(posts)} posts already read.")
                return posts
            posts.extend(batch)
            if len(batch) < self.per_page:
                return posts
            page += 1
            time.sleep(self.request_delay)

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: a REST post. Output: its link ("" when missing)."""
        return item.get("link") or ""

    def item_published(self, item):
        """Input: a REST post. Output: ISO 8601 date, or None."""
        return _published_iso(item)

    def build_article(self, item):
        """
        Input:  a REST post.
        Process: title (the URL when empty), excerpt as the description,
                 body text for the classifier, and the pdf-renderer settings
                 for the live page.
        Output: Article.
        """
        url = item.get("link") or ""
        return Article(
            url=url,
            title=_post_title(item) or url,
            published=_published_iso(item),
            summary=_post_description(item),
            html="",
            text=_plain_text((item.get("content") or {}).get("rendered", "")),
            selectors=CONTENT_SELECTORS,
            strip=STRIP_SELECTORS,
            headers={"User-Agent": BROWSER_UA},
        )

    def startup_check(self):
        """
        Input:  none.
        Process: read X-WP-Total for the research term (informational,
                 non-fatal).
        Output: None.
        """
        _posts, total = self._get({"content-type": self.content_type_id, "per_page": 1, "_fields": "id"}, "probe")
        if total is None:
            self.log("error", f"REST endpoint {self.api_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"REST endpoint reachable: {total} research posts "
                             f"(content-type={self.content_type_id}); window {_window_days()} days.")


if __name__ == "__main__":
    try:
        sys.exit(MicrosoftSecurityResearchConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
