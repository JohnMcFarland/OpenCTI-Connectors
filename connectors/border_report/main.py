"""
Border Report OpenCTI connector.

External-import connector that ingests articles from https://www.borderreport.com
(US-Mexico border news: crime, smuggling, cartels, migration) as OpenCTI
Reports, one per article, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress REST API (/wp-json/wp/v2/posts), all posts published
  inside the freshness window (CONNECTOR_MAX_AGE_DAYS), oldest first, one
  page of up to 100 per request. The full article HTML is in
  content.rendered, so article pages are never loaded. The Report id check
  makes re-reading the window safe, so no cursor is kept.
- Scope: all articles (the whole site is border coverage).
- PDF body: content.rendered with the in-body extras removed (related-story
  promo links, the embedded video player, slideshow controls, scripts).
- Skipped: sponsored posts (nexstar_sponsored_effective), the publisher's own
  promotion (BORDER_REPORT_PROMO_EXCLUDE on the title and slug: contests,
  newsletters, job ads, apps, events), and video-only posts (an embedded
  video player and under 200 characters of text).
- Description: the subheadline when set, else the excerpt.

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import (  # noqa: E402
    MAX_DESCRIPTION_CHARS,
    MIN_BODY_CHARS,
    Article,
    ReportConnector,
)

# Browser User-Agent for the REST client (the origin is CDN-fronted).
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

PER_PAGE = 100                  # WordPress REST cap
MAX_PAGES = 10                  # hard bound on one poll (1,000 posts)
LISTING_FIELDS = ("id,date_gmt,link,slug,title,content,excerpt,subheadline,byline,"
                  "nexstar_sponsored_effective")

# Blocks removed from content.rendered before it becomes the PDF body.
STRIP_SELECTORS = [
    "script", "style", "iframe", "noscript",
    "aside.promo-link", ".wp-block-nexstar-video", ".nexstar-video",
    "[class*=video-float]", ".wp-block-jetpack-slideshow_button-prev",
    ".wp-block-jetpack-slideshow_button-next", ".wp-block-jetpack-slideshow_button-pause",
    ".wp-block-jetpack-slideshow_pagination", ".ns-block-custom-html",
]

# Markers of an embedded video player in content.rendered.
VIDEO_MARKERS = ("wp-block-nexstar-video", "nexstar-video")

# Default promotion rule: the publisher's own contests, newsletters, apps,
# job ads, events and sponsored content. Matched case-insensitively against
# the title and the slug (hyphens as spaces).
DEFAULT_PROMO_EXCLUDE = (
    r"\bsponsored\b|\bsweepstakes\b|\bcontest rules\b|newsletter|"
    r"download (the|our) app|\bwe('re| are) hiring\b|job opening|\bjob fair\b|"
    r"\bwatch live\b|\blivestream\b|\bpodcast\b|\bpaid content\b"
)


def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", html_mod.unescape(no_tags)).strip()


def _rendered(post, key):
    """
    Input:  a REST post dict and a field name (title, content, excerpt, subheadline).
    Process: read post[key]["rendered"] defensively (a plain string is accepted).
    Output: the rendered string ("" when missing).
    """
    value = post.get(key)
    if isinstance(value, dict):
        return value.get("rendered") or ""
    return value if isinstance(value, str) else ""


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


def _published_iso(post):
    """
    Input:  a REST post dict.
    Process: date_gmt (naive UTC) as ISO 8601; a year before 2000 counts as
             no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    raw = (post.get("date_gmt") or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    if dt.year < 2000:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _byline(post):
    """
    Input:  a REST post dict.
    Process: join the text entries of the site's "byline" list.
    Output: author string ("" when none).
    """
    names = []
    for entry in post.get("byline") or []:
        if isinstance(entry, dict) and (entry.get("text") or "").strip():
            names.append(entry["text"].strip())
    return ", ".join(names)


def compile_rule(raw, name, default=""):
    """
    Input:  a raw regex setting, the setting name, its default.
    Process: empty = default; "off" = no rule; else compile case-insensitively.
    Output: compiled regex or None.
    Raises: RuntimeError on an invalid regex (fail-closed at start).
    """
    raw = str(raw or "").strip() or default.strip()
    if raw.lower() == "off" or not raw:
        return None
    try:
        return re.compile(raw, re.IGNORECASE)
    except re.error as exc:
        raise RuntimeError(f"{name} is not a valid regex ({exc}): {raw!r}. Refusing to start.")


def clean_body(content_html):
    """
    Input:  content.rendered HTML.
    Process: remove the STRIP_SELECTORS blocks, then wrapper divs left empty.
    Output: cleaned HTML fragment ("" for an empty input).
    """
    if not content_html:
        return ""
    soup = BeautifulSoup(content_html, "lxml")
    for sel in STRIP_SELECTORS:
        for el in soup.select(sel):
            el.decompose()
    for div in soup.select("div.nlp-ignore-block"):
        if not div.get_text(strip=True) and not div.find("img"):
            div.decompose()
    body = soup.body
    return body.decode_contents().strip() if body is not None else str(soup).strip()


def is_video_only(post):
    """
    Input:  a REST post dict.
    Process: an embedded video player and under MIN_BODY_CHARS of text once
             the player is removed.
    Output: True for a video-only post.
    """
    content = _rendered(post, "content")
    if not any(m in content for m in VIDEO_MARKERS):
        return False
    return len(_strip_html(clean_body(content))) < MIN_BODY_CHARS


class BorderReportConnector(ReportConnector):
    """Mirrors Border Report posts into Reports (source parts only)."""

    NAME = "Border Report"
    AUTHOR_DESCRIPTION = ("Border Report: news site covering the US-Mexico border region, "
                          "including border crime, smuggling, cartels and migration. Source "
                          "organization for ingested reports.")
    FILE_PREFIX = "border-report"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on borderreport.com"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad regex);
                 prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "BORDER_REPORT_BASE_URL", ["border_report", "base_url"], config,
            default="https://www.borderreport.com").rstrip("/")
        self.api_url = f"{self.base_url}/wp-json/wp/v2/posts"
        self.promo_re = compile_rule(get_config_variable(
            "BORDER_REPORT_PROMO_EXCLUDE", ["border_report", "promo_exclude"], config, default=""),
            "BORDER_REPORT_PROMO_EXCLUDE", DEFAULT_PROMO_EXCLUDE)
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "application/json"})

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: page through the posts of the freshness window, oldest first
                 (request_delay between pages, at most MAX_PAGES). A failure
                 on page 1 fails the fetch; a later failure keeps the pages read.
        Output: list of post dicts, or None when nothing could be read.
        """
        after = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).strftime(
            "%Y-%m-%dT%H:%M:%S")
        posts = []
        for page in range(1, MAX_PAGES + 1):
            params = {"after": after, "per_page": PER_PAGE, "page": page, "orderby": "date",
                      "order": "asc", "_fields": LISTING_FIELDS}
            try:
                resp = self.session.get(self.api_url, params=params, timeout=60)
                if page > 1 and resp.status_code == 400:
                    break                   # past the last page
                resp.raise_for_status()
                batch = resp.json()
            except Exception as exc:  # noqa: BLE001
                if page == 1:
                    self.log("error", f"Failed to read {self.api_url}: {exc}")
                    return None
                self.log("warning", f"Page {page} failed ({exc}); using the {len(posts)} posts already read.")
                break
            if not isinstance(batch, list):
                if page == 1:
                    self.log("error", f"{self.api_url} returned a non-list body.")
                    return None
                break
            posts.extend(batch)
            if len(batch) < PER_PAGE:
                break
            time.sleep(self.request_delay)
        return posts

    def item_url(self, item):
        """Input: a post dict. Output: its link ("" when missing)."""
        return (item.get("link") or "").strip()

    def item_published(self, item):
        """Input: a post dict. Output: ISO 8601 date, or None."""
        return _published_iso(item)

    def is_promotion(self, item):
        """
        Input:  a post dict.
        Process: the sponsored flag, or the promotion regex on the title and
                 the slug (hyphens as spaces).
        Output: True for a promotion or sponsored post.
        """
        if item.get("nexstar_sponsored_effective") is True:
            return True
        if self.promo_re is None:
            return False
        title = _strip_html(_rendered(item, "title"))
        slug = (item.get("slug") or "").replace("-", " ")
        return bool(self.promo_re.search(title) or self.promo_re.search(slug))

    def skip_reason(self, item):
        """
        Input:  a post dict.
        Process: promotion, then video-only, then the kit's checks (no URL,
                 freshness).
        Output: a reason string, or None when the item may be written.
        """
        if self.is_promotion(item):
            return "publisher promotion or sponsored"
        if is_video_only(item):
            return "video-only post"
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  a post dict.
        Process: title, cleaned body and its text, description
                 "By <author>." + subheadline (else excerpt, else the opening).
        Output: Article.
        """
        url = self.item_url(item)
        body = clean_body(_rendered(item, "content"))
        text = _strip_html(body)
        author = _byline(item)
        lead = (_strip_html(_rendered(item, "subheadline")) or _strip_html(_rendered(item, "excerpt"))
                or text[:500])
        summary = " ".join(p for p in (f"By {author}." if author else "", lead) if p)
        return Article(
            url=url,
            title=_strip_html(_rendered(item, "title")) or url,
            published=_published_iso(item),
            summary=summary[:MAX_DESCRIPTION_CHARS],
            html=body,
            text=text,
            byline={"author": author} if author else None,
        )

    def describe_cycle(self, items):
        """Input: the posts. Output: the window length and skip counts, for the log."""
        promo = sum(1 for p in items if self.is_promotion(p))
        video = sum(1 for p in items if not self.is_promotion(p) and is_video_only(p))
        return f"{_window_days()}-day window, {promo} promotion/sponsored, {video} video-only"

    def startup_check(self):
        """Input: none. Process: probe the API once (non-fatal). Output: None."""
        items = self.fetch_items()
        if items is None:
            self.log("error", f"{self.api_url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"API reachable at {self.api_url}: {len(items)} posts in window.")


if __name__ == "__main__":
    try:
        sys.exit(BorderReportConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
