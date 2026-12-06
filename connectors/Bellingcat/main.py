"""
Bellingcat OpenCTI connector.

External-import connector that ingests Bellingcat investigative output from
https://www.bellingcat.com as OpenCTI Reports, one per article, each with a PDF
of the live article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the public front-end archives (the site's WordPress REST content
  routes are disabled). Each configured archive (BELLINGCAT_ARCHIVES, category
  or tag paths) is walked page by page: /<archive>/, then /<archive>/page/N/.
  Article permalinks are taken from the server-rendered listing HTML by the
  dated-permalink shape /<segment>/YYYY/MM/DD/<slug>/; the first segment is
  not fixed, so posts filed under any segment are kept. A URL listed in more
  than one archive is read once.
- Window: the permalink date bounds the walk. An archive stops at the first
  page with no permalink inside the freshness window (CONNECTOR_MAX_AGE_DAYS),
  at a 404 (end of pagination) or at a page with no article links.
- Per article inside the window: one plain HTTP GET of the article page for
  its Open Graph metadata: og:title (a trailing "- bellingcat" is removed),
  og:description, and article:published_time with a JSON-LD datePublished
  fallback, plus the article body text (same container as the PDF) for the
  report-type classifier. Articles outside the window are never loaded.
- PDF: the shared pdf-renderer loads and prints the live article page
  (RENDER_MODE "url"), so no browser runs in this container.
- Reports written by earlier versions of this connector (random Report ids)
  are recognised by their External Reference URL and skipped, so they are not
  written a second time.

Targets pycti==6.9.13. ASCII only.
"""

import html
import json
import os
import re
import sys
import time
from datetime import date, timedelta
from html.parser import HTMLParser
from urllib.parse import urlparse

import requests
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.freshness import is_fresh  # noqa: E402
from microservices.report_connector import Article, ReportConnector, report_id  # noqa: E402

# Browser User-Agent for the archive and article requests (keeps the plain HTTP
# client clear of any front-end User-Agent gating).
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# Safety stop per archive, for an archive that never returns a 404 boundary.
MAX_ARCHIVE_PAGES = 50

# Article container on the live page, first match wins (pdf-renderer selectors).
CONTENT_SELECTORS = [".singular__content__text__content", ".singular__content", "main"]
# In-article blocks that are not part of the article (related-post cards).
STRIP_SELECTORS = [".wp-block-bellingcat-related-article-block", ".singular__related__posts"]

# Trailing site-name suffix that the page puts on og:title.
TITLE_SUFFIX_RE = re.compile(r"\s*[-|]\s*bellingcat\s*$", re.IGNORECASE)


def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return " ".join(html.unescape(no_tags).split())


def _clean_title(value):
    """
    Input:  a page title (og:title or <title>).
    Process: plain text, then drop a trailing "- bellingcat" / "| bellingcat".
    Output: the article title ("" when nothing is left).
    """
    return TITLE_SUFFIX_RE.sub("", _strip_html(value)).strip()


def _slug(url):
    """
    Input:  an article URL.
    Process: take the last path segment.
    Output: the slug ("article" when the path is empty).
    """
    return url.rstrip("/").rsplit("/", 1)[-1] or "article"


def _url_date(url):
    """
    Input:  an article URL with the dated-permalink shape.
    Process: read the YYYY/MM/DD path segments.
    Output: a datetime.date, or None when the URL carries no valid date.
    """
    m = re.search(r"/(\d{4})/(\d{2})/(\d{2})/", url)
    if not m:
        return None
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def _url_date_in_window(day):
    """
    Input:  a permalink date (or None).
    Process: the freshness gate applied to the end of the following day, so a
             time-zone offset between the site date and UTC never drops an
             article early; the exact check uses the page's own timestamp.
    Output: True when the article may be inside the window.
    """
    if day is None:
        return False
    fresh, _why = is_fresh((day + timedelta(days=1)).isoformat() + "T23:59:59+00:00")
    return fresh


class _PageMeta(HTMLParser):
    """
    Input:  article page HTML fed via feed().
    Process: collect <meta property/name content> pairs, the <title> text and
             the bodies of JSON-LD script blocks.
    Output: attributes meta (dict), title (str), ld_json (list of str).
    """

    def __init__(self):
        """
        Input:  none.
        Process: initialise the parser and the collectors.
        Output: an empty parser.
        """
        super().__init__(convert_charrefs=True)
        self.meta, self.title, self.ld_json = {}, "", []
        self._in_title = False
        self._in_ld = False

    def handle_starttag(self, tag, attrs):
        """
        Input:  a start tag and its attributes.
        Process: record meta content (first value wins); mark title and
                 JSON-LD blocks so their text is captured.
        Output: none.
        """
        a = dict(attrs)
        if tag == "meta":
            key = (a.get("property") or a.get("name") or "").strip().lower()
            if key and key not in self.meta and a.get("content") is not None:
                self.meta[key] = a.get("content")
        elif tag == "title":
            self._in_title = True
        elif tag == "script" and (a.get("type") or "").lower() == "application/ld+json":
            self._in_ld = True
            self.ld_json.append("")

    def handle_endtag(self, tag):
        """
        Input:  an end tag.
        Process: close title / JSON-LD capture.
        Output: none.
        """
        if tag == "title":
            self._in_title = False
        elif tag == "script":
            self._in_ld = False

    def handle_data(self, data):
        """
        Input:  text inside the current element.
        Process: append to the title or the current JSON-LD block.
        Output: none.
        """
        if self._in_title and not self.title:
            self.title = data
        elif self._in_ld:
            self.ld_json[-1] += data


def _ld_date_published(blocks):
    """
    Input:  JSON-LD script bodies.
    Process: parse each (malformed blocks are ignored); look through a list,
             an @graph list or a single node for datePublished.
    Output: the first datePublished string, or None.
    """
    for raw in blocks:
        try:
            data = json.loads(raw)
        except ValueError:
            continue
        if isinstance(data, list):
            nodes = data
        elif isinstance(data, dict):
            nodes = data.get("@graph") or [data]
        else:
            continue
        for node in nodes:
            if isinstance(node, dict) and node.get("datePublished"):
                return node["datePublished"]
    return None


def parse_article_meta(page_html):
    """
    Input:  article page HTML.
    Process: og:title (else <title>), og:description, the author meta,
             article:published_time with a JSON-LD datePublished fallback.
    Output: dict with title, description, published (None when absent),
            author, and text (the article body as plain text).
    """
    p = _PageMeta()
    p.feed(page_html or "")
    published = p.meta.get("article:published_time") or _ld_date_published(p.ld_json)
    return {
        "title": _clean_title(p.meta.get("og:title") or p.title),
        "description": _strip_html(p.meta.get("og:description") or ""),
        "published": (published or "").strip() or None,
        "author": _strip_html(p.meta.get("author") or ""),
        "text": extract_body_text(page_html),
    }


# Elements with no end tag (they never open a nesting level).
VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
             "meta", "param", "source", "track", "wbr"}
# Elements whose text is never article text.
NON_TEXT_TAGS = {"script", "style", "noscript", "template", "svg"}


def _matches(selector, tag, classes):
    """
    Input:  a simple selector (".class" or a tag name), a tag and its classes.
    Process: class selectors match on the class list, others on the tag name.
    Output: True when the element matches.
    """
    if selector.startswith("."):
        return selector[1:] in classes
    return tag == selector


class _BodyText(HTMLParser):
    """
    Input:  page HTML fed via feed(), a container selector and strip selectors.
    Process: collect the text inside the first element matching the container
             selector, leaving out stripped blocks and non-text elements.
    Output: attributes found (bool) and parts (list of text pieces).
    """

    def __init__(self, selector, strip):
        """
        Input:  container selector and strip selectors.
        Process: initialise the parser state.
        Output: an empty parser.
        """
        super().__init__(convert_charrefs=True)
        self.selector, self.strip = selector, strip
        self.found, self.parts = False, []
        self._depth = 0         # nesting inside the container (0 = outside)
        self._skip = 0          # nesting inside a stripped / non-text element
        self._done = False

    def handle_starttag(self, tag, attrs):
        """
        Input:  a start tag and its attributes.
        Process: enter the container on the first match; inside it, track
                 nesting and enter stripped blocks.
        Output: none.
        """
        if self._done or tag in VOID_TAGS:
            return
        classes = (dict(attrs).get("class") or "").split()
        if self._depth == 0:
            if _matches(self.selector, tag, classes):
                self.found, self._depth = True, 1
            return
        self._depth += 1
        if self._skip:
            self._skip += 1
        elif tag in NON_TEXT_TAGS or any(_matches(s, tag, classes) for s in self.strip):
            self._skip = 1

    def handle_endtag(self, tag):
        """
        Input:  an end tag.
        Process: leave stripped blocks and, at the outer end, the container.
        Output: none.
        """
        if self._done or self._depth == 0 or tag in VOID_TAGS:
            return
        self._depth -= 1
        if self._skip:
            self._skip -= 1
        if self._depth == 0:
            self._done = True

    def handle_data(self, data):
        """
        Input:  text inside the current element.
        Process: keep it when inside the container and not in a stripped block.
        Output: none.
        """
        if self._depth and not self._skip and not self._done:
            self.parts.append(data)


def extract_body_text(page_html, selectors=None, strip=None):
    """
    Input:  article page HTML; container selectors (first match wins) and
            strip selectors (default: the ones the PDF uses).
    Process: plain text of the first matching container without the stripped
             blocks, whitespace collapsed.
    Output: the article text ("" when no container matches).
    """
    for selector in selectors or CONTENT_SELECTORS:
        p = _BodyText(selector, strip if strip is not None else STRIP_SELECTORS)
        p.feed(page_html or "")
        if p.found:
            return " ".join(" ".join(p.parts).split())
    return ""


class BellingcatConnector(ReportConnector):
    """Mirrors Bellingcat articles into Reports (source parts only)."""

    NAME = "Bellingcat"
    AUTHOR_DESCRIPTION = ("Netherlands-based investigative journalism and open-source "
                          "intelligence collective. Source organization for ingested reports.")
    FILE_PREFIX = "bellingcat"
    RENDER_MODE = "url"
    REFERENCE_DESCRIPTION = "Source article on bellingcat.com"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings; build the permalink matcher from the
                 configured host; prepare the HTTP session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "BELLINGCAT_BASE_URL", ["bellingcat", "base_url"], config,
            default="https://www.bellingcat.com").rstrip("/")
        # Archive base paths to walk, each starting and ending with "/".
        raw_archives = get_config_variable(
            "BELLINGCAT_ARCHIVES", ["bellingcat", "archives"], config,
            default="/category/news/,/category/resources/,/tag/open-source-in-short/")
        self.archives = [a.strip() for a in str(raw_archives).split(",") if a.strip()]
        # Dated permalink /<segment>/YYYY/MM/DD/<slug>/ on the configured host.
        host = re.escape(urlparse(self.base_url).netloc)
        self.article_re = re.compile(r"https?://" + host + r"/[a-z0-9-]+/\d{4}/\d{2}/\d{2}/[a-z0-9-]+/?")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA})
        self.last_stats = {}

    # ------------------------------------------------------------------ #
    # Archive walk and article metadata
    # ------------------------------------------------------------------ #

    def extract_article_urls(self, page_html):
        """
        Input:  archive listing HTML.
        Process: find dated permalinks; add a trailing slash so one article is
                 never two URLs.
        Output: unique article URLs in first-seen order.
        """
        seen, ordered = set(), []
        for match in self.article_re.findall(page_html or ""):
            url = match if match.endswith("/") else match + "/"
            if url not in seen:
                seen.add(url)
                ordered.append(url)
        return ordered

    def walk_archive(self, base_path):
        """
        Input:  an archive base path, e.g. "/category/news/".
        Process: read page 1, then page/N/, until a 404, a page with no article
                 links, a page with no permalink inside the window, or
                 MAX_ARCHIVE_PAGES; request_delay seconds between pages.
        Output: list of article URLs, or None when page 1 could not be read.
        """
        urls = []
        for page in range(1, MAX_ARCHIVE_PAGES + 1):
            url = f"{self.base_url}{base_path}" + (f"page/{page}/" if page > 1 else "")
            if page > 1:
                time.sleep(self.request_delay)
            try:
                resp = self.session.get(url, timeout=60)
                if resp.status_code == 404:
                    if page == 1:
                        self.log("warning", f"Archive {base_path} returned HTTP 404; skipped.")
                        return None
                    break  # end of pagination
                resp.raise_for_status()
            except Exception as exc:  # noqa: BLE001 - this archive is skipped or cut short
                self.log("warning", f"Archive {base_path} page {page} failed: {exc}")
                return None if page == 1 else urls
            found = self.extract_article_urls(resp.text)
            if not found:
                if page == 1:
                    self.log("warning", f"Archive {base_path} page 1 has no article links "
                                        "(listing template changed?).")
                break
            urls.extend(found)
            if not any(_url_date_in_window(_url_date(u)) for u in found):
                break  # everything further down the archive is older
        else:
            self.log("warning", f"Archive {base_path} reached MAX_ARCHIVE_PAGES={MAX_ARCHIVE_PAGES}.")
        return urls

    def fetch_meta(self, url):
        """
        Input:  an article URL.
        Process: GET the article page and parse its metadata.
        Output: (meta dict, None), or (None, error text) on a fetch error.
        """
        try:
            resp = self.session.get(url, timeout=60)
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001 - the item is skipped this poll
            return None, f"{type(exc).__name__}: {exc}"
        return parse_article_meta(resp.text), None

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def fetch_items(self):
        """
        Input:  none.
        Process: walk every archive; merge URLs (first archive wins); load the
                 metadata of each article whose permalink date is inside the
                 window, request_delay seconds apart.
        Output: list of item dicts {url, url_date, meta, error}, or None when
                no archive could be read.
        """
        merged, seen, readable = [], set(), 0
        for n, base_path in enumerate(self.archives):
            if n:
                time.sleep(self.request_delay)
            urls = self.walk_archive(base_path)
            if urls is None:
                continue
            readable += 1
            for u in urls:
                if u not in seen:
                    seen.add(u)
                    merged.append(u)
        if readable == 0:
            self.log("error", f"No archive readable from {self.archives}.")
            return None
        items, loaded = [], 0
        for url in merged:
            day = _url_date(url)
            item = {"url": url, "url_date": day, "meta": None, "error": None}
            if _url_date_in_window(day):
                if loaded:
                    time.sleep(self.request_delay)
                item["meta"], item["error"] = self.fetch_meta(url)
                loaded += 1
            items.append(item)
        self.last_stats = {"archives": readable, "urls": len(merged), "loaded": loaded}
        return items

    def item_url(self, item):
        """Input: an item. Output: its article URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """
        Input:  an item.
        Process: the page timestamp when the page was loaded; otherwise the
                 permalink date (such items are outside the window).
        Output: ISO 8601 string, or None.
        """
        if item.get("meta") is not None:
            return item["meta"].get("published")
        day = item.get("url_date")
        return day.isoformat() + "T00:00:00+00:00" if day else None

    def skip_reason(self, item):
        """
        Input:  an item.
        Process: a failed page load first, then the kit's checks (no URL,
                 freshness); with OpenCTI connected, an article already held
                 by a Report from an earlier version of this connector (its
                 External Reference URL exists but the kit's Report id does not).
        Output: a reason string, or None when the item may be written.
        """
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        why = super().skip_reason(item)
        if why or self.helper is None:
            return why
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
        Input:  an item with its page metadata.
        Process: title (slug when empty), description, page timestamp, body
                 text for the classifier (the description when the page had
                 none); the live page is rendered with the site selectors.
        Output: Article.
        """
        meta = item.get("meta") or {}
        url = item["url"]
        description = meta.get("description") or ""
        byline = {"author": meta["author"]} if meta.get("author") else None
        return Article(
            url=url,
            title=meta.get("title") or _slug(url),
            published=self.item_published(item),
            summary=description,
            text=meta.get("text") or description,
            byline=byline,
            selectors=CONTENT_SELECTORS,
            strip=STRIP_SELECTORS,
            headers={"User-Agent": BROWSER_UA},
        )

    def describe_cycle(self, items):
        """Input: the items. Output: archive and page-load counts, for the log."""
        s = self.last_stats
        return (f"{s.get('urls', len(items))} unique URLs from {s.get('archives', 0)} archives, "
                f"{s.get('loaded', 0)} article pages loaded")

    def startup_check(self):
        """
        Input:  none.
        Process: probe page 1 of every archive once (non-fatal).
        Output: None.
        """
        reachable = 0
        for base_path in self.archives:
            try:
                resp = self.session.get(f"{self.base_url}{base_path}", timeout=30)
                ok = resp.status_code == 200
                reachable += int(ok)
                self.log("info" if ok else "warning",
                         f"Archive {base_path}: HTTP {resp.status_code}")
            except Exception as exc:  # noqa: BLE001
                self.log("warning", f"Archive {base_path} unreachable ({exc}).")
        if reachable == 0:
            self.log("error", f"No archive reachable from {self.archives}; retrying next cycle.")


if __name__ == "__main__":
    try:
        sys.exit(BellingcatConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
