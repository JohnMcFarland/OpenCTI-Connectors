"""
Pew Research Center OpenCTI connector (Immigration & Migration topic).

External-import connector that ingests Pew Research Center publications on
the Immigration & Migration topic
(https://www.pewresearch.org/topic/immigration-migration/) as OpenCTI
Reports, one per publication, each with a PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Source: the WordPress REST API, one listing per post type
  (PEW_RESEARCH_CENTER_POST_TYPES, default
  "posts,short-read,fact-sheet,feature,decoded"). The topic RSS feed returns
  an empty body, so it is not used.
- Scope: the topic category (slug PEW_RESEARCH_CENTER_TOPIC_SLUG, default
  "immigration-migration") and every category below it, resolved from
  /wp-json/wp/v2/categories each poll. The topic page lists posts that carry
  only a sub-topic category, so the whole sub-tree is matched, client-side.
- A multi-chapter report is one top-level post plus child posts (chapters,
  appendix, methodology, acknowledgments). Only the top-level post is
  written (one Report per report); the report PDF listed in
  report_materials becomes a second External Reference.
- Window: each poll lists only the entries published inside the freshness
  window (CONNECTOR_MAX_AGE_DAYS; REST "after"), oldest first, with a
  lightweight _fields pass; each in-topic entry is then re-fetched for its
  full content. No cursor is kept; the Report id check makes re-reading the
  window safe.
- Webinar, livestream, newsletter, podcast, quiz and job posts are skipped by
  a title/slug regex (PEW_RESEARCH_CENTER_PROMO_EXCLUDE).

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.report_connector import (  # noqa: E402
    MAX_DESCRIPTION_CHARS,
    Article,
    ReportConnector,
)

# Browser User-Agent for the REST client.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

MAX_PER_PAGE = 100              # WordPress REST cap
MAX_PAGES = 20                  # safety cap per listing and poll
MIN_VALID_YEAR = 2000           # older dates are treated as placeholders (undated)
DEFAULT_POST_TYPES = "posts,short-read,fact-sheet,feature,decoded"
DEFAULT_TOPIC_SLUG = "immigration-migration"
RETRY_WAITS = (30, 60)          # seconds to wait before each retry of an HTTP 403/429

# Fields of the lightweight listing pass (no body).
LISTING_FIELDS = "id,type,link,title,date_gmt,modified_gmt,categories,post_parent"

# Elements removed from the article HTML before it goes into the PDF
# (interactive chart scripts, embeds and forms).
STRIP_SELECTORS = ["script", "style", "iframe", "noscript", "form", "template"]

# Default promotion rule. Matched case-insensitively against the title and the
# URL slug with hyphens read as spaces. Override with
# PEW_RESEARCH_CENTER_PROMO_EXCLUDE; "off" turns the rule off (an empty value
# falls back to this default).
DEFAULT_PROMO_EXCLUDE = (
    r"\bwebinar\b|\blivestream\b|\bjoin us\b|we.re hiring|\bjob (opening|posting)s?\b|"
    r"\bnewsletter\b|\bpodcast\b|\bquiz\b"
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
    return " ".join(html_mod.unescape(no_tags).split())


def _clean_body(value):
    """
    Input:  article HTML from content.rendered (or None).
    Process: parse it and remove STRIP_SELECTORS elements.
    Output: (cleaned HTML, plain text); ("", "") when empty.
    """
    if not value:
        return "", ""
    soup = BeautifulSoup(value, "lxml")
    for sel in STRIP_SELECTORS:
        for el in soup.select(sel):
            el.decompose()
    body = soup.body or soup
    inner = "".join(str(c) for c in body.contents)
    return inner, " ".join(body.get_text(" ", strip=True).split())


def _published_iso(entry):
    """
    Input:  a REST entry dict.
    Process: date_gmt, else modified_gmt (both naive UTC); a year below
             MIN_VALID_YEAR or an unparseable value counts as no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    for key in ("date_gmt", "modified_gmt"):
        raw = entry.get(key)
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(raw)
        except (TypeError, ValueError):
            continue
        if dt.year >= MIN_VALID_YEAR:
            return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    return None


def _title(entry):
    """Input: a REST entry dict. Output: plain text of title.rendered ("" when missing)."""
    return _strip_html((entry.get("title") or {}).get("rendered", ""))


def _slug(url):
    """Input: an article URL. Output: its last path segment."""
    return urlparse(url or "").path.rstrip("/").rsplit("/", 1)[-1]


def _parse_types(value):
    """
    Input:  the POST_TYPES setting (e.g. "posts,short-read").
    Process: split on commas, keep REST-safe names, drop duplicates.
    Output: list of post type names (the default list when none are valid).
    """
    out = []
    for part in str(value or "").split(","):
        part = part.strip().lower()
        if re.fullmatch(r"[a-z0-9_-]+", part) and part not in out:
            out.append(part)
    return out or DEFAULT_POST_TYPES.split(",")


def topic_tree(categories, slug):
    """
    Input:  list of category dicts {id, slug, parent}; the topic slug.
    Process: find the topic by slug, then every category whose parent chain
             reaches it (cycle-safe).
    Output: set of category ids (empty when the slug is unknown).
    """
    parent = {}
    root = None
    for cat in categories:
        try:
            cid, pid = int(cat.get("id")), int(cat.get("parent") or 0)
        except (TypeError, ValueError):
            continue
        parent[cid] = pid
        if cat.get("slug") == slug:
            root = cid
    if root is None:
        return set()
    tree = set()
    for cid in parent:
        node, seen = cid, set()
        while node and node not in seen:
            if node == root:
                tree.add(cid)
                break
            seen.add(node)
            node = parent.get(node, 0)
    return tree


def in_topic(entry, tree):
    """
    Input:  a REST entry dict; the topic category ids.
    Process: the entry is in scope when one of its categories is in the tree.
    Output: bool.
    """
    cats = set()
    for value in entry.get("categories") or []:
        try:
            cats.add(int(value))
        except (TypeError, ValueError):
            continue
    return bool(cats & tree)


def _parent_id(entry):
    """Input: a REST entry dict. Output: its post_parent as int (0 when top-level or unknown)."""
    try:
        return int(entry.get("post_parent") or 0)
    except (TypeError, ValueError):
        return 0


def report_pdf_url(entry):
    """
    Input:  a full REST entry dict.
    Process: the first report_materials item of type "report" with a .pdf URL.
    Output: the publisher's report PDF URL, or None.
    """
    for item in entry.get("report_materials") or []:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "")
        if item.get("type") == "report" and url.lower().endswith(".pdf"):
            return url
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


class PewResearchCenterConnector(ReportConnector):
    """
    Input:  config.yml / environment settings.
    Process: mirrors Pew Research Center Immigration & Migration publications
             into Reports (source parts only; the kit does the rest).
    Output: a ReportConnector.
    """

    NAME = "Pew Research Center"
    AUTHOR_DESCRIPTION = ("Pew Research Center. Nonpartisan fact tank in Washington, D.C. "
                          "that conducts public opinion polling and demographic research. "
                          "Source organization for ingested reports.")
    FILE_PREFIX = "pew"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on pewresearch.org"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad promotion
                 regex); prepare the REST session.
        Output: None.
        """
        self.base_url = get_config_variable(
            "PEW_RESEARCH_CENTER_BASE_URL", ["pew_research_center", "base_url"], config,
            default="https://www.pewresearch.org").rstrip("/")
        self.api_base = f"{self.base_url}/wp-json/wp/v2"
        self.topic_slug = (get_config_variable(
            "PEW_RESEARCH_CENTER_TOPIC_SLUG", ["pew_research_center", "topic_slug"], config,
            default=DEFAULT_TOPIC_SLUG) or DEFAULT_TOPIC_SLUG).strip()
        self.post_types = _parse_types(get_config_variable(
            "PEW_RESEARCH_CENTER_POST_TYPES", ["pew_research_center", "post_types"], config,
            default=DEFAULT_POST_TYPES))
        raw = get_config_variable(
            "PEW_RESEARCH_CENTER_PROMO_EXCLUDE", ["pew_research_center", "promo_exclude"], config,
            default=DEFAULT_PROMO_EXCLUDE)
        raw = (raw or "").strip() or DEFAULT_PROMO_EXCLUDE
        if raw.lower() == "off":
            raw = ""  # rule turned off
        try:
            self.promo_re = re.compile(raw, re.IGNORECASE) if raw else None
        except re.error as exc:
            raise RuntimeError(f"PEW_RESEARCH_CENTER_PROMO_EXCLUDE is not a valid regex ({exc}): "
                               f"{raw!r}. Refusing to start.")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA, "Accept": "application/json, */*"})
        self.last_stats = {}
        self.topic_cache = None     # topic category ids from the last successful read

    # ------------------------------------------------------------------ #
    # REST
    # ------------------------------------------------------------------ #

    def _get(self, url, params, label):
        """
        Input:  request URL, query params, a label for logs.
        Process: GET with the REST session; an HTTP 403 or 429 (the CDN
                 throttling a burst) is retried after RETRY_WAITS. HTTP 400
                 (past the last page) is an empty list; any other failure is
                 None.
        Output: (parsed JSON or None, total from X-WP-Total or None).
        """
        resp = None
        for wait in (0,) + RETRY_WAITS:
            if wait:
                self.log("warning", f"{label} returned HTTP {resp.status_code}; retrying in {wait} s.")
                time.sleep(wait)
            try:
                resp = self.session.get(url, params=params, timeout=90)
            except Exception as exc:  # noqa: BLE001
                self.log("error", f"Failed to fetch {label}: {exc}")
                return None, None
            if resp.status_code not in (403, 429):
                break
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
        return data, (int(total) if total and total.isdigit() else None)

    def _list_all(self, path, params, label):
        """
        Input:  REST path (e.g. "categories"), base params, a label.
        Process: read every page (MAX_PER_PAGE each, request_delay apart).
        Output: list of dicts, or None when any page failed.
        """
        out = []
        for page in range(1, MAX_PAGES + 1):
            if page > 1:
                time.sleep(self.request_delay)
            batch, _total = self._get(f"{self.api_base}/{path}",
                                      dict(params, per_page=MAX_PER_PAGE, page=page), f"{label} page {page}")
            if not isinstance(batch, list):
                return None
            out.extend(b for b in batch if isinstance(b, dict))
            if len(batch) < MAX_PER_PAGE:
                break
        return out

    def fetch_topic(self):
        """
        Input:  none.
        Process: read all categories and resolve the topic sub-tree; when
                 the read fails, reuse the tree resolved on an earlier poll.
        Output: set of category ids, or None when no tree is available
                (read failed with nothing cached, or the slug is unknown).
        """
        cats = self._list_all("categories", {"_fields": "id,slug,parent"}, "categories")
        if cats is None:
            if self.topic_cache:
                self.log("warning", "Categories could not be read; using the topic resolved earlier.")
            return self.topic_cache
        tree = topic_tree(cats, self.topic_slug)
        if not tree:
            self.log("error", f"Topic category '{self.topic_slug}' not found.")
            return None
        self.topic_cache = tree
        return tree

    def _fetch_full(self, entry):
        """
        Input:  a listing entry (type, id).
        Process: GET the single entry (full content and report_materials).
        Output: entry dict, or None on failure.
        """
        path = entry.get("type") or "posts"
        path = "posts" if path == "post" else path
        data, _total = self._get(f"{self.api_base}/{path}/{entry.get('id')}", None, f"entry {entry.get('id')}")
        return data if isinstance(data, dict) and data else None

    def fetch_items(self, now=None):
        """
        Input:  now (for tests).
        Process: resolve the topic; list each post type inside the window
                 (request_delay apart); keep in-topic entries, oldest first;
                 re-fetch each top-level, non-promotion entry for its full
                 content. Report chapters and promotions are kept unloaded
                 so the run log counts them. A failed re-fetch is kept with
                 an "error" key (skipped this poll, retried next poll).
        Output: list of entry dicts, or None when the topic or the first
                post type could not be read.
        """
        tree = self.fetch_topic()
        if tree is None:
            return None
        after = ((now or datetime.now(timezone.utc)) - timedelta(days=_window_days())).strftime("%Y-%m-%dT%H:%M:%S")
        listed, per_type = [], {}
        for n, post_type in enumerate(self.post_types):
            time.sleep(self.request_delay)
            entries = self._list_all(post_type, {"after": after, "orderby": "date", "order": "asc",
                                                 "_fields": LISTING_FIELDS}, post_type)
            if entries is None:
                if n == 0:
                    return None
                self.log("warning", f"Listing {post_type} failed; using the types already read.")
                continue
            per_type[post_type] = len(entries)
            listed.extend(entries)
        scoped = sorted((e for e in listed if in_topic(e, tree)), key=lambda e: e.get("date_gmt") or "")
        items = []
        for entry in scoped:
            if _parent_id(entry) or self.is_promotion(entry):
                items.append(entry)
                continue
            time.sleep(self.request_delay)
            full = self._fetch_full(entry)
            items.append(full if full is not None else dict(entry, error="full entry fetch failed"))
        self.last_stats = {"listed": len(listed), "per_type": per_type, "topic": len(tree)}
        return items

    # ------------------------------------------------------------------ #
    # Kit hooks
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: an entry dict. Output: its link ("" when missing)."""
        return item.get("link") or ""

    def item_published(self, item):
        """Input: an entry dict. Output: ISO 8601 date, or None."""
        return _published_iso(item)

    def is_promotion(self, item):
        """
        Input:  an entry dict.
        Process: test the promotion regex against the title and against the
                 URL slug with hyphens read as spaces.
        Output: True when the entry is a publisher promotion post.
        """
        if self.promo_re is None:
            return False
        slug = _slug(self.item_url(item)).replace("-", " ")
        return bool(self.promo_re.search(_title(item)) or self.promo_re.search(slug))

    def skip_reason(self, item):
        """
        Input:  an entry dict.
        Process: a report chapter, a promotion or a failed re-fetch first,
                 then the kit's checks (no URL, freshness).
        Output: a reason string, or None when the entry may be written.
        """
        if _parent_id(item):
            return "report chapter"
        if self.is_promotion(item):
            return "publisher promotion"
        if item.get("error"):
            return item["error"]
        return super().skip_reason(item)

    def build_article(self, item):
        """
        Input:  a full entry dict.
        Process: title, excerpt, cleaned article HTML and its text, and the
                 report PDF as a second External Reference.
        Output: Article.
        """
        url = item.get("link") or ""
        body, text = _clean_body((item.get("content") or {}).get("rendered", ""))
        pdf = report_pdf_url(item)
        return Article(
            url=url,
            title=_title(item) or url,
            published=_published_iso(item),
            summary=_strip_html((item.get("excerpt") or {}).get("rendered", ""))[:MAX_DESCRIPTION_CHARS],
            html=body,
            text=text,
            extra_refs=[(self.author_name, pdf, "Report PDF on pewresearch.org")] if pdf else [],
        )

    def describe_cycle(self, items):
        """Input: the in-topic entries. Output: window and topic counts, for the log."""
        s = self.last_stats
        return (f"{s.get('listed', 0)} entries in the {_window_days()}-day window, "
                f"{len(items)} in topic '{self.topic_slug}' ({s.get('topic', 0)} categories)")

    def startup_check(self):
        """
        Input:  none.
        Process: resolve the topic once (informational, non-fatal).
        Output: None.
        """
        tree = self.fetch_topic()
        if tree is None:
            self.log("error", f"Topic '{self.topic_slug}' could not be resolved at startup; retrying next cycle.")
        else:
            self.log("info", f"REST endpoint reachable: topic '{self.topic_slug}' has {len(tree)} categories; "
                             f"post types {','.join(self.post_types)}.")


if __name__ == "__main__":
    try:
        sys.exit(PewResearchCenterConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
