"""
Hellenic Shipping News OpenCTI connector.

Purpose
-------
External-import connector that ingests articles from
https://www.hellenicshippingnews.com as container-only OpenCTI Reports, one per
post, each with a PDF of the article attached.

Collection model
----------------
Hellenic Shipping News is a WordPress site. The WordPress REST API
(/wp-json/wp/v2/posts) is the only surface the connector reads: it supports
server-side category filtering, stable ordering, and returns each post's title,
excerpt, dates, link and full article HTML (content.rendered) in one request
per 100 posts. The live page is never loaded.

Collection is scoped to a category allowlist (HSN_CATEGORIES), filtered
server-side. Recurring machine-generated data series that share categories
with real articles are dropped client-side by title (HSN_TITLE_EXCLUDE).

Enumeration walks the filtered posts in ascending post-id order behind a
persisted positional {page, index} cursor held in OpenCTI connector state. Post
ids are monotonic and stable (some legacy posts carry a broken -0001 date, so
a date cursor cannot be used). New posts receive the highest ids and land on
the last page, so the cursor rests on the tail and picks them up on each poll.
HSN_BACKFILL_START_DATE optionally bounds the set with the WordPress `after`
filter; the category allowlist and the floor are fingerprinted into the state,
and a change resets the cursor to page 1 (Report-id dedup makes that safe).
A shared freshness gate (CONNECTOR_MAX_AGE_DAYS) skips posts older than the
configured age and undated posts.

PDF
---
Each article's HTML is sent to the shared pdf-renderer service
(POST /render/html, PDF_RENDERER_URL). When a post has too little body text
(under MIN_BODY_CHARS), the PDF is built from the title and excerpt with a
note that the body was not available. A renderer outage leaves the post for the
next poll (the cursor does not move past it). The file is marked TLP:CLEAR.

Report type
-----------
Reports are written with HSN_REPORT_TYPE. When CRUCIBLE_COLLECTOR_URL is set, a
background worker (classify_queue.py) asks the classifier service for the type
using the article text and replaces report_types when it answers. The poll
never waits on the classifier.

Dedup and crash-safety
----------------------
The Report STIX id is uuid5 over the article URL. Before rendering, the
connector checks report.read(id) and skips existing Reports, so every write is
idempotent and a crash anywhere leaves the post "not done" for the next poll.

Container-only: Reports, their External Reference and file; no Domain Objects,
Observables, Relationships or Labels.

Dry run: HSN_DRY_RUN=true (or `python main.py --dry-run`) reads the newest
in-scope posts and prints what would be written. Nothing is sent to OpenCTI,
nothing is rendered, the state is not touched and the classifier is not called.

Targets pycti==6.9.13 and the classic OpenCTIConnectorHelper stack. ASCII only.
"""

import html
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone

import requests
import yaml
from pycti import OpenCTIConnectorHelper, get_config_variable

HERE = os.path.dirname(os.path.abspath(__file__))
# microservices/ is mounted at /microservices in the container (the parent of
# /app) and sits next to this folder in the repo.
sys.path.insert(0, os.path.join(HERE, ".."))
from microservices.freshness import is_fresh  # noqa: E402
from microservices.make_pdf import (  # noqa: E402
    ContentUnavailable,
    RendererUnavailable,
    attach_pdf,
    render_html_pdf,
)

from classify_queue import ClassifyQueue, ClassifyWorker, can_update  # noqa: E402


# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

# Browser User-Agent for the REST client (the origin is Cloudflare-fronted and
# answers browser clients).
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# WordPress REST caps per_page at 100.
MAX_PER_PAGE = 100

# Earliest plausible real publication year; the WordPress -0001 placeholder
# date and anything before this count as "no usable date".
MIN_VALID_YEAR = 1990

# Below this much article text the PDF is built from title + excerpt instead.
MIN_BODY_CHARS = 200

# Description cap (characters).
MAX_DESCRIPTION_CHARS = 2000

CONNECTOR_NAME = "Hellenic Shipping News"
REST_FIELDS = "id,date_gmt,modified_gmt,link,title,excerpt,content,categories"

URL_RE = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)
# "Source: Platts" as the last line of an aggregated article.
SOURCE_RE = re.compile(r"Source:\s*([^\r\n]{2,80}?)\s*$", re.IGNORECASE)
# A publisher name, not a sentence.
MAX_SOURCE_WORDS = 6


# --------------------------------------------------------------------------- #
# Pure helpers (no I/O; unit-tested)
# --------------------------------------------------------------------------- #

def _strip_html(value):
    """
    Input:  raw string that may contain tags/entities (may be empty/None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return " ".join(html.unescape(no_tags).split())


def _strip_urls(text):
    """
    Input:  plain text.
    Process: remove http(s):// and www. URLs (no live links in descriptions),
             collapse whitespace.
    Output: text without URLs.
    """
    return " ".join(URL_RE.sub("", text or "").split())


def _original_source(text):
    """
    Input:  the article's plain text.
    Process: look for a closing "Source: X" in the last 200 characters.
    Output: the publisher name X (at most MAX_SOURCE_WORDS words), or None.
    """
    m = SOURCE_RE.search((text or "")[-200:])
    if not m:
        return None
    # Drop URLs and the empty brackets or separators they leave behind.
    name = re.sub(r"\(\s*\)", "", _strip_urls(m.group(1)))
    name = name.strip(" ,;:.-")
    if name.count("(") > name.count(")"):
        name = name.rstrip(" (,;:.-")
    if not name or len(name.split()) > MAX_SOURCE_WORDS:
        return None
    return name


def _build_description(excerpt, original_source):
    """
    Input:  the post excerpt (plain text); the original publisher or None.
    Process: "Original source: X." first when known, then the excerpt; URLs
             removed; capped at MAX_DESCRIPTION_CHARS.
    Output: description string.
    """
    parts = []
    if original_source:
        parts.append(f"Original source: {original_source}.")
    body = _strip_urls(excerpt)
    if body:
        parts.append(body)
    return " ".join(parts)[:MAX_DESCRIPTION_CHARS]


def _pdf_body(content_html, text, excerpt):
    """
    Input:  the article HTML, its plain text, and the excerpt.
    Process: use the article HTML when it holds at least MIN_BODY_CHARS of
             text; otherwise build a short body from the excerpt with a note
             that the article body was not available from the source.
    Output: (html, short) where short is True for the excerpt fallback.
    """
    if len(text or "") >= MIN_BODY_CHARS:
        return content_html, False
    body = (f"<p>{html.escape(excerpt or '')}</p>"
            "<p><em>Article body not available from source.</em></p>")
    return body, True


def _report_id(link):
    """
    Input:  article URL.
    Process: uuid5 over the URL.
    Output: deterministic Report STIX id (same URL, same id).
    """
    return "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, link))


def _published_iso(post):
    """
    Input:  a REST post dict.
    Process: date_gmt, else modified_gmt (both naive UTC); a year below
             MIN_VALID_YEAR or an unparseable value (the -0001 placeholder)
             counts as no date.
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


def _post_parts(post):
    """
    Input:  a REST post dict.
    Process: pull title, excerpt, article HTML and article text.
    Output: dict url, title, excerpt, content_html, text.
    """
    url = post.get("link") or ""
    content_html = (post.get("content") or {}).get("rendered", "") or ""
    return {
        "url": url,
        "title": _strip_html((post.get("title") or {}).get("rendered", "")) or url,
        "excerpt": _strip_html((post.get("excerpt") or {}).get("rendered", "")),
        "content_html": content_html,
        "text": _strip_html(content_html),
    }


def _as_bool(value):
    """Input: env/config value. Output: True for true/1/yes/on."""
    return str(value or "").strip().lower() in ("true", "1", "yes", "on")


def _load_config():
    """Input: none. Process: read config.yml next to this file. Output: dict."""
    path = os.path.join(HERE, "config.yml")
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    return {}


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class HellenicShippingNewsConnector:
    """External-import connector that mirrors Hellenic Shipping News posts into Reports."""

    def __init__(self, dry_run=False):
        """
        Input:  dry_run flag (no OpenCTI helper in a dry run).
        Process: load settings (env, then config.yml, then defaults), build the
                 OpenCTI helper (not in a dry run) and the REST session.
        Output: connector instance; graph references are resolved in run().
        """
        config = _load_config()
        self.is_dry_run = dry_run
        self.helper = None if dry_run else OpenCTIConnectorHelper(config)

        # --- Source ------------------------------------------------------- #
        self.base_url = get_config_variable(
            "HSN_BASE_URL", ["hsn", "base_url"], config,
            default="https://www.hellenicshippingnews.com",
        ).rstrip("/")
        self.api_url = f"{self.base_url}/wp-json/wp/v2/posts"

        # Comma-separated WordPress category ids (server-side OR filter):
        #   27  International Shipping News  101 Commodity News
        #   103 Oil & Companies News        105 Shipbuilding News
        #   107 World Economy News          108 General Energy News
        #   109 Piracy and Security News    112 Port News
        #   113 Freight News                115 Marine Insurance P&I Club News
        #   118 Shipping Law News           122 Dry Bulk Market
        #   124 Shipping: Emission Possible 125 IMF/OECD News
        self.categories = get_config_variable(
            "HSN_CATEGORIES", ["hsn", "categories"], config,
            default="27,101,103,105,107,108,109,112,113,115,118,122,124,125",
        ).strip()

        self.per_page = get_config_variable(
            "HSN_PER_PAGE", ["hsn", "per_page"], config,
            isNumber=True, default=MAX_PER_PAGE,
        )
        if self.per_page > MAX_PER_PAGE or self.per_page < 1:
            self.per_page = MAX_PER_PAGE

        # Optional absolute floor (WordPress `after`); empty = no floor.
        self.backfill_after = self._parse_start_date(
            get_config_variable(
                "HSN_BACKFILL_START_DATE", ["hsn", "backfill_start_date"], config,
                default="",
            )
        )

        # Case-insensitive title regex; matching posts are skipped. Drops the
        # recurring machine-generated series (index tickers, port bulletins,
        # container indices, bunker outlooks, auction listings, inventories).
        self.title_exclude_re = self._compile_title_exclude(
            get_config_variable(
                "HSN_TITLE_EXCLUDE", ["hsn", "title_exclude"], config,
                default=(
                    "Baltic Dry Index|HOT PORT NEWS from GAC|World Container Index|"
                    "Intra-Asia Container Index|Container Report|^ENGINE:|"
                    "Bidding Announcement|Fujairah.*Inventor"
                ),
            )
        )

        self.poll_interval = get_config_variable(
            "HSN_POLL_INTERVAL", ["hsn", "poll_interval"], config,
            isNumber=True, default=86400,
        )
        # Seconds between REST page requests (the site asks for 30).
        self.request_delay = get_config_variable(
            "HSN_REQUEST_DELAY", ["hsn", "request_delay"], config,
            isNumber=True, default=30,
        )
        # New Reports per run; 0 = unlimited (3 for a bounded test).
        self.max_reports = get_config_variable(
            "HSN_MAX_REPORTS", ["hsn", "max_reports"], config,
            isNumber=True, default=0,
        )
        self.render_timeout = get_config_variable(
            "HSN_RENDER_TIMEOUT", ["hsn", "render_timeout"], config,
            isNumber=True, default=120,
        )

        # --- Report fields ------------------------------------------------ #
        self.confidence = get_config_variable(
            "HSN_CONFIDENCE", ["hsn", "confidence"], config,
            isNumber=True, default=50,
        )
        self.report_type = get_config_variable(
            "HSN_REPORT_TYPE", ["hsn", "report_type"], config,
            default="open-source-reporting",
        )
        self.tlp_name = get_config_variable(
            "HSN_TLP", ["hsn", "tlp"], config, default="TLP:CLEAR",
        )
        self.author_name = get_config_variable(
            "HSN_AUTHOR_NAME", ["hsn", "author_name"], config,
            default=CONNECTOR_NAME,
        )

        # --- Async classification ---------------------------------------- #
        self.classify_retries = max(1, get_config_variable(
            "HSN_CLASSIFY_RETRIES", ["hsn", "classify_retries"], config,
            isNumber=True, default=3,
        ))
        self.classify_queue_dir = get_config_variable(
            "HSN_CLASSIFY_QUEUE_DIR", ["hsn", "classify_queue_dir"], config,
            default="/state/classify-queue",
        )
        self.queue = None
        self.worker = None

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "application/json, */*",
        })

        self.author_id = None
        self.marking_id = None

    # ------------------------------------------------------------------ #
    # Settings validation
    # ------------------------------------------------------------------ #

    @staticmethod
    def _parse_start_date(raw):
        """
        Input:  HSN_BACKFILL_START_DATE value.
        Process: empty -> no floor; else ISO 8601 date/datetime. Fail-closed:
                 a set-but-unparseable value refuses to start, so a typo can
                 never widen the scope.
        Output: "YYYY-MM-DDTHH:MM:SS" for the WordPress `after` query, or None.
        """
        raw = (raw or "").strip()
        if not raw:
            return None
        try:
            dt = datetime.fromisoformat(raw)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(
                f"HSN_BACKFILL_START_DATE={raw!r} is not an ISO 8601 date/datetime "
                f"(e.g. 2023-07-19): {exc}. Refusing to start."
            )
        return dt.strftime("%Y-%m-%dT%H:%M:%S")

    @staticmethod
    def _compile_title_exclude(raw):
        """
        Input:  HSN_TITLE_EXCLUDE value.
        Process: empty -> filter off; else compile case-insensitively.
                 Fail-closed on an invalid regex.
        Output: re.Pattern or None.
        """
        raw = (raw or "").strip()
        if not raw:
            return None
        try:
            return re.compile(raw, re.IGNORECASE)
        except re.error as exc:
            raise RuntimeError(
                f"HSN_TITLE_EXCLUDE is not a valid regex ({exc}): {raw!r}. Refusing to start."
            )

    def _scope_sig(self):
        """Input: none. Output: the scope fingerprint (categories + floor) kept with the cursor."""
        return f"{self.categories}|{self.backfill_after or ''}"

    def _save_cursor(self, page, index):
        """Input: page, index. Process: persist the cursor and scope fingerprint. Output: None."""
        self.helper.set_state({"page": page, "index": index, "scope_sig": self._scope_sig()})

    def _log(self, level, msg):
        """Input: level, message. Process: helper logger, or stdout in a dry run. Output: None."""
        if self.helper is None:
            print(f"{datetime.now(timezone.utc).strftime('%H:%M:%S')} {level.upper():7s} {msg}", flush=True)
            return
        {"error": self.helper.log_error, "warning": self.helper.log_warning}.get(
            level, self.helper.log_info)(msg)

    # ------------------------------------------------------------------ #
    # Start-up
    # ------------------------------------------------------------------ #

    def _resolve_graph_references(self):
        """
        Input:  none.
        Process: upsert the author Organization, resolve the TLP marking
                 (fail-closed), ensure the report_type vocabulary value, log
                 the category allowlist and probe the REST endpoint (not fatal).
        Output: None; sets author_id and marking_id.
        """
        author = self.helper.api.identity.create(
            type="Organization",
            name=self.author_name,
            description="Greece-based maritime and shipping trade-news publisher. "
                        "Source organization for ingested reports.",
        )
        self.author_id = author["id"]
        self._log("info", f"Resolved author identity '{self.author_name}': {self.author_id}")

        marking = self.helper.api.marking_definition.read(
            filters={"mode": "and",
                     "filters": [{"key": "definition", "values": [self.tlp_name]}],
                     "filterGroups": []}
        )
        if not marking:
            raise RuntimeError(
                f"Could not resolve marking '{self.tlp_name}'. Refusing to create "
                f"Reports without a resolved marking UUID."
            )
        self.marking_id = marking["id"]
        self._log("info", f"Resolved marking {self.tlp_name}: {self.marking_id}")

        try:
            self.helper.api.vocabulary.create(
                name=self.report_type,
                category="report_types_ov",
                description="Open-source reporting ingested from public OSINT publishers.",
            )
        except Exception as exc:  # noqa: BLE001 - non-fatal, operator-actionable
            self._log("warning", f"Could not register report_type '{self.report_type}' ({exc}). "
                                 f"Add it under Settings -> Taxonomies -> Report types if missing.")

        self._log_category_allowlist()
        total = self._probe_total()
        if total is None:
            self._log("error", f"REST endpoint {self.api_url} unreachable at startup; "
                               f"entering the poll loop anyway.")
        else:
            self._log("info", f"REST endpoint reachable: {total} in-scope posts "
                              f"(categories={self.categories}, floor={self.backfill_after or 'none'}).")

    def _start_classify(self):
        """
        Input:  none.
        Process: with CRUCIBLE_COLLECTOR_URL set, open the file queue and start
                 the one background worker, provided this account may update
                 Reports; without that right jobs are still queued for later.
        Output: None; sets queue and worker.
        """
        url = os.environ.get("CRUCIBLE_COLLECTOR_URL", "").strip()
        if not url:
            self._log("info", "classify: CRUCIBLE_COLLECTOR_URL not set; Reports keep the default type")
            return
        self.queue = ClassifyQueue(self.classify_queue_dir, self.report_type, self.classify_retries)
        try:
            ok, names = can_update(self.helper.api)
        except Exception as exc:  # noqa: BLE001
            ok, names = False, [f"check failed: {type(exc).__name__}: {exc}"]
        if not ok:
            self._log("error", "classify: this account cannot update Reports (needs KNOWLEDGE_KNUPDATE); "
                               f"worker NOT started, jobs stay queued. capabilities={names}")
            return
        self.worker = ClassifyWorker(self.queue, self.helper.api, url, self._log, CONNECTOR_NAME)
        self.worker.start()
        self._log("info", f"classify: worker started, {len(self.queue.jobs())} job(s) queued")

    def _log_category_allowlist(self):
        """Input: none. Process: best-effort log of the category names. Output: None."""
        try:
            resp = self.session.get(
                f"{self.base_url}/wp-json/wp/v2/categories",
                params={"include": self.categories, "per_page": MAX_PER_PAGE, "_fields": "id,name,count"},
                timeout=30,
            )
            resp.raise_for_status()
            names = [f"{c.get('name')} (id={c.get('id')}, count={c.get('count')})" for c in resp.json()]
            self._log("info", f"Category allowlist: {names}")
        except Exception as exc:  # noqa: BLE001 - informational only
            self._log("warning", f"Could not resolve category names for {self.categories}: {exc}")

    def _probe_total(self):
        """Input: none. Output: the in-scope post count (X-WP-Total), or None on failure."""
        params = {"categories": self.categories, "per_page": 1,
                  "orderby": "id", "order": "asc", "_fields": "id"}
        if self.backfill_after:
            params["after"] = self.backfill_after
        try:
            resp = self.session.get(self.api_url, params=params, timeout=60)
            resp.raise_for_status()
            return int(resp.headers.get("X-WP-Total", "0"))
        except Exception:  # noqa: BLE001
            return None

    # ------------------------------------------------------------------ #
    # REST enumeration
    # ------------------------------------------------------------------ #

    def _get_posts(self, params, label):
        """
        Input:  REST query params; a label for logs.
        Process: GET the posts endpoint. HTTP 400 (past the last page) is an
                 empty list; any other failure is None (retry next cycle).
        Output: list of post dicts, [] or None.
        """
        try:
            resp = self.session.get(self.api_url, params=params, timeout=90)
        except Exception as exc:  # noqa: BLE001
            self._log("error", f"Failed to fetch {label}: {exc}")
            return None
        if resp.status_code == 400:
            return []
        if resp.status_code != 200:
            self._log("error", f"{label} returned HTTP {resp.status_code}; skipping this cycle.")
            return None
        try:
            data = resp.json()
        except ValueError as exc:
            self._log("error", f"{label} returned a non-JSON body: {exc}")
            return None
        return data if isinstance(data, list) else None

    def _fetch_page(self, page):
        """Input: 1-based page. Output: that page of in-scope posts in ascending id order, [] or None."""
        params = {"categories": self.categories, "per_page": self.per_page, "page": page,
                  "orderby": "id", "order": "asc", "_fields": REST_FIELDS}
        if self.backfill_after:
            params["after"] = self.backfill_after
        return self._get_posts(params, f"page {page}")

    def _fetch_newest(self, count):
        """Input: number of posts. Output: the newest in-scope posts (dry run), [] or None."""
        params = {"categories": self.categories, "per_page": min(count, MAX_PER_PAGE),
                  "orderby": "date", "order": "desc", "_fields": REST_FIELDS}
        return self._get_posts(params, "newest posts")

    # ------------------------------------------------------------------ #
    # Per post
    # ------------------------------------------------------------------ #

    def _skip_reason(self, post):
        """
        Input:  a REST post dict.
        Process: the cheap gates, in order: no link, title exclusion, freshness.
        Output: None to go ahead, else a short reason ("excluded", "stale ...").
        """
        if not post.get("link"):
            return "no link"
        if self.title_exclude_re is not None:
            title = _strip_html((post.get("title") or {}).get("rendered", ""))
            if title and self.title_exclude_re.search(title):
                return "excluded"
        fresh, why = is_fresh(_published_iso(post))
        if not fresh:
            return why
        return None

    def _render(self, parts, published):
        """
        Input:  post parts (from _post_parts); ISO published date.
        Process: choose the PDF body (article or excerpt fallback) and render it
                 with pdf-renderer /render/html.
        Output: (pdf_bytes, short). Raises RendererUnavailable / ContentUnavailable.
        """
        body, short = _pdf_body(parts["content_html"], parts["text"], parts["excerpt"])
        pdf = render_html_pdf(
            body, parts["title"], parts["url"], CONNECTOR_NAME,
            byline={"publisher": CONNECTOR_NAME, "published": published[:10]},
            min_chars=0, timeout=self.render_timeout,
        )
        return pdf, short

    def _create_report(self, parts, published, pdf_bytes):
        """
        Input:  post parts; ISO published date; the article PDF.
        Process: External Reference, then the Report (deterministic id, default
                 type, update=False), then the PDF marked TLP:CLEAR, then the
                 classification job.
        Output: None.
        """
        url = parts["url"]
        description = _build_description(parts["excerpt"], _original_source(parts["text"]))
        report_id = _report_id(url)
        external_reference = self.helper.api.external_reference.create(
            source_name=self.author_name, url=url,
            description="Source article on hellenicshippingnews.com",
        )
        report = self.helper.api.report.create(
            stix_id=report_id,
            name=parts["title"],
            description=description,
            published=published,
            report_types=[self.report_type],
            confidence=self.confidence,
            createdBy=self.author_id,
            objectMarking=[self.marking_id],
            externalReferences=[external_reference["id"]],
            update=False,
        )
        slug = url.rstrip("/").rsplit("/", 1)[-1] or "report"
        attach_pdf(self.helper, report["id"], f"hellenic-{slug}.pdf", pdf_bytes, self.marking_id)
        if self.queue is not None:
            try:
                self.queue.enqueue(report_id, url, parts["title"], description, parts["text"])
            except Exception as exc:  # noqa: BLE001 - never undo the write
                self._log("warning", f"classify: could not queue {url}: {type(exc).__name__}: {exc}")
        self._log("info", f"Created Report for {url} ({parts['title'][:80]})")

    # ------------------------------------------------------------------ #
    # Run loop
    # ------------------------------------------------------------------ #

    def _process(self):
        """
        Input:  none (cursor and scope fingerprint from the connector state).
        Process: walk the filtered posts in ascending id order from the cursor;
                 for each post: gates, dedup, render, write; the cursor moves
                 one post at a time. A full page moves to the next page; a
                 partial page is the tail, where the cursor rests. A renderer
                 outage ends the cycle without moving past the post.
        Output: None; one OpenCTI work per run.
        """
        state = self.helper.get_state() or {}
        current_sig = self._scope_sig()
        stored_sig = state.get("scope_sig")
        if stored_sig is not None and stored_sig != current_sig:
            self._log("warning", f"Collection scope changed; resetting cursor to page 1. "
                                 f"old={stored_sig!r} new={current_sig!r}.")
            state = {}
        cursor_page = max(1, int(state.get("page", 1)))
        cursor_index = max(0, int(state.get("index", 0)))

        work_id = self.helper.api.work.initiate_work(
            self.helper.connect_id, "Hellenic Shipping News enumeration run")
        self._log("info", f"Resuming at page={cursor_page}, index={cursor_index}.")

        processed = skipped = excluded = failed = short = 0
        stop = False
        page_num = cursor_page
        while not stop:
            posts = self._fetch_page(page_num)
            if posts is None:
                self._log("warning", f"Page {page_num} fetch failed; ending cycle, cursor preserved.")
                break
            if not posts:
                self._save_cursor(page_num, 0)
                self._log("info", f"Caught up at page {page_num}; nothing new.")
                break

            start = cursor_index if page_num == cursor_page else 0
            for idx in range(start, len(posts)):
                post = posts[idx]
                reason = self._skip_reason(post)
                if reason is not None:
                    excluded += 1
                    self._save_cursor(page_num, idx + 1)
                    continue
                if self.max_reports and processed >= self.max_reports:
                    self._log("info", f"Reached HSN_MAX_REPORTS={self.max_reports}; stopping run.")
                    stop = True
                    break
                parts = _post_parts(post)
                if self.helper.api.report.read(id=_report_id(parts["url"])) is not None:
                    skipped += 1
                    self._save_cursor(page_num, idx + 1)
                    continue
                published = _published_iso(post)  # non-None: the freshness gate passed
                try:
                    pdf_bytes, was_short = self._render(parts, published)
                except RendererUnavailable as exc:
                    self._log("warning", f"pdf-renderer unavailable ({exc}); ending cycle at "
                                         f"{parts['url']}, retried next poll.")
                    stop = True
                    break
                except ContentUnavailable as exc:
                    failed += 1
                    self._log("warning", f"Skipping {parts['url']}: renderer refused ({exc}).")
                    self._save_cursor(page_num, idx + 1)
                    continue
                if was_short:
                    short += 1
                    self._log("warning", f"Short article body for {parts['url']}; PDF built from the excerpt.")
                self._create_report(parts, published, pdf_bytes)
                processed += 1
                self._save_cursor(page_num, idx + 1)

            if stop:
                break
            if len(posts) < self.per_page:
                self._save_cursor(page_num, len(posts))
                break
            page_num += 1
            cursor_index = 0
            self._save_cursor(page_num, 0)
            time.sleep(self.request_delay)

        message = (f"Run complete: {processed} created ({short} from excerpt), {skipped} already "
                   f"present, {excluded} excluded/stale, {failed} refused by renderer.")
        self.helper.api.work.to_processed(work_id, message)
        self._log("info", message)

    def dry_run(self, count=20):
        """
        Input:  number of newest posts to look at.
        Process: read the newest in-scope posts and print, for each, the gate
                 outcome or what would be written. No OpenCTI, no render, no
                 state, no classifier.
        Output: dict outcome -> count.
        """
        posts = self._fetch_newest(count)
        totals = {}
        for post in posts or []:
            reason = self._skip_reason(post)
            parts = _post_parts(post)
            if reason is not None:
                outcome = "excluded" if reason in ("excluded", "no link") else "stale"
                self._log("info", f"SKIP ({reason}) :: {parts['title'][:90]}")
            else:
                outcome = "would-write"
                _body, was_short = _pdf_body(parts["content_html"], parts["text"], parts["excerpt"])
                src = _original_source(parts["text"])
                self._log("info", f"WOULD WRITE {_published_iso(post)[:10]} words={len(parts['text'].split())}"
                                  f"{' SHORT' if was_short else ''} source={src or '-'} :: "
                                  f"{parts['title'][:90]} :: {parts['url']}")
            totals[outcome] = totals.get(outcome, 0) + 1
        self._log("info", "DRY RUN totals: " + ", ".join(f"{k}={v}" for k, v in totals.items()))
        return totals

    def run(self):
        """
        Input:  none.
        Process: resolve references, start the classifier worker, then poll
                 forever; after each run log the classify queue depth.
        Output: never returns under normal operation.
        """
        self._resolve_graph_references()
        self._start_classify()
        self._log("info", "Hellenic Shipping News connector started.")
        while True:
            try:
                self._process()
            except Exception as exc:  # noqa: BLE001 - keep the connector alive
                self._log("error", f"Unhandled error during run: {exc}")
            if self.queue is not None:
                self._log("info", f"classify queue: {len(self.queue.jobs())} pending, "
                                  f"{self.worker.done_count if self.worker else 0} done since start"
                                  + ("" if self.worker else " (worker not running)"))
            time.sleep(self.poll_interval)


def main():
    """
    Input:  argv (--dry-run) and HSN_DRY_RUN.
    Process: a dry run prints what would be written (once from the command
             line; once per poll interval in the container); otherwise run.
    Output: exit code.
    """
    if "--dry-run" in sys.argv[1:]:
        HellenicShippingNewsConnector(dry_run=True).dry_run()
        return 0
    if _as_bool(os.environ.get("HSN_DRY_RUN")):
        conn = HellenicShippingNewsConnector(dry_run=True)
        while True:
            conn.dry_run()
            time.sleep(conn.poll_interval)
    HellenicShippingNewsConnector().run()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
