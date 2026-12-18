"""
QNS OpenCTI connector.

Purpose
-------
External-import connector that ingests articles from https://qns.com (Queens
News) and creates one OpenCTI Report container per article, with the source
page attached as a full-fidelity PDF plus a raw HTML snapshot.

Collection model (WordPress REST API + ascending-id cursor)
-----------------------------------------------------------
QNS is a WordPress site (~163,000 posts since July 2015) covering news, crime,
politics, arts, and neighbourhood life across Queens, New York. The WordPress
REST API (/wp-json/wp/v2/posts) is fully open: no WAF gating, no API key,
standard pagination. The REST API is the sole enumeration surface.

Enumeration walks all posts in ascending publication-date order
(orderby=date&order=asc) behind a persisted positional {page, index,
window_after} cursor held in OpenCTI connector state. New posts carry the
latest dates and land on the last page, so a positional cursor walked from
page 1 is stable for the historical backfill and, once it reaches the tail,
picks up freshly-appended posts on each subsequent poll.

The WordPress REST API caps pagination at 100 pages (10,000 posts with
per_page=100). When the cursor reaches page 100 on a full page, it shifts the
query window forward by adding ``after=<site-local date of the last processed
post, minus one second>`` and resetting to page 1. The listing order and the
window filter use the same field (the post date), so the slide cannot pass
over a post; the one-second overlap re-reads boundary posts, which the graph
check then skips.

Some QNS articles redirect to the parent amNewYork (amny.com) domain. Both
sites share the same ``article`` container structure, so the render service
handles either transparently. External Reference URLs use the canonical qns.com
link from the REST API.

PDF rendering is delegated to the shared pdf-renderer service through the
client in microservices/make_pdf.py (render_live_pdf -> POST
$PDF_RENDERER_URL/render/url, default http://pdf-renderer:8000). The service
loads the live page, extracts the ``article`` container, strips site chrome
(share bars, footers, comments, related posts) and returns the PDF bytes. The
raw HTML snapshot is fetched separately with one plain GET of the post URL.

Failure policy:
- RendererUnavailable (service down, busy, timed out, 5xx): retried
  render_retries times with backoff; if it persists the run stops with the
  cursor left on that post, so the post is retried on the next poll.
- ContentUnavailable (page reached but no usable article, or URL blocked):
  the Report is created without a PDF and a warning is logged.
- A post with no usable date is skipped (never stamped with the import time).

Deduplication and crash-safety
------------------------------
Dedup keys on a deterministic Report STIX id derived from the article URL
(uuid5 over the URL). Before rendering, the connector checks report.read(id)
and skips if the Report already exists. The graph lookup is the correctness
backstop (idempotent even if the cursor state is lost); the {page, index}
cursor is the efficiency layer that avoids re-reading the whole corpus every
poll.

Design philosophy
-----------------
Container-only. Creates Report containers and nothing else: no Domain Objects,
no Observables, no Relationships, no Labels.

Key decisions
-------------
- Container type: Report (external intelligence).
- TLP: CLEAR (free, publicly published source).
- Author: "QNS" Organization identity.
- report_type: "open-source-reporting" (custom open-vocabulary value).
- Confidence: 50 (Medium band).
- PDF renderer: shared pdf-renderer service (microservices/make_pdf.py).
- Files: the PDF and the HTML snapshot carry the Report's TLP marking.
- No WAF gating on API: plain HTTP requests work for enumeration; the render
  service handles page rendering and any redirects.

Targets pycti==6.9.13 and the classic OpenCTIConnectorHelper stack.
"""

import html as html_mod
import os
import re
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import requests
import yaml
from pycti import OpenCTIConnectorHelper, get_config_variable

# The shared microservices/ package is volume-mounted read-only at
# /microservices, the parent of /app. Required: the renderer client lives there.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.classify_report import classify_report  # noqa: E402
from microservices.make_pdf import (  # noqa: E402
    ContentUnavailable,
    RendererUnavailable,
    render_live_pdf,
)


# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

SOURCE_NAME = "QNS"

CONTENT_SELECTORS = ["article"]

MAX_PER_PAGE = 100
MAX_WP_PAGES = 100

STRIP_SELECTORS = [
    ".addthis_inline_share_toolbox",
    ".article-footer",
    "#comments-section",
    ".related-posts",
    ".viafoura-conversation-wrapper",
]


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def _strip_html(value):
    if not value:
        return ""
    return html_mod.unescape(re.sub(r"<[^>]+>", "", value)).strip()


def _report_id(link):
    return "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, link))


def _slug_from_url(url):
    path = urlparse(url).path.strip("/")
    return path.rsplit("/", 1)[-1] if path else "article"


def _window_start(post_date):
    """Return the after= value that slides the window past a processed post.

    Input:  post_date -- the post's site-local ``date`` (ISO-8601, no zone).
    Process: subtracts one second so posts sharing the boundary timestamp
        are listed again (the graph check skips the ones already imported).
    Output: ISO-8601 string, or None when post_date is missing or malformed.
    """
    if not post_date:
        return None
    try:
        dt = datetime.fromisoformat(post_date)
    except (TypeError, ValueError):
        return None
    return (dt - timedelta(seconds=1)).replace(tzinfo=None).isoformat()


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class QnsConnector:
    """External-import connector that mirrors QNS posts into Reports."""

    def __init__(self):
        config_file_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "config.yml"
        )
        config = {}
        if os.path.isfile(config_file_path):
            with open(config_file_path, encoding="utf-8") as fh:
                config = yaml.safe_load(fh) or {}

        self.helper = OpenCTIConnectorHelper(config)

        self.base_url = get_config_variable(
            "QNS_BASE_URL",
            ["qns", "base_url"], config,
            default="https://qns.com",
        ).rstrip("/")
        self.api_url = f"{self.base_url}/wp-json/wp/v2/posts"

        self.per_page = int(get_config_variable(
            "QNS_PER_PAGE",
            ["qns", "per_page"], config,
            isNumber=True, default=MAX_PER_PAGE,
        ))
        if self.per_page > MAX_PER_PAGE or self.per_page < 1:
            self.per_page = MAX_PER_PAGE

        self.poll_interval = int(get_config_variable(
            "QNS_POLL_INTERVAL",
            ["qns", "poll_interval"], config,
            isNumber=True, default=86400,
        ))

        self.request_delay = int(get_config_variable(
            "QNS_REQUEST_DELAY",
            ["qns", "request_delay"], config,
            isNumber=True, default=2,
        ))

        self.max_reports = int(get_config_variable(
            "QNS_MAX_REPORTS",
            ["qns", "max_reports"], config,
            isNumber=True, default=0,
        ))

        self.render_retries = int(get_config_variable(
            "QNS_RENDER_RETRIES",
            ["qns", "render_retries"], config,
            isNumber=True, default=3,
        ))

        self.render_timeout = int(get_config_variable(
            "RENDER_TIMEOUT",
            ["connector", "render_timeout"], config,
            isNumber=True, default=120,
        ))

        self.confidence = int(get_config_variable(
            "QNS_CONFIDENCE",
            ["qns", "confidence"], config,
            isNumber=True, default=50,
        ))
        self.report_type = get_config_variable(
            "QNS_REPORT_TYPE",
            ["qns", "report_type"], config,
            default="open-source-reporting",
        )
        self.tlp_name = get_config_variable(
            "QNS_TLP",
            ["qns", "tlp"], config,
            default="TLP:CLEAR",
        )
        self.author_name = get_config_variable(
            "QNS_AUTHOR_NAME",
            ["qns", "author_name"], config,
            default="QNS",
        )

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "application/json, */*",
        })

        self.author_id = None
        self.marking_id = None
        self._wp_authors = {}
        self._wp_categories = {}

    # ------------------------------------------------------------------ #
    # Cursor helpers
    # ------------------------------------------------------------------ #

    def _scope_sig(self):
        """Return the cursor scope signature.

        Input:  none.
        Process: names the listing order the positional cursor belongs to; a
            cursor saved under another order is reset by _process.
        Output: str.
        """
        return "all-date-asc"

    def _save_cursor(self, page, index, window_after=None):
        self.helper.set_state({
            "page": page,
            "index": index,
            "window_after": window_after,
            "scope_sig": self._scope_sig(),
        })

    # ------------------------------------------------------------------ #
    # Initialisation
    # ------------------------------------------------------------------ #

    def _resolve_graph_references(self):
        author = self.helper.api.identity.create(
            type="Organization",
            name=self.author_name,
            description="QNS — Queens News: local news, crime, politics, arts, and "
                        "community coverage for Queens, New York.",
        )
        self.author_id = author["id"]
        self.helper.log_info(
            f"Resolved author identity '{self.author_name}': {self.author_id}"
        )

        marking = self.helper.api.marking_definition.read(
            filters={
                "mode": "and",
                "filters": [{"key": "definition", "values": [self.tlp_name]}],
                "filterGroups": [],
            }
        )
        if not marking:
            raise RuntimeError(
                f"Could not resolve marking '{self.tlp_name}'. Refusing to create "
                f"Reports without a resolved marking UUID."
            )
        self.marking_id = marking["id"]
        self.helper.log_info(f"Resolved marking {self.tlp_name}: {self.marking_id}")

        try:
            self.helper.api.vocabulary.create(
                name=self.report_type,
                category="report_types_ov",
                description="Open-source reporting ingested from public OSINT publishers.",
            )
            self.helper.log_info(
                f"Ensured report_type vocabulary value: {self.report_type}"
            )
        except Exception as exc:
            self.helper.log_warning(
                f"Could not register report_type '{self.report_type}' ({exc}). "
                f"Add it under Settings -> Taxonomies -> Report types if missing."
            )

        self._cache_wp_authors()
        self._cache_wp_categories()

        total = self._probe_total()
        if total is None:
            self.helper.log_error(
                f"REST endpoint {self.api_url} unreachable at startup; entering poll "
                f"loop anyway and retrying next cycle."
            )
        else:
            self.helper.log_info(
                f"REST endpoint reachable: {total} posts reported by API."
            )

    def _paginate_wp_endpoint(self, endpoint):
        """Fetch all items from a paginated WP REST API endpoint."""
        items = {}
        page = 1
        while True:
            try:
                resp = self.session.get(
                    f"{self.base_url}/wp-json/wp/v2/{endpoint}",
                    params={
                        "per_page": MAX_PER_PAGE,
                        "page": page,
                        "_fields": "id,name",
                    },
                    timeout=30,
                )
                if resp.status_code == 400:
                    break
                resp.raise_for_status()
                rows = resp.json()
                if not rows:
                    break
                for row in rows:
                    items[row["id"]] = html_mod.unescape(row.get("name", ""))
                if len(rows) < MAX_PER_PAGE:
                    break
                page += 1
            except Exception as exc:
                self.helper.log_warning(
                    f"Could not cache WP {endpoint} page {page}: {exc}"
                )
                break
        self.helper.log_info(f"Cached {len(items)} WP {endpoint}.")
        return items

    def _cache_wp_authors(self):
        self._wp_authors = self._paginate_wp_endpoint("users")

    def _cache_wp_categories(self):
        self._wp_categories = self._paginate_wp_endpoint("categories")

    def _probe_total(self):
        try:
            resp = self.session.get(
                self.api_url,
                params={"per_page": 1, "orderby": "id", "order": "asc", "_fields": "id"},
                timeout=60,
            )
            resp.raise_for_status()
            return int(resp.headers.get("X-WP-Total", "0"))
        except Exception:
            return None

    # ------------------------------------------------------------------ #
    # REST enumeration
    # ------------------------------------------------------------------ #

    def _fetch_page(self, page, window_after=None):
        """Fetch one page of posts in ascending date order.

        Input:
            page: 1-based page number.
            window_after: optional after= value (site-local ISO date).
        Process: GET the posts endpoint with orderby=date&order=asc, so the
            listing order matches the after= window filter.
        Output: list of post dicts; [] past the last page (HTTP 400); None on
            network errors, other non-200 statuses or a non-list body.
        """
        params = {
            "per_page": self.per_page,
            "page": page,
            "orderby": "date",
            "order": "asc",
            "_fields": "id,date,date_gmt,modified_gmt,link,title,excerpt,author,categories",
        }
        if window_after:
            params["after"] = window_after
        try:
            resp = self.session.get(self.api_url, params=params, timeout=90)
        except Exception as exc:
            self.helper.log_error(f"Failed to fetch page {page}: {exc}")
            return None
        if resp.status_code == 400:
            return []
        if resp.status_code != 200:
            self.helper.log_error(
                f"Page {page} returned HTTP {resp.status_code}; skipping this cycle."
            )
            return None
        try:
            data = resp.json()
        except ValueError as exc:
            self.helper.log_error(f"Page {page} returned non-JSON body: {exc}")
            return None
        return data if isinstance(data, list) else None

    @staticmethod
    def _published_iso(post):
        for key in ("date_gmt", "modified_gmt"):
            raw = post.get(key)
            if not raw:
                continue
            try:
                dt = datetime.fromisoformat(raw)
            except (TypeError, ValueError):
                continue
            if dt.year >= 2000:
                return dt.replace(tzinfo=timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%S+00:00"
                )
        return None

    def _author_byline(self, post):
        author_id = post.get("author")
        if author_id and author_id in self._wp_authors:
            return self._wp_authors[author_id]
        return ""

    @staticmethod
    def _post_title(post):
        return _strip_html((post.get("title") or {}).get("rendered", ""))

    def _category_names(self, post):
        cat_ids = post.get("categories", [])
        return [self._wp_categories.get(c, str(c)) for c in cat_ids if c]

    # ------------------------------------------------------------------ #
    # PDF rendering (via centralised render service)
    # ------------------------------------------------------------------ #

    def _render_live(self, post, published):
        """Render the live article to PDF bytes via the shared pdf-renderer.

        Input:
            post: WordPress post dict.
            published: ISO-8601 published date of the post.
        Process: POST /render/url through microservices/make_pdf.py with the
            ``article`` selector, the site chrome strip list, the post title
            and an author/publisher/date byline.
        Output: PDF bytes.
            Raises RendererUnavailable or ContentUnavailable.
        """
        url = post.get("link")
        byline = {"publisher": self.author_name, "published": published[:10]}
        author = self._author_byline(post)
        if author:
            byline["author"] = author
        return render_live_pdf(
            url,
            self._post_title(post) or url,
            SOURCE_NAME,
            byline=byline,
            selectors=CONTENT_SELECTORS,
            strip=STRIP_SELECTORS,
            timeout=self.render_timeout,
        )

    def _render_with_retry(self, post, published):
        """Return PDF bytes, or None when the page has no usable article.

        Input:
            post: WordPress post dict.
            published: ISO-8601 published date of the post.
        Process: RendererUnavailable (or a non-PDF payload) is retried
            render_retries times with doubling backoff that starts at the
            request delay; ContentUnavailable is not retried.
        Output: PDF bytes; None on ContentUnavailable (a warning is logged).
            Raises RendererUnavailable after the last failed attempt.
        """
        url = post.get("link")
        delay = self.request_delay
        last_exc = RendererUnavailable("render_retries is 0")
        for attempt in range(1, self.render_retries + 1):
            try:
                pdf_bytes = self._render_live(post, published)
                if not pdf_bytes or not pdf_bytes.startswith(b"%PDF"):
                    raise RendererUnavailable("pdf-renderer returned a non-PDF payload")
                return pdf_bytes
            except ContentUnavailable as exc:
                self.helper.log_warning(f"No PDF for {url}: {exc}")
                return None
            except RendererUnavailable as exc:
                last_exc = exc
                self.helper.log_warning(
                    f"Render attempt {attempt}/{self.render_retries} failed for "
                    f"{url}: {exc}"
                )
                if attempt < self.render_retries:
                    time.sleep(delay)
                    delay *= 2
        raise last_exc

    def _fetch_html(self, url):
        """Fetch the raw HTML snapshot of an article.

        Input:  url -- article URL (redirects are followed).
        Process: one plain GET with the connector session.
        Output: response bytes, or None on any failure (a warning is logged).
        """
        try:
            resp = self.session.get(url, timeout=60)
            resp.raise_for_status()
            return resp.content or None
        except Exception as exc:
            self.helper.log_warning(f"HTML snapshot fetch failed for {url}: {exc}")
            return None

    # ------------------------------------------------------------------ #
    # Report creation
    # ------------------------------------------------------------------ #

    def _create_report(self, post, published, pdf_bytes, html_bytes):
        """Create the External Reference and Report, then attach the files.

        Input:
            post: WordPress post dict.
            published: ISO-8601 published date.
            pdf_bytes: rendered PDF, or None when the page had no usable article.
            html_bytes: raw HTML snapshot, or None/empty when unavailable.
        Process: builds the description from the excerpt, byline and section
            names; writes the Report with update=True under the URL-derived id;
            uploads the PDF and the HTML snapshot, each file marked with the
            Report's TLP marking (fileMarkings).
        Output: None.
        """
        url = post.get("link")
        name = self._post_title(post) or url
        description = _strip_html((post.get("excerpt") or {}).get("rendered", ""))

        byline = self._author_byline(post)
        if byline:
            description = f"By {byline}. {description}" if description else f"By {byline}."

        cats = self._category_names(post)
        if cats:
            cat_tag = f"[{', '.join(cats)}]"
            description = f"{description} {cat_tag}" if description else cat_tag

        report_stix_id = _report_id(url)
        slug = _slug_from_url(url)

        external_reference = self.helper.api.external_reference.create(
            source_name=self.author_name,
            url=url,
            description="Source article on qns.com",
        )

        _report_types = classify_report(
            title=name, description=description, content=description or "",
            source="QNS", source_url=url,
            default_types=[self.report_type],
        )

        report = self.helper.api.report.create(
            stix_id=report_stix_id,
            name=name,
            description=description,
            published=published,
            report_types=_report_types,
            confidence=self.confidence,
            createdBy=self.author_id,
            objectMarking=[self.marking_id],
            externalReferences=[external_reference["id"]],
            update=True,
        )

        if pdf_bytes:
            self.helper.api.stix_domain_object.add_file(
                id=report["id"],
                file_name=f"qns-{slug}.pdf",
                data=pdf_bytes,
                mime_type="application/pdf",
                fileMarkings=[self.marking_id],
            )

        if html_bytes:
            self.helper.api.stix_domain_object.add_file(
                id=report["id"],
                file_name=f"qns-raw-{slug}.html",
                data=html_bytes,
                mime_type="text/html",
                fileMarkings=[self.marking_id],
            )

        self.helper.log_info(f"Created Report for {url} ({name[:80]})")

    # ------------------------------------------------------------------ #
    # Run loop
    # ------------------------------------------------------------------ #

    def _process(self):
        """Run one enumeration cycle from the saved cursor.

        Input:  none (reads the cursor from connector state).
        Process: walks pages in ascending date order from the cursor. Each post
            is skipped (no link, no usable date, Report exists) or rendered and
            written; the cursor is saved after every post. When the render
            service stays unavailable the run stops with the cursor left on
            that post, so it is retried on the next poll. At page 100 of a
            full listing the date window slides forward.
        Output: None; the work record is closed with the outcome counts.
        """
        state = self.helper.get_state() or {}

        current_sig = self._scope_sig()
        stored_sig = state.get("scope_sig")
        if stored_sig is not None and stored_sig != current_sig:
            self.helper.log_warning(
                f"Collection scope changed; resetting cursor to page 1. "
                f"old={stored_sig!r} new={current_sig!r}."
            )
            state = {}

        cursor_page = max(1, int(state.get("page", 1)))
        cursor_index = max(0, int(state.get("index", 0)))
        window_after = state.get("window_after")

        work_id = self.helper.api.work.initiate_work(
            self.helper.connect_id, "QNS enumeration run"
        )
        self.helper.log_info(
            f"Resuming at page={cursor_page}, index={cursor_index}, "
            f"window_after={window_after or 'none'} "
            f"(per_page={self.per_page})."
        )

        processed = 0
        skipped = 0
        undated = 0
        failed = 0
        stop = False

        page_num = cursor_page
        while not stop:
            posts = self._fetch_page(page_num, window_after)
            if posts is None:
                self.helper.log_warning(
                    f"Page {page_num} fetch failed; ending cycle, cursor preserved."
                )
                break
            if not posts:
                self._save_cursor(page_num, 0, window_after)
                self.helper.log_info(f"Caught up at page {page_num}; nothing new.")
                break

            start = cursor_index if page_num == cursor_page else 0
            self.helper.log_info(
                f"Page {page_num}: {len(posts)} posts; starting at index {start}."
            )

            for idx in range(start, len(posts)):
                post = posts[idx]
                url = post.get("link")
                if not url:
                    self._save_cursor(page_num, idx + 1, window_after)
                    continue

                if self.max_reports and processed >= self.max_reports:
                    self.helper.log_info(
                        f"Reached max_reports={self.max_reports}; stopping run."
                    )
                    stop = True
                    break

                published = self._published_iso(post)
                if not published:
                    undated += 1
                    self.helper.log_warning(f"Skipping {url}: no usable date.")
                    self._save_cursor(page_num, idx + 1, window_after)
                    continue

                if self.helper.api.report.read(id=_report_id(url)) is not None:
                    skipped += 1
                    self._save_cursor(page_num, idx + 1, window_after)
                    continue

                try:
                    pdf_bytes = self._render_with_retry(post, published)
                except RendererUnavailable as exc:
                    failed += 1
                    self.helper.log_warning(
                        f"Render service unavailable for {url} ({exc}); stopping "
                        f"run, cursor left on this post for the next poll."
                    )
                    self._save_cursor(page_num, idx, window_after)
                    stop = True
                    break

                html_bytes = self._fetch_html(url)
                self._create_report(post, published, pdf_bytes, html_bytes)
                processed += 1
                self._save_cursor(page_num, idx + 1, window_after)
                time.sleep(self.request_delay)

            if stop:
                break

            if len(posts) < self.per_page:
                self._save_cursor(page_num, len(posts), window_after)
                break

            next_window = _window_start(posts[-1].get("date"))
            if page_num >= MAX_WP_PAGES and next_window:
                self.helper.log_info(
                    f"Reached WP page limit ({MAX_WP_PAGES}); shifting window "
                    f"forward to after={next_window}."
                )
                window_after = next_window
                page_num = 1
                cursor_index = 0
                self._save_cursor(page_num, 0, window_after)
                time.sleep(self.request_delay)
                continue

            page_num += 1
            cursor_index = 0
            self._save_cursor(page_num, 0, window_after)
            time.sleep(self.request_delay)

        message = (
            f"Run complete: {processed} created, {skipped} already present, "
            f"{undated} undated, {failed} failed (render)."
        )
        self.helper.api.work.to_processed(work_id, message)
        self.helper.log_info(message)

    def run(self):
        self._resolve_graph_references()
        self.helper.log_info("QNS connector started.")
        while True:
            try:
                self._process()
            except Exception as exc:
                self.helper.log_error(f"Unhandled error during run: {exc}")
            time.sleep(self.poll_interval)


if __name__ == "__main__":
    try:
        QnsConnector().run()
    except Exception as exc:
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
