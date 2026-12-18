"""
TLPBLACK OpenCTI connector.

Purpose
-------
External-import connector that ingests cybersecurity research articles from the
TLPBLACK blog (https://tlpblack.net/blog) and creates one OpenCTI Report
container per article, with the source page attached as a full-fidelity PDF
plus a raw HTML snapshot.

Collection model
----------------
The TLPBLACK blog is a Next.js site that publishes an RSS feed at /rss.xml
containing all posts (~9 as of September 2026). The feed provides title,
description, and publication date for each item.

Enumeration reads the full RSS feed on each poll cycle. Because the corpus is
small and the feed is newest-first (no stable ascending cursor), the connector
uses graph-dedup re-walk: it checks the OpenCTI graph for each article's
deterministic STIX id before rendering, skipping items already ingested.

PDF rendering is delegated to the shared pdf-renderer service through the
client in microservices/make_pdf.py (render_live_pdf -> POST
$PDF_RENDERER_URL/render/url, default http://pdf-renderer:8000). The service
loads the live page, extracts the ``article`` container and returns the PDF
bytes. The raw HTML snapshot is fetched separately with one plain GET of the
post URL.

Failure policy:
- RendererUnavailable (service down, busy, timed out, 5xx): retried
  render_retries times with backoff; if it persists the run stops and the
  remaining posts wait for the next run (nothing is written for them).
- ContentUnavailable (page reached but no usable article, or URL blocked):
  the Report is created without a PDF and a warning is logged.

Scope gates (checked before anything is rendered):
- the post link must be on the base_url host (or its www. form);
- the post must carry a parseable pubDate within the shared freshness window
  (CONNECTOR_MAX_AGE_DAYS, microservices/freshness.py). Undated posts are
  skipped, never stamped with the import time.

Deduplication and crash-safety
------------------------------
Dedup keys on a deterministic Report STIX id derived from the article URL
(uuid5 over the URL). Before rendering, the connector checks report.read(id)
and skips if the Report already exists. Since there is no cursor to save,
crashes simply restart the re-walk from the top of the feed on the next cycle.

Design philosophy
-----------------
Container-only. Creates Report containers and nothing else: no Domain Objects,
no Observables, no Relationships, no Labels.

Key decisions
-------------
- Container type: Report (external intelligence).
- TLP: CLEAR (free, publicly published source).
- Author: "TLPBLACK" Organization identity.
- report_type: "open-source-reporting" (custom open-vocabulary value).
- Confidence: 50 (Medium band).
- PDF renderer: shared pdf-renderer service (microservices/make_pdf.py).
- Files: the PDF and the HTML snapshot carry the Report's TLP marking.
- No WAF gating: plain HTTP requests work for RSS; the render service handles
  page rendering.

Targets pycti==6.9.13 and the classic OpenCTIConnectorHelper stack.
"""

import os
import sys
import time
import uuid
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse
from xml.etree import ElementTree

import requests
import yaml
from pycti import OpenCTIConnectorHelper, get_config_variable

# The shared microservices/ package is volume-mounted read-only at
# /microservices, the parent of /app. Required: the renderer client and the
# freshness gate live there.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.classify_report import classify_report  # noqa: E402
from microservices.freshness import is_fresh  # noqa: E402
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

SOURCE_NAME = "TLPBLACK"

CONTENT_SELECTORS = ["article"]

STRIP_SELECTORS = []


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

def _report_id(link):
    """Return a deterministic STIX Report id derived from the article URL."""
    return "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, link))


def _slug_from_url(url):
    """Return the last path segment of a URL, or 'report' for root URLs."""
    path = urlparse(url).path.strip("/")
    return path.rsplit("/", 1)[-1] if path else "report"


def _allowed_hosts(base_url):
    """Return the set of hosts a feed link may point to.

    Input:  base_url -- the configured site root (for example https://tlpblack.net).
    Process: takes the host of base_url and adds its www. / bare counterpart.
    Output: set of lower-case host names.
    """
    host = (urlparse(base_url).hostname or "").lower()
    if not host:
        return set()
    bare = host[4:] if host.startswith("www.") else host
    return {bare, "www." + bare}


def _host_allowed(url, allowed):
    """Return True when url is http(s) and its host is in allowed.

    Input:  url -- post link from the feed; allowed -- set from _allowed_hosts.
    Process: parses the URL and checks the scheme and the lower-case host.
    Output: bool.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False
    return (parsed.hostname or "").lower() in allowed


def _parse_rfc2822(date_str):
    """Parse an RFC 2822 date string and return an ISO-8601 UTC string."""
    if not date_str:
        return None
    try:
        dt = parsedate_to_datetime(date_str)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Connector
# --------------------------------------------------------------------------- #

class TlpBlackConnector:
    """External-import connector that mirrors TLPBLACK blog posts into Reports."""

    def __init__(self):
        """Load configuration and initialise the HTTP session."""
        config_file_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "config.yml"
        )
        config = {}
        if os.path.isfile(config_file_path):
            with open(config_file_path, encoding="utf-8") as fh:
                config = yaml.safe_load(fh) or {}

        self.helper = OpenCTIConnectorHelper(config)

        self.base_url = get_config_variable(
            "TLP_BLACK_BASE_URL",
            ["tlp_black", "base_url"],
            config,
            default="https://tlpblack.net",
        ).rstrip("/")

        self.rss_url = f"{self.base_url}/rss.xml"

        self.poll_interval = int(get_config_variable(
            "TLP_BLACK_POLL_INTERVAL",
            ["tlp_black", "poll_interval"],
            config,
            isNumber=True,
            default=86400,
        ))

        self.request_delay = int(get_config_variable(
            "TLP_BLACK_REQUEST_DELAY",
            ["tlp_black", "request_delay"],
            config,
            isNumber=True,
            default=3,
        ))

        self.max_reports = int(get_config_variable(
            "TLP_BLACK_MAX_REPORTS",
            ["tlp_black", "max_reports"],
            config,
            isNumber=True,
            default=0,
        ))

        self.render_retries = int(get_config_variable(
            "TLP_BLACK_RENDER_RETRIES",
            ["tlp_black", "render_retries"],
            config,
            isNumber=True,
            default=3,
        ))

        self.render_timeout = int(get_config_variable(
            "RENDER_TIMEOUT",
            ["connector", "render_timeout"],
            config,
            isNumber=True,
            default=120,
        ))

        self.confidence = int(get_config_variable(
            "TLP_BLACK_CONFIDENCE",
            ["tlp_black", "confidence"],
            config,
            isNumber=True,
            default=50,
        ))
        self.report_type = get_config_variable(
            "TLP_BLACK_REPORT_TYPE",
            ["tlp_black", "report_type"],
            config,
            default="open-source-reporting",
        )
        self.tlp_name = get_config_variable(
            "TLP_BLACK_TLP",
            ["tlp_black", "tlp"],
            config,
            default="TLP:CLEAR",
        )
        self.author_name = get_config_variable(
            "TLP_BLACK_AUTHOR_NAME",
            ["tlp_black", "author_name"],
            config,
            default="TLPBLACK",
        )

        self.allowed_hosts = _allowed_hosts(self.base_url)

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA})

        self.author_id = None
        self.marking_id = None

    # ------------------------------------------------------------------ #
    # Initialisation
    # ------------------------------------------------------------------ #

    def _resolve_graph_references(self):
        """Create or look up the author identity, marking, and vocabulary."""
        author = self.helper.api.identity.create(
            type="Organization",
            name=self.author_name,
            description="TLPBLACK — cyber threat intelligence services, data feeds, "
                        "training, tools, and cybersecurity research.",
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

    # ------------------------------------------------------------------ #
    # RSS enumeration
    # ------------------------------------------------------------------ #

    def _fetch_rss(self):
        """Fetch and parse the RSS feed, returning a list of item dicts."""
        try:
            resp = self.session.get(self.rss_url, timeout=60)
            resp.raise_for_status()
        except Exception as exc:
            self.helper.log_error(f"Failed to fetch RSS feed: {exc}")
            return None

        try:
            root = ElementTree.fromstring(resp.content)
        except ElementTree.ParseError as exc:
            self.helper.log_error(f"Failed to parse RSS XML: {exc}")
            return None

        items = []
        for item_el in root.iter("item"):
            link = (item_el.findtext("link") or "").strip()
            if not link:
                continue

            items.append({
                "title": (item_el.findtext("title") or "").strip(),
                "link": link,
                "description": (item_el.findtext("description") or "").strip(),
                "pub_date": (item_el.findtext("pubDate") or "").strip(),
            })

        return items

    # ------------------------------------------------------------------ #
    # PDF rendering (via centralised render service)
    # ------------------------------------------------------------------ #

    def _render_live(self, item, published):
        """Render the live post to PDF bytes via the shared pdf-renderer.

        Input:
            item: feed item dict (title, link).
            published: ISO-8601 published date of the post.
        Process: POST /render/url through microservices/make_pdf.py with the
            ``article`` selector, the feed title and a publisher/date byline.
        Output: PDF bytes.
            Raises RendererUnavailable or ContentUnavailable.
        """
        return render_live_pdf(
            item["link"],
            item["title"] or item["link"],
            SOURCE_NAME,
            byline={"publisher": self.author_name, "published": published[:10]},
            selectors=CONTENT_SELECTORS,
            strip=STRIP_SELECTORS,
            timeout=self.render_timeout,
        )

    def _render_with_retry(self, item, published):
        """Return PDF bytes, or None when the page has no usable article.

        Input:
            item: feed item dict.
            published: ISO-8601 published date of the post.
        Process: RendererUnavailable (or a non-PDF payload) is retried
            render_retries times with doubling backoff that starts at the
            request delay; ContentUnavailable is not retried.
        Output: PDF bytes; None on ContentUnavailable (a warning is logged).
            Raises RendererUnavailable after the last failed attempt.
        """
        url = item["link"]
        delay = self.request_delay
        last_exc = RendererUnavailable("render_retries is 0")
        for attempt in range(1, self.render_retries + 1):
            try:
                pdf_bytes = self._render_live(item, published)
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
        """Fetch the raw HTML snapshot of a post.

        Input:  url -- post URL.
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

    def _create_report(self, item, published, pdf_bytes, html_bytes):
        """Create the External Reference and Report, then attach the files.

        Input:
            item: feed item dict.
            published: ISO-8601 published date.
            pdf_bytes: rendered PDF, or None when the page had no usable article.
            html_bytes: raw HTML snapshot, or None/empty when unavailable.
        Process: writes the Report with update=True under the URL-derived id,
            then uploads the PDF and the HTML snapshot, each file marked with
            the Report's TLP marking (fileMarkings).
        Output: None.
        """
        url = item["link"]
        name = item["title"] or url
        description = item["description"]
        stix_id = _report_id(url)
        slug = _slug_from_url(url)

        external_reference = self.helper.api.external_reference.create(
            source_name=self.author_name,
            url=url,
            description="Source article on the TLPBLACK blog",
        )

        _report_types = classify_report(
            title=name, description=description, content=description or "",
            source="TLP Black", source_url=url,
            default_types=[self.report_type],
        )

        report = self.helper.api.report.create(
            stix_id=stix_id,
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
                file_name=f"tlpblack-{slug}.pdf",
                data=pdf_bytes,
                mime_type="application/pdf",
                fileMarkings=[self.marking_id],
            )

        if html_bytes:
            self.helper.api.stix_domain_object.add_file(
                id=report["id"],
                file_name=f"tlpblack-raw-{slug}.html",
                data=html_bytes,
                mime_type="text/html",
                fileMarkings=[self.marking_id],
            )

        self.helper.log_info(f"Created Report for {url} ({name[:80]})")

    # ------------------------------------------------------------------ #
    # Per-item ingestion
    # ------------------------------------------------------------------ #

    def _ingest_item(self, item):
        """Ingest one RSS item.

        Input:  item -- feed item dict (title, link, description, pub_date).
        Process: rejects links off the site host, then undated or stale posts
            (shared freshness gate); skips posts whose Report exists; renders
            the PDF, fetches the HTML snapshot and writes the Report.
        Output: 'created', 'skipped', 'out_of_scope', or 'failed' (renderer
            unavailable after all retries; nothing written, retried next run).
        """
        url = item["link"]

        if not _host_allowed(url, self.allowed_hosts):
            self.helper.log_warning(
                f"Skipping {url}: host not in {sorted(self.allowed_hosts)}."
            )
            return "out_of_scope"

        published = _parse_rfc2822(item["pub_date"])
        fresh, reason = is_fresh(published)
        if not fresh:
            self.helper.log_info(f"Skipping {url}: {reason}.")
            return "out_of_scope"

        if self.helper.api.report.read(id=_report_id(url)) is not None:
            return "skipped"

        try:
            pdf_bytes = self._render_with_retry(item, published)
        except RendererUnavailable as exc:
            self.helper.log_warning(
                f"Render service unavailable for {url} ({exc}); retrying next run."
            )
            return "failed"

        html_bytes = self._fetch_html(url)
        self._create_report(item, published, pdf_bytes, html_bytes)
        return "created"

    # ------------------------------------------------------------------ #
    # Run loop
    # ------------------------------------------------------------------ #

    def _process(self):
        """Run one full enumeration cycle over the RSS feed.

        Input:  none (uses connector configuration).
        Process: fetches the feed and ingests each item until the per-run cap;
            stops at the first 'failed' item, because the render service is
            down and the remaining posts would fail the same way.
        Output: None; the work record is closed with the outcome counts.
        """
        work_id = self.helper.api.work.initiate_work(
            self.helper.connect_id, "TLPBLACK blog enumeration run"
        )

        items = self._fetch_rss()
        if items is None:
            self.helper.api.work.to_processed(
                work_id, "RSS fetch failed; will retry next cycle.", in_error=True
            )
            return

        self.helper.log_info(f"RSS feed returned {len(items)} items.")

        processed = 0
        skipped = 0
        out_of_scope = 0
        failed = 0

        for item in items:
            if self.max_reports and processed >= self.max_reports:
                self.helper.log_info(
                    f"Reached max_reports={self.max_reports}; stopping run."
                )
                break

            outcome = self._ingest_item(item)

            if outcome == "created":
                processed += 1
                time.sleep(self.request_delay)
            elif outcome == "skipped":
                skipped += 1
            elif outcome == "out_of_scope":
                out_of_scope += 1
            elif outcome == "failed":
                failed += 1
                self.helper.log_warning(
                    "Render service unavailable; remaining posts wait for the next run."
                )
                break

        message = (
            f"Run complete: {processed} created, {skipped} already present, "
            f"{out_of_scope} out of scope, {failed} failed (render)."
        )
        self.helper.api.work.to_processed(work_id, message)
        self.helper.log_info(message)

    def run(self):
        """Resolve graph references once, then poll forever."""
        self._resolve_graph_references()
        self.helper.log_info("TLPBLACK connector started.")
        while True:
            try:
                self._process()
            except Exception as exc:
                self.helper.log_error(f"Unhandled error during run: {exc}")
            time.sleep(self.poll_interval)


if __name__ == "__main__":
    try:
        TlpBlackConnector().run()
    except Exception as exc:
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
