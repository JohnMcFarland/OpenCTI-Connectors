import io
import os
import sys
import time
import traceback
from datetime import datetime, timezone

import feedparser
import requests
import yaml
from pycti import OpenCTIConnectorHelper, Report, get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from microservices.classify_report import classify_report
# REGIONAL-LIVEPDF-V1: pdf-renderer service client (live PDF, TLP:CLEAR file marking)
from microservices.make_pdf import (
    ContentUnavailable,
    RendererUnavailable,
    attach_pdf,
    render_live_pdf,
)

from sources import SOURCES, AgencySource
from scrapers import (
    enrich_from_page,
    make_pdf_filename,
    parse_published,
    truncate_summary,
    SCRAPER_REGISTRY,
)


class RegionalCybersecurity:

    EARLY_STOP_THRESHOLD = 5

    def __init__(self):
        config_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "config.yml"
        )
        config = {}
        if os.path.isfile(config_path):
            with open(config_path, encoding="utf-8") as f:
                config = yaml.safe_load(f) or {}

        self.helper = OpenCTIConnectorHelper(config)

        self.poll_interval = int(
            get_config_variable(
                "REGIONAL_CYBERSECURITY_POLL_INTERVAL",
                ["regional_cybersecurity", "poll_interval"],
                config,
                isNumber=True,
                default=21600,
            )
        )
        self.request_delay = float(
            get_config_variable(
                "REGIONAL_CYBERSECURITY_REQUEST_DELAY",
                ["regional_cybersecurity", "request_delay"],
                config,
                isNumber=True,
                default=2,
            )
        )
        self.confidence = int(
            get_config_variable(
                "REGIONAL_CYBERSECURITY_CONFIDENCE",
                ["regional_cybersecurity", "confidence"],
                config,
                isNumber=True,
                default=85,
            )
        )
        self.report_type = get_config_variable(
            "REGIONAL_CYBERSECURITY_REPORT_TYPE",
            ["regional_cybersecurity", "report_type"],
            config,
            default="industry-alert",
        )
        self.tlp_name = get_config_variable(
            "REGIONAL_CYBERSECURITY_TLP",
            ["regional_cybersecurity", "tlp"],
            config,
            default="TLP:CLEAR",
        )
        self.max_per_source = int(
            get_config_variable(
                "REGIONAL_CYBERSECURITY_MAX_PER_SOURCE",
                ["regional_cybersecurity", "max_per_source"],
                config,
                isNumber=True,
                default=20,
            )
        )
        self.pdf_render_timeout = int(
            get_config_variable(
                "REGIONAL_CYBERSECURITY_PDF_RENDER_TIMEOUT",
                ["regional_cybersecurity", "pdf_render_timeout"],
                config,
                isNumber=True,
                default=120,
            )
        )
        enabled_raw = get_config_variable(
            "REGIONAL_CYBERSECURITY_ENABLED_SOURCES",
            ["regional_cybersecurity", "enabled_sources"],
            config,
            default="",
        )
        if enabled_raw:
            self.enabled_keys = {
                k.strip() for k in enabled_raw.split(",") if k.strip()
            }
        else:
            self.enabled_keys = {s.key for s in SOURCES}

        self.session = requests.Session()
        self.session.headers.update(
            {"User-Agent": "OpenCTI-RegionalCybersecurity/1.0"}
        )

        self.marking_id: str | None = None
        # Marking ids of sources whose own tlp differs from the global one.
        self.source_marking_ids: dict[str, str] = {}
        self.author_ids: dict[str, str] = {}

    # ------------------------------------------------------------------
    # Graph reference setup
    # ------------------------------------------------------------------

    def _read_marking_id(self, tlp_name: str) -> str:
        """
        Input:   tlp_name -- marking definition name, e.g. "TLP:CLEAR".
        Process: reads the marking definition by name.
        Output:  its internal id; raises RuntimeError when it does not exist.
        """
        marking = self.helper.api.marking_definition.read(
            filters={
                "mode": "and",
                "filters": [{"key": "definition", "values": [tlp_name]}],
                "filterGroups": [],
            }
        )
        if not marking:
            raise RuntimeError(f"Marking '{tlp_name}' not found on platform")
        return marking["id"]

    def _resolve_graph_references(self):
        """
        Input:   none.
        Process: resolves the global marking, the marking of every enabled
                 source that sets its own tlp, registers the report type and
                 creates or reuses each enabled source's author Organization.
        Output:  None; fills marking_id, source_marking_ids and author_ids.
                 Raises RuntimeError when a marking does not exist.
        """
        self.marking_id = self._read_marking_id(self.tlp_name)
        for source in SOURCES:
            if source.key in self.enabled_keys and source.tlp and source.tlp != self.tlp_name:
                self.source_marking_ids[source.key] = self._read_marking_id(source.tlp)

        try:
            self.helper.api.vocabulary.create(
                name=self.report_type, category="report_types_ov"
            )
        except Exception as exc:
            self.helper.log_warning(
                f"Could not register report_type '{self.report_type}' ({exc})."
            )

        for source in SOURCES:
            if source.key not in self.enabled_keys:
                continue
            identity = self.helper.api.identity.create(
                type="Organization",
                name=source.name,
                description=f"Regional cybersecurity agency — {source.country}",
            )
            self.author_ids[source.key] = identity["id"]

    # ------------------------------------------------------------------
    # Deduplication
    # ------------------------------------------------------------------

    def _already_ingested(self, url: str) -> bool:
        """
        Input:   url -- the advisory URL.
        Process: lists the External References with this URL, then checks
                 that a Report carries one of them. A reference with no Report
                 (left by a failed Report write, or attached only to another
                 kind of object) does not count, so the advisory is retried.
        Output:  True when a Report with this URL as External Reference exists,
                 or when the Report lookup itself fails (the reference alone
                 then counts, so a platform error cannot create duplicates).
        """
        refs = self.helper.api.external_reference.list(
            filters={
                "mode": "and",
                "filters": [{"key": "url", "values": [url]}],
                "filterGroups": [],
            }
        )
        ref_ids = [r["id"] for r in (refs or []) if r.get("id")]
        if not ref_ids:
            return False
        try:
            report = self.helper.api.report.read(
                filters={
                    "mode": "and",
                    "filters": [{"key": "externalReferences", "values": ref_ids}],
                    "filterGroups": [],
                }
            )
        except Exception as exc:
            self.helper.log_warning(
                f"Report lookup for {url} failed ({exc}); treated as ingested"
            )
            return True
        return report is not None

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    def _get(self, url: str, timeout: int = 30) -> requests.Response | None:
        try:
            resp = self.session.get(url, timeout=timeout)
            resp.raise_for_status()
            return resp
        except Exception as e:
            self.helper.log_error(f"HTTP GET failed: {url} — {e}")
            return None

    # ------------------------------------------------------------------
    # Feed fetching
    # ------------------------------------------------------------------

    def _fetch_feed(self, feed_url: str) -> list:
        resp = self._get(feed_url)
        if not resp:
            return []
        parsed = feedparser.parse(resp.content)
        return parsed.entries

    # ------------------------------------------------------------------
    # Browser & PDF acquisition
    # ------------------------------------------------------------------

    def _render_live(self, source: AgencySource, url: str, title: str,
                     published: datetime) -> bytes | None:
        """Render the live advisory via the pdf-renderer service (REGIONAL-LIVEPDF-V1).

        Title is the feed/listing title; the byline carries the agency name and
        publication date. Extraction is the service's generic (readability) mode.

        Input: source, url, title, published.
        Process: POSTs to the renderer with REGIONAL_CYBERSECURITY_PDF_RENDER_TIMEOUT
            as the render timeout.
        Output / Returns:
            bytes: PDF, or None when the service reports no usable content
            (ContentUnavailable): the Report is then created without a PDF.
        Raises:
            RendererUnavailable: service unreachable/failed. Raised BEFORE any
            graph write, so the advisory is retried next poll.
        """
        byline = {"publisher": source.name, "published": published.strftime("%Y-%m-%d")}
        try:
            return render_live_pdf(url, title or url, connector="Regional Cybersecurity",
                                   byline=byline, timeout=self.pdf_render_timeout)
        except ContentUnavailable as exc:
            self.helper.log_warning(f"[{source.key}] No usable live content for {url}: {exc}; Report kept without PDF")
            return None

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _hit_limit(self, ingested: int) -> bool:
        return self.max_per_source > 0 and ingested >= self.max_per_source

    # ------------------------------------------------------------------
    # Shared report ingestion
    # ------------------------------------------------------------------

    def _ingest_report(
        self,
        source: AgencySource,
        url: str,
        title: str,
        published: datetime,
        summary: str,
        pdf_bytes: bytes | None = None,
        pdf_url: str | None = None,
    ) -> dict:
        """Render, then create the Report and attach its live PDF (REGIONAL-LIVEPDF-V1).

        The live PDF is rendered BEFORE any graph write: if the renderer is
        unavailable the RendererUnavailable propagates, nothing is created, and
        the advisory is retried next poll. pdf_bytes/pdf_url are accepted for
        call-site compatibility; a CERT's native PDF no longer replaces the
        rendered one and is not attached.

        Input:   source, url, title, published (UTC datetime), summary.
        Process: renders the PDF, creates the External Reference, then the
                 Report with an explicit id from Report.generate_id(title,
                 published) -- the same name-and-date id the platform derives,
                 so existing Reports keep their ids and a retried write
                 updates the same Report. The marking is the source's own tlp
                 when it sets one, else the global one.
        Output:  the Report dict returned by the platform.
        """
        live_pdf = self._render_live(source, url, title, published)
        marking_id = self.source_marking_ids.get(source.key, self.marking_id)
        published = published.astimezone(timezone.utc)
        report_stix_id = Report.generate_id(
            title, published.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        )

        ext_ref = self.helper.api.external_reference.create(
            source_name=source.name,
            url=url,
            description=f"Advisory published by {source.name}",
        )

        report_type = source.report_type or self.report_type
        confidence = source.confidence or self.confidence

        _report_types = classify_report(
            title=title, description=summary, content=summary or "",
            source="Regional Cybersecurity", source_url=url,
            default_types=[report_type],
        )

        report = self.helper.api.report.create(
            stix_id=report_stix_id,
            name=title,
            description=summary,
            published=published.strftime("%Y-%m-%dT%H:%M:%SZ"),
            report_types=_report_types,
            confidence=confidence,
            createdBy=self.author_ids[source.key],
            objectMarking=[marking_id],
            externalReferences=[ext_ref["id"]],
            update=True,
        )

        if live_pdf:
            base = make_pdf_filename(url)
            file_name = (base[:-4] if base.endswith(".pdf") else base) + "-live.pdf"
            attach_pdf(self.helper, report["id"], file_name, live_pdf, marking_id)
        else:
            self.helper.log_info(f"[{source.key}] Report created without PDF: {url}")

        return report

    # ------------------------------------------------------------------
    # Source processing - feed-based
    # ------------------------------------------------------------------

    def _process_feed_source(
        self, source: AgencySource, seen: set[str]
    ) -> tuple[int, int, int]:
        """
        Input:   source -- a feed-based source; seen -- URLs handled this run.
        Process: for each feed entry not yet ingested, up to max_per_source:
                 skips it when the entry carries no date, else ingests it.
        Output:  (ingested, skipped, errors).
        """
        ingested = 0
        skipped = 0
        errors = 0

        for feed in source.feeds:
            if self._hit_limit(ingested):
                break

            entries = self._fetch_feed(feed.url)
            self.helper.log_info(
                f"[{source.key}] {feed.label}: {len(entries)} entries"
            )

            for entry in entries:
                if not getattr(entry, "link", None):
                    continue

                if entry.link in seen or self._already_ingested(entry.link):
                    skipped += 1
                    continue

                if self._hit_limit(ingested):
                    self.helper.log_info(
                        f"[{source.key}] Hit max_per_source ({self.max_per_source})"
                    )
                    break

                try:
                    title = entry.get("title", "Untitled Advisory")
                    published = parse_published(entry)
                    if published is None:
                        skipped += 1
                        self.helper.log_warning(
                            f"[{source.key}] No date in the feed entry, skipped: {entry.link}"
                        )
                        continue
                    summary = truncate_summary(entry.get("summary", "") or "")

                    self._ingest_report(source, entry.link, title, published, summary)
                    seen.add(entry.link)
                    ingested += 1
                    self.helper.log_info(f"[{source.key}] Ingested: {title}")
                    time.sleep(self.request_delay)
                except Exception as e:
                    errors += 1
                    self.helper.log_error(
                        f"[{source.key}] Failed: {entry.link} — {e}"
                    )

        return ingested, skipped, errors

    # ------------------------------------------------------------------
    # Source processing — scraper-based (with early-stop dedup)
    # ------------------------------------------------------------------

    def _process_scraper_source(
        self, source: AgencySource, seen: set[str]
    ) -> tuple[int, int, int]:
        """
        Input:   source -- a scraper-based source; seen -- URLs handled this run.
        Process: for each listed item not yet ingested (early stop after
                 EARLY_STOP_THRESHOLD known items in a row), up to
                 max_per_source: fetches the page for metadata, skips the
                 item when neither the listing nor the page gives a date,
                 else ingests it.
        Output:  (ingested, skipped, errors).
        """
        scraper_fn = SCRAPER_REGISTRY.get(source.scraper)
        if not scraper_fn:
            self.helper.log_error(
                f"[{source.key}] Unknown scraper: {source.scraper}"
            )
            return 0, 0, 1

        entries = scraper_fn(self._get, self.request_delay, self.helper.log_info)

        ingested = 0
        skipped = 0
        errors = 0
        consecutive_skips = 0

        for entry in entries:
            if not entry.url:
                continue

            if entry.url in seen or self._already_ingested(entry.url):
                skipped += 1
                consecutive_skips += 1
                if consecutive_skips >= self.EARLY_STOP_THRESHOLD:
                    self.helper.log_info(
                        f"[{source.key}] Early stop: {self.EARLY_STOP_THRESHOLD} "
                        f"consecutive already-ingested"
                    )
                    break
                continue

            consecutive_skips = 0

            if self._hit_limit(ingested):
                self.helper.log_info(
                    f"[{source.key}] Hit max_per_source ({self.max_per_source})"
                )
                break

            try:
                time.sleep(self.request_delay)
                resp = self._get(entry.url)
                html = resp.text if resp else None

                pdf_url = None
                if html:
                    pdf_url = enrich_from_page(entry, html)

                published = entry.published
                if published is None:
                    skipped += 1
                    self.helper.log_warning(
                        f"[{source.key}] No date on the listing or the page, skipped: {entry.url}"
                    )
                    continue
                if published.tzinfo is None:
                    published = published.replace(tzinfo=timezone.utc)
                title = entry.title or "Untitled Advisory"
                summary = truncate_summary(entry.summary or "")

                self._ingest_report(
                    source,
                    entry.url,
                    title,
                    published,
                    summary,
                    pdf_url=pdf_url,
                )
                seen.add(entry.url)
                ingested += 1
                self.helper.log_info(f"[{source.key}] Ingested: {title}")
            except Exception as e:
                errors += 1
                self.helper.log_error(
                    f"[{source.key}] Failed: {entry.url} — {e}"
                )

        return ingested, skipped, errors

    # ------------------------------------------------------------------
    # Source processing — dispatch
    # ------------------------------------------------------------------

    def _process_source(
        self, source: AgencySource, seen: set[str]
    ) -> tuple[int, int, int]:
        if source.scraper:
            return self._process_scraper_source(source, seen)
        return self._process_feed_source(source, seen)

    # ------------------------------------------------------------------
    # Main run cycle
    # ------------------------------------------------------------------

    def _process(self):
        """One pass over all enabled sources (REGIONAL-LIVEPDF-V1: no browser here)."""
        work_id = self.helper.api.work.initiate_work(
            self.helper.connect_id, "Regional Cybersecurity run"
        )

        total_ingested = 0
        total_skipped = 0
        total_errors = 0
        seen: set[str] = set()
        _rcs_results = {}  # REGIONAL-STATE-SUMMARY-V1

        for source in SOURCES:
            if source.key not in self.enabled_keys:
                continue
            self.helper.log_info(
                f"Processing {source.name} ({source.country})"
            )
            ingested, skipped, errors = self._process_source(source, seen)
            _rcs_results[source.key] = (ingested, skipped, errors)  # REGIONAL-STATE-SUMMARY-V1
            total_ingested += ingested
            total_skipped += skipped
            total_errors += errors
            self.helper.log_info(
                f"[{source.key}] Done: {ingested} new, {skipped} existing, "
                f"{errors} errors"
            )

        msg = (
            f"Complete: {total_ingested} ingested, "
            f"{total_skipped} already present, {total_errors} errors"
        )
        self.helper.api.work.to_processed(work_id, msg)
        self.helper.log_info(msg)
        self._publish_state(_rcs_results)  # REGIONAL-STATE-SUMMARY-V1

    def _publish_state(self, results):
        """Publish per-source health to the connector's OpenCTI state.

        REGIONAL-STATE-SUMMARY-V1. One write per run; read by external
        dashboards through the platform connectors query. Failure is a warning.
        """
        from urllib.parse import urlparse
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
        try:
            prev = (self.helper.get_state() or {}).get("regional_status", {}).get("sources", {})
        except Exception:
            prev = {}
        sources = {}
        for source in SOURCES:
            enabled = source.key in self.enabled_keys
            e = {"name": source.name, "country": source.country, "enabled": enabled}
            if source.feeds:
                host = urlparse(source.feeds[0].url).hostname
                if host:
                    e["host"] = host
            last_report = (prev.get(source.key) or {}).get("last_report")
            if source.key in results:
                ingested, skipped, errors = results[source.key]
                e.update({"state": "ok" if not errors else "errors", "last_run": now,
                          "ingested": ingested, "skipped": skipped, "errors": errors})
                if ingested:
                    last_report = now
            else:
                e["state"] = "disabled" if not enabled else "not-run"
            if last_report:
                e["last_report"] = last_report
            sources[source.key] = e
        try:
            self.helper.set_state({"regional_status": {"updated": now, "sources": sources}})
        except Exception as exc:
            self.helper.log_warning(f"Could not publish status summary: {exc}")

    def run(self):
        self._resolve_graph_references()
        self.helper.log_info(
            f"Started with {len(self.enabled_keys)} sources enabled: "
            f"{', '.join(sorted(self.enabled_keys))}"
        )
        while True:
            try:
                self._process()
            except Exception:
                self.helper.log_error(traceback.format_exc())
            time.sleep(self.poll_interval)


if __name__ == "__main__":
    RegionalCybersecurity().run()
