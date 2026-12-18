"""Shared base for Report connectors (the connector kit).

A connector built on this base supplies only its source-specific parts:

    class MyConnector(ReportConnector):
        NAME = "Publisher Name"              # connector label and classify source
        AUTHOR_DESCRIPTION = "..."           # text for the author Organization
        FILE_PREFIX = "publisher"            # PDF file name prefix
        RENDER_MODE = "html"                 # "html" (render_html_pdf) or "url" (render_live_pdf)

        def setup(self, config): ...         # read source settings (optional)
        def fetch_items(self): ...           # list of raw items, or None when the fetch failed
        def item_url(self, item): ...        # canonical article URL (the Report id is made from it)
        def item_published(self, item): ...  # ISO 8601 date string, or None
        def build_article(self, item): ...   # Article (below)

Everything else is shared, so every connector behaves the same way:
- settings with the same names in every connector (see SETTINGS below);
- the author Organization, the TLP marking (fail-closed), the vocabulary entry;
- the freshness gate (microservices/freshness.py, report.max_age_days;
  0 or invalid = 7 days) and the cap;
- the deterministic Report id: uuid5(NAMESPACE_URL, article URL), checked
  before anything is rendered; Reports are created with update=False;
- the PDF from the shared pdf-renderer, attached with its own TLP marking;
- a renderer outage stops the run, a refusal (403/413/422) skips the item
  and is remembered (in memory and in a file next to the classify queue),
  so it is not rendered again on every poll;
- a Report that exists without a PDF (an upload that failed after the
  Report was written) gets its PDF on the next run;
- the report type from the shared background classify queue
  (microservices/classify_queue.py); on the first run after a start, items
  already present with the default type are queued once;
- the run loop, the run summary, the dry run and main().

ASCII only. Targets pycti 6.9.x.
"""

import html
import json
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import yaml
from pycti import OpenCTIConnectorHelper, get_config_variable

from microservices.classify_queue import ClassifyQueue, ClassifyWorker, can_update
from microservices.freshness import is_fresh, parse_max_age_days
from microservices.make_pdf import (
    ContentUnavailable,
    RendererUnavailable,
    attach_pdf,
    render_html_pdf,
    render_live_pdf,
)

MIN_BODY_CHARS = 200            # below this, the PDF uses the summary fallback
MAX_DESCRIPTION_CHARS = 2000    # Report description limit
SHORT_NOTE = "Article body not available from source."
REFUSAL_KEEP_DAYS = 30          # a remembered renderer refusal is retried after this
REFUSALS_FILE = "render-refusals.json"
# Lean read for the dedup check: the type (for the requeue) and the file names.
EXISTING_ATTRIBUTES = "id standard_id report_types importFiles { edges { node { id name } } }"


def report_id(url):
    """
    Input:  canonical article URL.
    Process: uuid5 over the URL.
    Output: deterministic Report STIX id (same URL, same id).
    """
    return "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, url))


def as_bool(value):
    """
    Input:  a config value (str, bool or None).
    Process: true for 1/true/yes/on (any case).
    Output: bool.
    """
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def pdf_body(content_html, text, summary):
    """
    Input:  article HTML, its plain text, and the summary text.
    Process: keep the article HTML when it holds at least MIN_BODY_CHARS of
             text; otherwise build a short body from the summary with a note.
    Output: (html, short) where short is True for the summary fallback.
    """
    if len(text or "") >= MIN_BODY_CHARS:
        return content_html, False
    body = (f"<p>{html.escape(summary or '')}</p>"
            f"<p><em>{SHORT_NOTE}</em></p>")
    return body, True


def skip_bucket(reason):
    """
    Input:  a skip reason string (from skip_reason).
    Process: sort it by kind: the freshness gate ("undated", "stale ..."),
             a publisher promotion or sponsored post, a page or lookup
             error ("unavailable", "failed", "error"), or any other filter.
    Output: "stale", "promotion", "error" or "filtered".
    """
    text = str(reason or "").strip().lower()
    if text == "undated" or text.startswith("stale"):
        return "stale"
    if "promotion" in text or "sponsored" in text:
        return "promotion"
    if any(word in text for word in ("unavailable", "failed", "error")):
        return "error"
    return "filtered"


def has_pdf(report):
    """
    Input:  a Report dict from report.read (with importFiles).
    Process: look for an attached file whose name ends in .pdf. A dict
             without an importFiles key (a read that did not ask for files)
             tells nothing about files and counts as holding one, so it is
             never re-rendered.
    Output: True when the Report holds a PDF.
    """
    if "importFiles" not in report:
        return True
    for entry in report.get("importFiles") or []:
        if str((entry or {}).get("name") or "").lower().endswith(".pdf"):
            return True
    return False


def load_config(main_file):
    """
    Input:  path of the connector's main.py.
    Process: YAML load of config.yml next to it.
    Output: dict (empty when there is no file).
    """
    path = os.path.join(os.path.dirname(os.path.abspath(main_file)), "config.yml")
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    return {}


class Article(dict):
    """
    One article ready to write. Keys:
        url          canonical article URL (required)
        title        verbatim source title (required)
        published    ISO 8601 date string (required; the gate already passed)
        summary      plain-text description ("" allowed)
        html         article HTML for RENDER_MODE "html" ("" allowed)
        text         plain text of the article (for the classifier and the
                     short-body test)
        byline       optional {"author", "publisher", "published"} overrides
        selectors    RENDER_MODE "url": "generic" or a site CSS list
        strip        RENDER_MODE "url": extra CSS selectors to remove
        headers      RENDER_MODE "url": request headers for the page load
        extra_refs   optional list of (source_name, url, description) for more
                     External References (the article URL is always the first)
    """


class ReportConnector:
    """
    Input:  subclass attributes and hooks (see the module docstring).
    Process: shared settings, startup, per-item pipeline, run loop.
    Output: a connector; run() polls forever, dry_run() prints and writes nothing.
    """

    NAME = ""
    AUTHOR_DESCRIPTION = ""
    FILE_PREFIX = "report"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article"
    MAIN_FILE = __file__            # subclasses set MAIN_FILE = __file__ for config.yml

    def __init__(self, dry_run=False):
        """
        Input:  dry_run (True: no OpenCTI helper is built and nothing is written).
        Process: load config.yml, build the helper, read the shared settings,
                 then call setup(config) for the source settings.
        Output: a configured connector.
        """
        config = load_config(self.MAIN_FILE)
        self.is_dry_run = dry_run
        self.helper = None if dry_run else OpenCTIConnectorHelper(config)

        self.poll_interval = get_config_variable(
            "CONNECTOR_POLL_INTERVAL", ["report", "poll_interval"], config,
            isNumber=True, default=3600)
        self.request_delay = get_config_variable(
            "CONNECTOR_REQUEST_DELAY", ["report", "request_delay"], config,
            isNumber=True, default=2)
        self.max_reports = get_config_variable(
            "CONNECTOR_MAX_REPORTS", ["report", "max_reports"], config,
            isNumber=True, default=0)
        self.render_timeout = get_config_variable(
            "PDF_RENDER_TIMEOUT", ["report", "render_timeout"], config,
            isNumber=True, default=120)
        self.confidence = get_config_variable(
            "REPORT_CONFIDENCE", ["report", "confidence"], config,
            isNumber=True, default=50)
        self.report_type = get_config_variable(
            "REPORT_TYPE_DEFAULT", ["report", "type_default"], config,
            default="open-source-reporting")
        self.tlp_name = get_config_variable(
            "REPORT_TLP", ["report", "tlp"], config, default="TLP:CLEAR")
        self.author_name = get_config_variable(
            "REPORT_AUTHOR_NAME", ["report", "author_name"], config,
            default=self.NAME)
        self.classify_retries = max(1, get_config_variable(
            "CLASSIFY_RETRIES", ["report", "classify_retries"], config,
            isNumber=True, default=3))
        self.classify_queue_dir = get_config_variable(
            "CLASSIFY_QUEUE_DIR", ["report", "classify_queue_dir"], config,
            default="/state/classify-queue")
        self.collector_url = (get_config_variable(
            "CRUCIBLE_COLLECTOR_URL", ["report", "collector_url"], config,
            default="") or "").strip()
        self.max_age_days = parse_max_age_days(get_config_variable(
            "CONNECTOR_MAX_AGE_DAYS", ["report", "max_age_days"], config, default=7))
        queue_parent = os.path.dirname(str(self.classify_queue_dir).rstrip("/\\"))
        self.refusals_path = os.path.join(queue_parent or ".", REFUSALS_FILE)
        self.refused = self.load_refusals()

        self.author_id = None
        self.marking_id = None
        self.queue = None
        self.worker = None
        self.seed_pending = True
        self.setup(config)

    # ------------------------------------------------------------------ #
    # Hooks a connector implements
    # ------------------------------------------------------------------ #

    def setup(self, config):
        """Input: config dict. Process: read source settings. Output: None. Optional."""

    def fetch_items(self):
        """Input: none. Output: list of raw items, or None when the fetch failed."""
        raise NotImplementedError

    def item_url(self, item):
        """Input: raw item. Output: canonical article URL, or "" when it has none."""
        raise NotImplementedError

    def item_published(self, item):
        """Input: raw item. Output: ISO 8601 date string, or None when undated."""
        raise NotImplementedError

    def build_article(self, item):
        """Input: raw item. Output: Article."""
        raise NotImplementedError

    def describe_cycle(self, items):
        """Input: the fetched items. Output: extra text for the "Fetched" log line. Optional."""
        return ""

    def startup_check(self):
        """Input: none. Process: a non-fatal probe of the source at start. Output: None. Optional."""

    # ------------------------------------------------------------------ #
    # Logging and startup
    # ------------------------------------------------------------------ #

    def log(self, level, msg):
        """
        Input:  level ("info", "warning", "error") and a message.
        Process: send to the helper's logger, or print in a dry run.
        Output: none.
        """
        if self.helper is None:
            print(f"[{level}] {msg}")
        else:
            getattr(self.helper, f"log_{level}")(msg)

    def resolve_graph_references(self):
        """
        Input:  none.
        Process: upsert the author Organization, resolve the TLP marking
                 (fail-closed), register the default report type (non-fatal).
        Output: sets author_id and marking_id.
        Raises: RuntimeError when the marking cannot be resolved.
        """
        author = self.helper.api.identity.create(
            type="Organization", name=self.author_name,
            description=self.AUTHOR_DESCRIPTION or self.author_name)
        self.author_id = author["id"]
        self.log("info", f"Resolved author identity '{self.author_name}': {self.author_id}")
        marking = self.helper.api.marking_definition.read(
            filters={"mode": "and", "filterGroups": [],
                     "filters": [{"key": "definition", "values": [self.tlp_name]}]})
        if not marking:
            raise RuntimeError(f"Could not resolve marking '{self.tlp_name}'.")
        self.marking_id = marking["id"]
        self.log("info", f"Resolved marking {self.tlp_name}: {self.marking_id}")
        try:
            self.helper.api.vocabulary.create(
                name=self.report_type, category="report_types_ov",
                description="Open-source reporting ingested from public publishers.")
        except Exception as exc:  # noqa: BLE001 - non-fatal
            self.log("warning", f"Could not register report_type '{self.report_type}' ({exc}).")

    def start_classify(self):
        """
        Input:  none.
        Process: with CRUCIBLE_COLLECTOR_URL set, open the file queue and start
                 the background worker, provided this account may update
                 Reports; without that right jobs are still queued for later.
        Output: None; sets queue and worker.
        """
        if not self.collector_url:
            self.log("info", "classify: CRUCIBLE_COLLECTOR_URL not set; Reports keep the default type")
            return
        self.queue = ClassifyQueue(self.classify_queue_dir, self.report_type, self.classify_retries)
        try:
            ok, names = can_update(self.helper.api)
        except Exception as exc:  # noqa: BLE001
            ok, names = False, [f"check failed: {type(exc).__name__}: {exc}"]
        if not ok:
            self.log("error", "classify: this account cannot update Reports (needs KNOWLEDGE_KNUPDATE); "
                              f"worker NOT started, jobs stay queued. capabilities={names}")
            return
        self.worker = ClassifyWorker(self.queue, self.helper.api, self.collector_url, self.log, self.NAME)
        self.worker.start()
        self.log("info", f"classify: worker started, {len(self.queue.jobs())} job(s) queued")

    # ------------------------------------------------------------------ #
    # Per-item steps
    # ------------------------------------------------------------------ #

    def skip_reason(self, item):
        """
        Input:  a raw item.
        Process: no URL, then the freshness gate (stale or undated).
        Output: a reason string, or None when the item may be written.
        """
        if not self.item_url(item):
            return "no url"
        fresh, why = is_fresh(self.item_published(item), max_age_days=self.max_age_days)
        return None if fresh else why

    def load_refusals(self):
        """
        Input:  none (reads refusals_path when the file exists).
        Process: load the remembered renderer refusals and drop the ones
                 older than REFUSAL_KEEP_DAYS; an unreadable file counts as
                 empty.
        Output: dict of Report id -> {"url", "at", "reason"}.
        """
        try:
            with open(self.refusals_path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        cutoff = datetime.now(timezone.utc) - timedelta(days=REFUSAL_KEEP_DAYS)
        kept = {}
        for rid, entry in data.items():
            try:
                at = datetime.fromisoformat(str(entry.get("at")))
            except (AttributeError, TypeError, ValueError):
                continue
            at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
            if at >= cutoff:
                kept[rid] = entry
        return kept

    def remember_refusal(self, article, reason):
        """
        Input:  an Article the renderer refused, and the refusal text.
        Process: record it in memory; when the folder of refusals_path
                 exists (the /state volume), also write the file atomically.
                 The folder is never created and a write error is logged,
                 never raised.
        Output: none.
        """
        self.refused[report_id(article["url"])] = {
            "url": article["url"], "reason": str(reason)[:300],
            "at": datetime.now(timezone.utc).replace(microsecond=0).isoformat()}
        folder = os.path.dirname(self.refusals_path) or "."
        if not os.path.isdir(folder):
            return
        tmp = self.refusals_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.refused, fh, indent=1, sort_keys=True)
            os.replace(tmp, self.refusals_path)
        except OSError as exc:
            self.log("warning", f"Could not save renderer refusals to {self.refusals_path}: {exc}")

    def enqueue(self, article):
        """
        Input:  an Article.
        Process: add a classify job; a queue error is logged, never raised.
        Output: True when a job was added.
        """
        if self.queue is None:
            return False
        try:
            return self.queue.enqueue(report_id(article["url"]), article["url"], article["title"],
                                      article.get("summary") or "",
                                      article.get("text") or article.get("summary") or "")
        except Exception as exc:  # noqa: BLE001 - never undo the write
            self.log("warning", f"classify: could not queue {article['url']}: {type(exc).__name__}: {exc}")
            return False

    def requeue_if_default(self, existing, item):
        """
        Input:  an existing Report (from report.read) and its raw item.
        Process: on the first run only, queue it when it still has exactly
                 the default type.
        Output: True when a job was added.
        """
        if not self.seed_pending or self.queue is None:
            return False
        if (existing.get("report_types") or []) != [self.report_type]:
            return False
        return self.enqueue(self.build_article(item))

    def render(self, article):
        """
        Input:  an Article.
        Process: RENDER_MODE "html": POST its HTML (or the summary fallback)
                 to /render/html; "url": POST its URL to /render/url.
        Output: (PDF bytes, short) where short marks the summary fallback.
        Raises: RendererUnavailable, ContentUnavailable.
        """
        byline = {"publisher": self.author_name, "published": article.get("published") or ""}
        byline.update(article.get("byline") or {})
        if self.RENDER_MODE == "url":
            pdf = render_live_pdf(
                article["url"], article["title"], self.NAME, byline=byline,
                selectors=article.get("selectors") or "generic", strip=article.get("strip"),
                timeout=self.render_timeout, headers=article.get("headers"))
            return pdf, False
        body, short = pdf_body(article.get("html") or "", article.get("text") or "",
                               article.get("summary") or "")
        pdf = render_html_pdf(body, article["title"], article["url"], self.NAME,
                              byline=byline, timeout=self.render_timeout)
        return pdf, short

    def create_report(self, article, pdf_bytes):
        """
        Input:  an Article and its PDF.
        Process: upsert the External References, create the Report with
                 update=False and the default type, attach the marked PDF,
                 queue the classify job.
        Output: the created Report.
        """
        url = article["url"]
        refs = [self.helper.api.external_reference.create(
            source_name=self.author_name, url=url, description=self.REFERENCE_DESCRIPTION)["id"]]
        for source_name, ref_url, description in article.get("extra_refs") or []:
            refs.append(self.helper.api.external_reference.create(
                source_name=source_name, url=ref_url, description=description)["id"])
        report = self.helper.api.report.create(
            stix_id=report_id(url),
            name=article["title"],
            description=(article.get("summary") or "")[:MAX_DESCRIPTION_CHARS],
            published=article["published"],
            report_types=[self.report_type],
            confidence=self.confidence,
            createdBy=self.author_id,
            objectMarking=[self.marking_id],
            externalReferences=refs,
            update=False,
        )
        self.attach(report["id"], article, pdf_bytes)
        self.enqueue(article)
        return report

    def attach(self, internal_id, article, pdf_bytes):
        """
        Input:  the Report's id, its Article and the PDF.
        Process: upload the PDF as <FILE_PREFIX>-<last URL segment>.pdf with
                 the Report's marking.
        Output: none.
        """
        slug = article["url"].rstrip("/").rsplit("/", 1)[-1] or "report"
        attach_pdf(self.helper, internal_id, f"{self.FILE_PREFIX}-{slug}.pdf", pdf_bytes, self.marking_id)

    def repair_pdf(self, existing, article, pdf_bytes):
        """
        Input:  an existing Report without a PDF (from report.read), its
                Article and the newly rendered PDF.
        Process: attach the PDF to that Report (no new Report is created);
                 when it still has exactly the default type, queue the
                 classify job the failed write never queued.
        Output: none.
        """
        self.attach(existing["id"], article, pdf_bytes)
        if (existing.get("report_types") or []) == [self.report_type]:
            self.enqueue(article)

    # ------------------------------------------------------------------ #
    # Runs
    # ------------------------------------------------------------------ #

    def process(self):
        """
        Input:  none.
        Process: fetch; for each item: gate (each skip counted in its
                 bucket), a remembered refusal, dedup by Report id (first
                 run: requeue default-typed ones; a Report without a PDF
                 gets its PDF attached), render, create. A renderer outage
                 stops the run; a refusal skips the item and is remembered;
                 the cap ends the run.
        Output: the counts dict (also logged and written to the work item);
                "skipped" is the total of the stale, promotion, error and
                filtered buckets.
        """
        items = self.fetch_items()
        if items is None:
            self.log("warning", "Fetch failed; skipping this cycle.")
            return None
        work_id = self.helper.api.work.initiate_work(self.helper.connect_id, f"{self.NAME} poll")
        counts = {"created": 0, "short": 0, "present": 0, "skipped": 0, "stale": 0, "promotion": 0,
                  "error": 0, "filtered": 0, "refused": 0, "refused_before": 0, "repaired": 0,
                  "requeued": 0}
        stopped = ""
        try:
            extra = self.describe_cycle(items)
            self.log("info", f"Fetched {len(items)} items" + (f"; {extra}" if extra else ""))
            for item in items:
                if self.max_reports and counts["created"] >= self.max_reports:
                    stopped = f" Stopped at CONNECTOR_MAX_REPORTS={self.max_reports}."
                    break
                why = self.skip_reason(item)
                if why:
                    counts["skipped"] += 1
                    counts[skip_bucket(why)] += 1
                    continue
                rid = report_id(self.item_url(item))
                if rid in self.refused:
                    counts["refused_before"] += 1
                    continue
                existing = self.helper.api.report.read(id=rid, customAttributes=EXISTING_ATTRIBUTES)
                if existing is not None and has_pdf(existing):
                    counts["present"] += 1
                    counts["requeued"] += int(self.requeue_if_default(existing, item))
                    continue
                article = self.build_article(item)
                try:
                    pdf_bytes, short = self.render(article)
                except RendererUnavailable as exc:
                    stopped = f" Stopped: pdf-renderer unavailable ({exc}); next poll retries."
                    self.log("warning", stopped.strip())
                    break
                except ContentUnavailable as exc:
                    counts["refused"] += 1
                    self.remember_refusal(article, exc)
                    self.log("warning", f"Skipping {article['url']}: renderer refused ({exc}).")
                    continue
                if existing is not None:
                    self.repair_pdf(existing, article, pdf_bytes)
                    counts["repaired"] += 1
                    self.log("info", f"Attached the missing PDF to the Report for {article['url']}")
                    time.sleep(self.request_delay)
                    continue
                self.create_report(article, pdf_bytes)
                counts["created"] += 1
                counts["short"] += int(short)
                self.log("info", f"Created Report for {article['url']} ({article['title'][:80]})"
                                 + (" [summary fallback]" if short else ""))
                time.sleep(self.request_delay)
            message = (f"Run complete: {counts['created']} created ({counts['short']} from summary), "
                       f"{counts['present']} already present, {counts['stale']} stale/undated, "
                       + (f"{counts['promotion']} promotion, " if counts["promotion"] else "")
                       + (f"{counts['error']} page or lookup error, " if counts["error"] else "")
                       + (f"{counts['filtered']} filtered, " if counts["filtered"] else "")
                       + f"{counts['refused']} refused by renderer"
                       + (f", {counts['refused_before']} refused earlier (not retried)"
                          if counts["refused_before"] else "")
                       + (f", {counts['repaired']} missing PDF attached" if counts["repaired"] else "")
                       + (f", {counts['requeued']} queued for classification" if counts["requeued"] else "")
                       + "." + stopped)
            self.seed_pending = False
            self.helper.api.work.to_processed(work_id, message)
            self.log("info", message)
            return counts
        except Exception as exc:
            self.log("error", f"Error processing: {exc}")
            self.helper.api.work.to_processed(work_id, str(exc), in_error=True)
            raise

    def dry_run(self):
        """
        Input:  none.
        Process: fetch and print, per item, what would happen and the body
                 size. Nothing is rendered; OpenCTI is never contacted.
        Output: dict of totals.
        """
        items = self.fetch_items() or []
        totals = {}
        for item in items:
            why = self.skip_reason(item)
            if why:
                key, line, title = "skip", f"SKIP ({why})", ""
            else:
                article = self.build_article(item)
                _body, short = pdf_body(article.get("html") or "", article.get("text") or "",
                                        article.get("summary") or "")
                key, title = "would-write", article["title"]
                line = f"WOULD WRITE words={len((article.get('text') or '').split())}" + \
                    (" [summary fallback]" if short and self.RENDER_MODE == "html" else "")
            totals[key] = totals.get(key, 0) + 1
            print(f"{line} | {title[:80]} | {self.item_url(item)}")
        print(f"dry run totals: {totals}")
        return totals

    def run(self):
        """
        Input:  none.
        Process: resolve references, start the classify worker, probe the
                 source, then poll forever; after each run log the queue depth.
        Output: never returns under normal operation.
        """
        self.resolve_graph_references()
        self.start_classify()
        try:
            self.startup_check()
        except Exception as exc:  # noqa: BLE001 - non-fatal
            self.log("warning", f"Startup check failed: {exc}")
        self.log("info", f"{self.NAME} connector started.")
        while True:
            try:
                self.process()
            except Exception as exc:  # noqa: BLE001 - keep the connector alive
                self.log("error", f"Unhandled error during run: {exc}")
            if self.queue is not None:
                self.log("info", f"classify queue: {len(self.queue.jobs())} pending, "
                                 f"{self.worker.done_count if self.worker else 0} done since start"
                                 + ("" if self.worker else " (worker not running)"))
            time.sleep(self.poll_interval)

    @classmethod
    def main(cls):
        """
        Input:  argv (--dry-run) and CONNECTOR_DRY_RUN.
        Process: --dry-run prints once; CONNECTOR_DRY_RUN=true prints once per
                 poll interval (in the container); otherwise run().
        Output: exit code.
        """
        if "--dry-run" in sys.argv[1:]:
            cls(dry_run=True).dry_run()
            return 0
        if as_bool(os.environ.get("CONNECTOR_DRY_RUN")):
            conn = cls(dry_run=True)
            while True:
                conn.dry_run()
                time.sleep(conn.poll_interval)
        cls().run()
        return 0
