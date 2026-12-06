"""The Anthropic connector's poll: discover, dedup, date, fetch, render, write.

Everything that touches OpenCTI or the PDF renderer is injected, so tests and
--dry-run use the same code path without a platform. ASCII only.

Outcomes per item (counted in the poll summary):
  written, exists, would-write (dry run), undated, stale, failed,
  renderer-down (left for the next poll), duplicate (seen earlier this poll).
"""

import io

from . import dates, papers, parse
from .http import FetchError, TooLarge
from .report import build_description, file_slug, report_exists, report_id, write_report
from .surfaces import SITE, Discovery, DISCOVER

PDF_MAGIC = b"%PDF"


class RendererDown(Exception):
    """The PDF renderer is unreachable; stop rendering for this poll."""


class NoContent(Exception):
    """The renderer was reached but could not produce a PDF for this page."""


def pdf_title(pdf_bytes):
    """
    Input:  PDF bytes.
    Process: the /Title from the PDF metadata via pypdf.
    Output: title string or None.
    """
    try:
        from pypdf import PdfReader
        meta = PdfReader(io.BytesIO(pdf_bytes)).metadata
        title = (meta.title or "").strip() if meta else ""
        return title or None
    except Exception:
        return None


class AnthropicConnector:
    """Holds the injected services and runs polls."""

    def __init__(self, settings, fetcher, log, api=None, renderer=None,
                 enqueue=None, fresh=None, author_id=None, marking_id=None):
        """
        Input:  settings (config.Settings); fetcher (http.Fetcher); log
                callable(level, msg); api (pycti client, None in dry run);
                renderer callable(url, title, byline) -> PDF bytes, raising
                RendererDown / NoContent; enqueue callable(stix_id, url,
                title, description, content) that queues the written Report
                for async classification (None = no classification, the
                default type stays); fresh callable(datetime) -> (ok,
                reason); author / marking ids.
        Process: store them.
        Output: AnthropicConnector.
        """
        self.s = settings
        self.fetch = fetcher
        self.log = log
        self.api = api
        self.renderer = renderer
        self.enqueue = enqueue
        self.fresh = fresh or (lambda dt: (True, "fresh"))
        self.author_id = author_id
        self.marking_id = marking_id
        self.renderer_down = False
        # asset PDF URL -> (date, page URL) of the earliest dated page
        # that linked it during this poll. Pages are processed before the PDF
        # surfaces (config.ALL_SURFACES order), so a system card or policy PDF
        # finds the news or research post that announced it.
        self.pdf_announced = {}

    # ------------------------------------------------------------------ poll

    def poll(self, backfill=False, limit_per_surface=0):
        """
        Input:  backfill flag (full catalogue, freshness gate off);
                limit_per_surface (dry-run sampling; 0 = no limit).
        Process: for each enabled surface, discover items and process each;
                 stop writing when settings.max_reports is reached.
        Output: dict outcome -> count, plus per-surface counts.
        """
        self.renderer_down = False
        self.pdf_announced = {}
        ctx = Discovery(fetcher=self.fetch, log=self.log, backfill=backfill)
        totals, per_surface, seen, written = {}, {}, set(), 0
        for name in self.s.surfaces:
            try:
                items = DISCOVER[name](ctx)
            except Exception as exc:  # one surface must never stop the others
                self.log("error", f"[{name}] discovery failed: {type(exc).__name__}: {exc}")
                items = []
            if limit_per_surface:
                items = items[:limit_per_surface]
            counts = per_surface.setdefault(name, {"found": len(items)})
            for item in items:
                if self.s.max_reports and written >= self.s.max_reports:
                    counts["capped"] = counts.get("capped", 0) + 1
                    continue
                if item.url in seen:
                    outcome = "duplicate"
                else:
                    seen.add(item.url)
                    try:
                        outcome = self.process(item, ctx, backfill, seen)
                    except Exception as exc:  # never let one item stop the poll
                        self.log("error", f"[{name}] {item.url}: {type(exc).__name__}: {exc}")
                        outcome = "failed"
                if outcome == "written":
                    written += 1
                counts[outcome] = counts.get(outcome, 0) + 1
                totals[outcome] = totals.get(outcome, 0) + 1
            self.log("info", f"[{name}] summary: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
        totals["per_surface"] = per_surface
        return totals

    # --------------------------------------------------------------- per item

    def _queue_classify(self, url, title, description, content):
        """
        Input:  the written Report's URL, title, description and text.
        Process: hand it to the async classify queue; a queue failure is
                 logged and never undoes the write (the default type stays).
        Output: None.
        """
        if self.enqueue is None:
            return
        try:
            self.enqueue(report_id(url), url, title, description, content)
        except Exception as exc:
            self.log("warning", f"classify: could not queue {url}: {type(exc).__name__}: {exc}")

    def _exists(self, url):
        """
        Input:  canonical URL.
        Process: Report lookup by deterministic id (skipped in dry run).
        Output: True when the Report already exists.
        """
        return (not self.s.dry_run) and self.api is not None and report_exists(self.api, report_id(url))

    def process(self, item, ctx, backfill, seen):
        """
        Input:  Item; Discovery ctx; backfill flag; set of URLs seen this poll.
        Process: dedup by Report id, then prepare (page or PDF document) and
                 write.
        Output: outcome string.
        """
        if self._exists(item.url):
            return "exists"
        if item.kind == "pdf":
            return self.process_pdf(item, ctx, backfill, seen)
        return self.process_page(item, ctx, backfill, seen)

    def _check_date(self, item, published, precision, backfill):
        """
        Input:  item; date and precision found; backfill flag.
        Process: undated -> skip (never the ingestion time); outside the
                 freshness window -> skip unless backfilling.
        Output: None when the item may go ahead, else the outcome string.
        """
        if published is None:
            self.log("info", f"[{item.surface}] skipped, no usable publication date: {item.url}")
            return "undated"
        if not backfill:
            ok, reason = self.fresh(published)
            if not ok:
                return "stale"
        return None

    def _render(self, url, title, published):
        """
        Input:  URL; title; published datetime.
        Process: call the renderer unless it is marked down for this poll.
        Output: PDF bytes, or None when the page could not be rendered.
        Raises: RendererDown (and marks the renderer down for the poll).
        """
        if self.renderer_down or self.renderer is None:
            raise RendererDown("renderer marked down for this poll")
        byline = {"publisher": "Anthropic", "published": published.strftime("%Y-%m-%d")}
        try:
            return self.renderer(url, title, byline)
        except RendererDown:
            self.renderer_down = True
            raise
        except NoContent as exc:
            self.log("warning", f"renderer could not render {url}: {exc}")
            return None

    def _fetch_pdf(self, url):
        """
        Input:  URL of a PDF.
        Process: GET with the paper cap; the body must start with %PDF.
        Output: (final_url, bytes); bytes is None when too large or not a PDF.
        Raises: FetchError on network or HTTP failure.
        """
        cap = self.s.paper_pdf_max_mb * 1024 * 1024
        try:
            final, _ctype, body = self.fetch.get(url, max_bytes=cap)
        except TooLarge as exc:
            self.log("warning", f"paper/document over {self.s.paper_pdf_max_mb} MB, reference only: {url} ({exc})")
            return url, None
        if not body.startswith(PDF_MAGIC):
            self.log("warning", f"not a PDF, reference only: {url}")
            return final, None
        return final, body

    def process_page(self, item, ctx, backfill, seen):
        """
        Input:  page Item; ctx; backfill; seen set.
        Process: fetch the page, follow a redirect to its final canonical URL
                 (red.anthropic.com posts land on /research or /news), date it,
                 read team and summary, find the paper, render the page,
                 fetch or render the paper, classify, write.
        Output: outcome string.
        """
        if item.surface == "transformer_circuits" and item.published and item.title:
            # The feed gives title, date and summary; the papers themselves are
            # 5-40 MB single pages, so they are not downloaded here, only rendered.
            final, page_html = item.url, ""
        else:
            try:
                final, page_html = self.fetch.get_text(item.url)
            except FetchError as exc:
                self.log("warning", f"[{item.surface}] page fetch failed: {item.url} ({exc})")
                return "failed"
        canonical = parse.canonical_url(final)
        if canonical != item.url:
            if canonical in seen:
                return "duplicate"
            seen.add(canonical)
            item.url = canonical
            if self._exists(item.url):
                return "exists"

        m = parse.meta(page_html)
        # Hub and category pages on anthropic.com say og:type "website"; only
        # articles are documents. Governance subpages are hub-style by design.
        # The standalone threat report pages are also typed "website"; they are
        # documents, so they are exempt.
        if (item.surface != "governance" and "anthropic.com" in item.url
                and "/threat-intelligence-report-" not in item.url
                and m.get("og_type") and m["og_type"].lower() != "article"):
            self.log("info", f"[{item.surface}] skipped, not an article (og:type {m['og_type']}): {item.url}")
            return "not-article"
        title = item.title or m.get("og_title") or m.get("title") or item.url
        if item.surface == "governance" and "/transparency/" in item.url:
            # Every Transparency Hub subpage shares one title; name the section.
            section = item.url.rstrip("/").rsplit("/", 1)[-1].replace("-", " ").title()
            title = f"{title}: {section}"
        text = parse.visible_text(page_html)
        published, precision = item.published, item.precision
        if published is None:
            published, precision = dates.page_date(m, title)
        if published is None and item.extra.get("index_month"):
            # Alignment index month heading: month precision, stated.
            published, precision = dates.text_date(item.extra["index_month"])
        skip = self._check_date(item, published, precision, backfill)
        if skip:
            return skip

        page_links = parse.links(page_html, final) if page_html else []
        if precision == "day":
            for link, _t in page_links:
                lp = link.split("#", 1)[0]
                if lp.lower().endswith(".pdf") and "assets." in lp:
                    key = parse.canonical_url(lp)
                    known = self.pdf_announced.get(key)
                    if known is None or published < known[0]:
                        self.pdf_announced[key] = (published, item.url)
        team = parse.team(page_html)
        summary = item.summary or m.get("description") or text[:600]
        paper_url = papers.find_paper(page_links)
        if paper_url and parse.canonical_url(paper_url) == item.url:
            paper_url = None
        paper_kind, paper_fetch = papers.classify_paper(paper_url) if paper_url else (None, None)

        if self.s.dry_run:
            self.log("info", f"[{item.surface}] WOULD WRITE {published.date()} ({precision}) "
                             f"team={team} paper={paper_kind}:{paper_url} :: {title[:90]} :: {item.url}")
            return "would-write"

        slug = file_slug(item.url)
        files, refs = [], [(item.url, f"Source page ({item.surface.replace('_', ' ')})")]
        try:
            page_pdf = self._render(item.url, title, published)
        except RendererDown:
            return "renderer-down"
        if page_pdf and len(page_pdf) <= self.s.page_pdf_max_mb * 1024 * 1024:
            files.append((f"anthropic-{slug}.pdf", page_pdf))
        elif page_pdf:
            self.log("warning", f"rendered page over {self.s.page_pdf_max_mb} MB, not attached: {item.url}")

        if paper_url:
            refs.append((paper_url, "Linked paper"))
            paper_pdf = None
            try:
                if paper_kind in ("pdf", "arxiv"):
                    _f, paper_pdf = self._fetch_pdf(paper_fetch)
                elif paper_kind == "html":
                    paper_pdf = self._render(paper_fetch, title + " (paper)", published)
                else:
                    self.log("info", f"paper on a host the rule does not cover, reference only: {paper_url}")
            except RendererDown:
                return "renderer-down"
            except FetchError as exc:
                self.log("warning", f"paper fetch failed, reference only: {paper_url} ({exc})")
            if paper_pdf:
                files.append((f"anthropic-{slug}-paper.pdf", paper_pdf))
        else:
            self.log("info", f"[{item.surface}] no paper link: {item.url}")

        # Async classify: write with the default type now; the queue's worker
        # applies the Collector's type later.
        doc = {
            "url": item.url, "name": title,
            "description": build_description(summary, team, precision, published),
            "published": published, "report_types": [self.s.report_type],
            "refs": refs, "files": files,
        }
        write_report(self.api, doc, self.author_id, self.marking_id, self.s, self.log)
        self._queue_classify(item.url, title, summary, text)
        return "written"

    def _announce_date(self, ctx, slug):
        """
        Input:  ctx; model slug from a system-card URL (e.g. "claude-opus-5").
        Process: the launch page that announced the card. Try
                 /news/<slug>, then the model page /<slug>, when the sitemap
                 lists them; read article:published_time / JSON-LD only.
        Output: (datetime, "day") or (None, None).
        """
        if not slug:
            return None, None
        listed = set(ctx.sitemap_urls())
        for url in (f"{SITE}/news/{slug}", f"{SITE}/{slug}"):
            if url not in listed:
                continue
            try:
                _f, page_html = self.fetch.get_text(url)
            except FetchError:
                continue
            m = parse.meta(page_html)
            for key in ("published_time", "ld_date_published"):
                dt = dates.parse_iso(m.get(key))
                if dt:
                    return dt, "day"
        return None, None

    def process_pdf(self, item, ctx, backfill, seen):
        """
        Input:  PDF document Item (system card, transparency, policy, RSP).
        Process: fetch the PDF (redirects resolved; the final PDF URL is the
                 identity, so a revised document is a new Report); date it by
                 the announcing page, else the date printed in it;
                 title from the PDF metadata, else the link text; write with
                 the PDF attached and up to three references (PDF, the URL it
                 was linked as, the listing page).
        Output: outcome string.
        """
        try:
            final, pdf = self._fetch_pdf(item.url)
        except FetchError as exc:
            self.log("warning", f"[{item.surface}] document fetch failed: {item.url} ({exc})")
            return "failed"
        linked_as = item.url
        if pdf is None and not final.lower().split("?")[0].endswith(".pdf"):
            # Dead link: the old RSP URL on assets.anthropic.com now redirects
            # to the homepage. Never re-key the document to the redirect target.
            self.log("warning", f"[{item.surface}] dead document link (lands on {final}): {item.url}")
            return "dead-link"
        canonical = parse.canonical_url(final)
        if canonical != item.url:
            if canonical in seen:
                return "duplicate"
            seen.add(canonical)
            item.url = canonical
            if self._exists(item.url):
                return "exists"

        published, precision = self._announce_date(ctx, item.announce_slug)
        if published is None:
            for key in (item.url, linked_as):
                hit = self.pdf_announced.get(parse.canonical_url(key))
                if hit:
                    published, precision = hit[0], "day"
                    self.log("info", f"[{item.surface}] dated by the page that linked it: {hit[1]}")
                    break
        if published is None and pdf:
            published, precision = dates.pdf_date(pdf)
        skip = self._check_date(item, published, precision, backfill)
        if skip:
            return skip

        generic = (item.title or "").strip().lower() in ("", "pdf", "system card", "read system card", "read the system card")
        title = ((pdf_title(pdf) if pdf else None)
                 or (dates.pdf_heading(pdf) if pdf and generic else None)
                 or item.title or file_slug(item.url))
        if item.title and title != item.title and item.surface == "governance":
            title = item.title  # "Responsible Scaling Policy: Version 3.4" beats a generic PDF title
        text = " ".join(dates.pdf_text(pdf, pages=3).split()) if pdf else ""

        if self.s.dry_run:
            self.log("info", f"[{item.surface}] WOULD WRITE {published.date()} ({precision}) "
                             f"pdf={'yes' if pdf else 'ref-only'} :: {title[:90]} :: {item.url}")
            return "would-write"

        refs = [(item.url, f"Document ({item.surface.replace('_', ' ')})")]
        if linked_as != item.url:
            refs.append((linked_as, "Linked as"))
        if item.source_page:
            refs.append((item.source_page, "Listed on"))
        files = [(f"anthropic-{item.surface}-{file_slug(item.url)}.pdf", pdf)] if pdf else []
        doc = {
            "url": item.url, "name": title,
            "description": build_description(text[:1500], None, precision, published),
            "published": published, "report_types": [self.s.report_type],
            "refs": refs, "files": files,
        }
        write_report(self.api, doc, self.author_id, self.marking_id, self.s, self.log)
        self._queue_classify(item.url, title, text[:600], text)
        return "written"
