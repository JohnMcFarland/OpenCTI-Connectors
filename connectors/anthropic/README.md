# Anthropic connector

Imports Anthropic's publications into OpenCTI: research, threat-intelligence reports, news,
system cards, transformer-circuits.pub, the Alignment Science Blog and governance documents.
Each document becomes one Report that carries the page as a PDF and, when the page links one,
its paper.

- Source: public pages on www.anthropic.com, transformer-circuits.pub and
  alignment.anthropic.com, plus Anthropic's asset hosts for PDFs. No account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Not built on the shared connector kit. It uses the shared `microservices/` package for the
  PDF renderer client and the freshness gate, and carries its own copy of the background
  classify queue.

## Expected utility

- **Coverage:** one AI developer's own record of its work:
  - threat-intelligence reports on misuse of its models (fraud, influence operations, cyber
    operations);
  - research on alignment, interpretability, frontier-risk red teaming, economics and societal
    impact;
  - system cards for model releases;
  - policy, transparency and responsible-scaling documents;
  - company news.
- **Analyst use:**
  - primary-source citations for AI misuse cases and the actors described in them;
  - background on model capabilities and safety evaluations at release time;
  - tracking policy commitments and how they change between document versions;
  - timelines ("when did the developer first say this?").
- **Why PDFs:** pages and documents are edited or replaced. The page PDF and the paper PDF are
  the documents as they stood when imported.
- **What it is not:** no indicators, entities or relationships. It is source reporting for
  reading, search and citation. Entity extraction is left to processing downstream.

## Design philosophy

- **One document, one Report.** A page and the paper it announces belong together, so they sit
  in one Report: two External References and up to two PDFs. The Report does not interpret the
  document.
- **Seven surfaces, each read the way it is published.** Listing pages for research and news,
  the hub for threat intelligence, the Atom feed for transformer-circuits.pub, the index for
  the Alignment blog, and link lists for system cards and governance PDFs. Each surface can be
  switched off on its own, and one failing surface never stops the others.
- **Threat intelligence first.** Surfaces run in a fixed order so a threat report reached from
  both the hub and `/news` is written once, early, under the threat-intelligence surface.
- **The source's own date only.** Dates come from page metadata, the feed, the Alignment blog's
  author block, an index month heading, the page that announced a PDF, or the title block of
  the PDF itself. Dates in the body text are never used, because they are often update notes
  or citations. An undated document is skipped, never stamped with the ingestion time. A date
  known only to the month is stated in the description.
- **A strict paper rule.** The paper is the first link whose whole text is a call to action
  ("Read the paper", "Read the technical report", "Full paper", "PDF", "Download report" and
  similar). Citations, system-card mentions and page anchors such as `#page=21` are never
  taken, because a wrong paper is worse than none.
- **Deterministic ids, checked by id only.** The Report id is `uuid5(NAMESPACE_URL, canonical
  URL)`. Dedup reads that id. It never matches by External Reference URL, because a paper URL
  can legitimately be a reference on another Report.
- **A revised PDF is a new document.** For a PDF document the identity is the final PDF URL, so
  a new version of a system card or policy becomes a new Report and old versions are kept.
- **Write first, classify later.** Each Report is written at once with the default type. A
  background worker asks the classifier and patches the type when it answers, so a slow
  classifier never holds up a poll.
- **Forward-only after one backfill.** The back catalogue is read once, on request. After that
  the freshness gate keeps every poll to recent documents.
- **Polite.** One request at a time, `ANTHROPIC_REQUEST_DELAY` seconds between requests to the
  same host, a fixed neutral User-Agent and a byte cap on every response.

## What it does

On every poll the connector:

1. Decides the mode. With `ANTHROPIC_BACKFILL=true` and no `backfill_completed` in the
   connector state, the poll is a backfill: research and news also read `sitemap.xml`, and the
   freshness gate is off. Otherwise the poll is forward-only.
2. Discovers items on each enabled surface, in this order:

   | Surface | Where | How the date is found |
   |---|---|---|
   | `threat_intelligence` | Reports linked from `/threat-intelligence` | Page metadata; a month in the title |
   | `research` | `/research`, its team pages, `/engineering`, `/science` (and the sitemap in a backfill) | `article:published_time`, JSON-LD |
   | `news` | `/news`, category pages excluded (and the sitemap in a backfill) | `article:published_time`, JSON-LD |
   | `system_cards` | `/system-cards`, links resolved to the final PDF | The launch page (`/news/<model>` or `/<model>`), else the earliest dated page that linked the PDF in the same poll, else a date in the PDF's title block |
   | `transformer_circuits` | The transformer-circuits.pub Atom feed | Feed date |
   | `alignment` | The alignment.anthropic.com index (`YYYY/slug/` links) | The post's author block, else the index month heading |
   | `governance` | `/transparency`, `/policy`, `/responsible-scaling-policy`: subpages and asset PDFs; redlines skipped | Page metadata; for PDFs, the page that linked it, else the PDF's title block |

3. For each item, skips it when its Report id already exists or its URL was already handled
   in this poll.
4. For a page: fetches it (following redirects to the canonical URL), skips it when it is not
   an article (`og:type` other than `article`, except governance subpages and standalone
   threat report pages), dates it, applies the freshness gate (not in a backfill), finds the
   research team and the paper, renders the page through the `pdf-renderer` service and
   fetches or renders the paper.
5. For a PDF document: downloads it, dates it, takes the title from the PDF metadata (or the
   link text), and attaches the PDF itself.
6. Writes the Report, then queues it for classification.
7. Stops writing at `ANTHROPIC_MAX_REPORTS` new Reports, logs a summary per surface, records
   `last_run` (and `backfill_completed` after a backfill in which the renderer stayed up),
   and sleeps `ANTHROPIC_POLL_INTERVAL` seconds (21600, 6 hours).

Transformer-circuits.pub items with a feed title and date are not downloaded, only rendered,
because those papers are single pages of 5-40 MB.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page or feed title; for a PDF document, the PDF metadata title or the link text. Transparency Hub subpages get the section name appended. |
| Published | The document's own date (see the table above) |
| Description | "Team: X." when the page names a research team, a month-only date note when needed, then `og:description` or the feed summary (for PDF documents, the opening text). Plain text, no links, at most 2,000 characters. |
| Author | Organization "Anthropic" |
| Marking | TLP:CLEAR, on the Report and on every file |
| Confidence | 50 |
| External references | The document, then the paper. For PDF documents: the PDF, the URL it was linked as (when different) and the listing page. |
| Files | `anthropic-<slug>.pdf` (the rendered page, at most 25 MB); `anthropic-<slug>-paper.pdf` (the paper, at most 100 MB); a PDF document is attached as `anthropic-<surface>-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, canonical URL)`; for PDF documents the final PDF URL |

How a paper is stored:

| Paper link target | What is stored |
|---|---|
| A PDF on Anthropic's asset hosts | That PDF |
| `arxiv.org/abs/<id>` | The PDF from `arxiv.org/pdf/<id>` |
| transformer-circuits.pub or alignment.anthropic.com | The page, rendered to PDF |
| Any other host | The External Reference only |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| A listing page, the sitemap or the feed fails | That listing is skipped; the other listings and surfaces go on. |
| A surface's discovery raises an error | Logged; the other surfaces go on. |
| Page fetch fails | The item is counted as failed and retried next poll. |
| PDF renderer unreachable | The renderer is marked down for the rest of the poll. Page items are left for the next poll; PDF documents, which need no renderer, are still written. A backfill is not marked complete. |
| Renderer cannot render a page | The Report is written without the page PDF; a warning is logged. |
| Rendered page over 25 MB | Not attached; the Report is still written. |
| Paper over 100 MB, not a PDF, fetch failed, or on another host | The paper is kept as an External Reference only. |
| Document link lands on a non-PDF (a dead link) | Skipped; never re-keyed to the redirect target. |
| No usable date | Skipped, never stamped with the ingestion time. |
| One item raises an error | Counted as failed; the poll goes on. |
| The whole poll raises an error | The work is closed in error; the next poll retries. |
| Author or marking cannot be resolved | The connector refuses to start. |
| Classifier unreachable or HTTP error | The job waits 5 minutes and is tried again; the Report keeps the default type meanwhile. |
| Classifier answers with its own fallback | Tried up to `ANTHROPIC_CLASSIFY_RETRIES` times (3), 30 minutes apart; then the default type stays. |
| OpenCTI refuses the type update | Logged as an error; tried again 5 minutes later. |
| The account cannot update Reports | The worker does not start and an error is logged; jobs stay queued. |

The classify worker waits as long as the classifier takes. Its only guards are a 10-second
connect timeout and a 2-hour read guard. Jobs are JSON files under
`ANTHROPIC_CLASSIFY_QUEUE_DIR`, written atomically, and survive restarts. A restart can repeat
a job but never lose one. On the first start with a classifier, Reports this author already
wrote with the default type are queued once (state key `classify_seeded`).

## Settings

Environment variables override `config.yml` (section `anthropic`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Anthropic`, `anthropic` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `ANTHROPIC_SURFACES` | empty | Comma list of surfaces; empty = all seven; unknown names are ignored |
| `ANTHROPIC_POLL_INTERVAL` | `21600` | Seconds between polls |
| `ANTHROPIC_REQUEST_DELAY` | `3` | Seconds between two requests to the same host |
| `ANTHROPIC_BACKFILL` | `false` | `true` for the first start: read the whole catalogue once |
| `ANTHROPIC_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `ANTHROPIC_PAGE_PDF_MAX_MB` | `25` | Largest rendered page attached |
| `ANTHROPIC_PAPER_PDF_MAX_MB` | `100` | Largest paper or document PDF downloaded |
| `ANTHROPIC_CONFIDENCE` | `50` | |
| `ANTHROPIC_TLP` | `TLP:CLEAR` | Must exist on the platform |
| `ANTHROPIC_REPORT_TYPE` | `open-source-reporting` | Type written first |
| `ANTHROPIC_AUTHOR_NAME` | `Anthropic` | Author Organization name |
| `ANTHROPIC_CLASSIFY_RETRIES` | `3` | Tries when the classifier itself falls back |
| `ANTHROPIC_CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume) |
| `CONNECTOR_MAX_AGE_DAYS` | `7` in code, `30` in `docker-compose.yml` | Freshness gate for normal polls |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |

## Deploying

1. Put the folder next to the shared `microservices/` folder. `docker-compose.yml` mounts it
   read-only at `/microservices` (required) and mounts `./state` at `/state` for the classify
   queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports (KNOWLEDGE_KNUPDATE) for the report-type step.
3. Run `cd src && python main.py --dry-run --limit 3` to check discovery and dating against the
   live sites.
4. Start with `ANTHROPIC_MAX_REPORTS=3` and check the results. Then set it to `0`.
5. For the back catalogue, set `ANTHROPIC_BACKFILL=true` for one start at a quiet time. It is
   recorded as done in the connector state and is not repeated.
6. Memory limit: 1 GB.

## Expected volume

- **Each forward poll:** about 16 listing requests (8 research listings, news, the
  threat-intelligence hub, system cards, 3 governance pages, the Alignment index and the
  transformer-circuits feed), then one OpenCTI id check per discovered item. Only documents
  not yet in OpenCTI and inside the freshness window are written.
- **Backfill:** the whole catalogue. The site's `sitemap.xml` listed 605 URLs when the
  connector was written, so expect several hundred Reports and a run of hours, because every
  page is rendered and every paper is fetched with the per-host delay.
- **Files:** up to two PDFs per Report, capped at 25 MB (page) and 100 MB (paper).

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Anthropic.
   - *Expect:* active, with "last seen" within 6 hours.
2. **Works.** Open the connector's works.
   - *Expect:* one "Anthropic poll" work per interval (one "Anthropic backfill" when asked),
     completed.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* a `[surface] summary:` line for each surface, a "done in Ns" line, and
     `classify queue: N pending, M done since start` when a classifier is configured.
   - *Problems:* "discovery failed", "listing failed" or many `renderer-down` counts.

### The data is right

4. **A recent document.** Take the newest post on `/research` or `/news`. Search its title
   under Analyses > Reports.
   - *Expect:* exactly one Report with the post's own date, author "Anthropic", TLP:CLEAR.
5. **Paper.** Open a research Report whose page has a "Read the paper" link.
   - *Expect:* two External References (page, paper) and two files (`anthropic-<slug>.pdf`
     and `anthropic-<slug>-paper.pdf`).
6. **Threat report.** Open a Report from the threat-intelligence hub.
   - *Expect:* it exists once, even if the same report is also listed under `/news`.
7. **System card.** Open a system-card Report.
   - *Expect:* the PDF itself attached, dated by its launch post when one exists, with the
     PDF URL, the linked-as URL and the system-cards page as references.
8. **Month-only date.** Find a Report dated from a month heading or title.
   - *Expect:* the description says the date is month-only.
9. **Report type.** With a classifier configured, check a Report written in the last day.
   - *Expect:* a specific type, and a `classified <url>: open-source-reporting -> <type>` log
     line.

### Nothing is duplicated

10. **Re-run.** Restart the container.
    - *Expect:* the next poll counts existing documents as `exists` and writes nothing new for
      them.
11. **Dry run.** Run `cd src && python main.py --dry-run --limit 3`.
    - *Expect:* `WOULD WRITE` lines with dates and paper links; nothing is rendered and
      OpenCTI is never contacted.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container restarting at start | Author or marking not resolved, or the `microservices/` mount missing |
| A surface always finds 0 items | The site layout or link pattern changed for that listing |
| Many `undated` counts | Page metadata changed; dates are never guessed from the body |
| Reports without a page PDF | Renderer refusing pages, or pages over 25 MB |
| `renderer-down` counts and no new page Reports | pdf-renderer unreachable |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable, or the account lacks the update right |

## Known limitations

- **Living pages** (for example the Transparency Hub model report) are captured once. A later
  edit at the same URL is not re-ingested.
- **System cards with no launch page** are dated from the first date printed in the PDF. If
  there is none, the card is skipped.
- **Forward polls re-check old items.** Items still on a listing page but not in OpenCTI (for
  example older than the freshness gate) are fetched again on every poll to be dated. Without
  a backfill this includes downloading older system-card and governance PDFs (up to 100 MB
  each) every 6 hours, only to find them stale.
- **The site's class names are hashed.** The connector depends only on tags, meta tags, the
  team list item and link texts, so a redesign that changes those needs a fix.
- `red.anthropic.com` posts redirect to `/research` or `/news` and are covered there. Its live
  disclosure dashboard is not a document and is not imported.
- The render timeout is the shared client's default (120 seconds); there is no setting for it.
- Not built on the shared connector kit, so kit fixes do not reach it and its setting names
  differ from the kit's.

## Tests

```
python -m pytest -q tests                                  # offline
cd src && python main.py --dry-run --limit 3               # live discovery, writes nothing
cd src && python main.py --dry-run --backfill              # whole catalogue, writes nothing
```

The dry run fetches listing pages, articles and PDF documents (to date them). It never renders
anything and never contacts OpenCTI.

The 41 offline tests cover:

- the classify queue: dedup and trimming of jobs, applying a new type, leaving the same type
  alone, backing off when the classifier is unreachable, fallback retries, a refused update,
  resuming from files after a restart, oldest job first, the update-right check, and seeding
  only default-typed Reports;
- parsing: canonical URLs, page metadata and research teams, plain descriptions, the page date
  chain and the Alignment author-block date;
- the paper rule: call-to-action links only, and how each paper target is stored;
- discovery: research listings without team pages, the sitemap in a backfill, news category
  pages skipped, the threat hub, system cards, the Alignment index and governance (redlines
  skipped, versions labeled);
- the poll: a page with a paper (two references, two files), existing Reports skipped by id,
  undated and stale items and the backfill, non-article pages, a red.anthropic.com redirect
  handled once, the renderer going down, system cards dated by their launch page or by the
  page that linked them, documents without a date, month-only dates, dead document links,
  feed papers rendered without download, and a queue failure never undoing a write.
