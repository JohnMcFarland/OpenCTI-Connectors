# Anthropic OpenCTI connector

External-import connector that ingests Anthropic's publications as **container-only Reports**, one per document. Each Report carries the page and its linked paper (PDF plus External Reference).

## Surfaces

Each surface can be switched off with `ANTHROPIC_SURFACES`. Counts are as of 2026-12-03.

| Name | Source | How found | Date |
|---|---|---|---|
| `threat_intelligence` | Reports linked from `anthropic.com/threat-intelligence` | Hub links | Page meta; the September 2026 report has a month date in its title |
| `research` | `anthropic.com/research` (227), plus `/engineering`, `/science` and team pages | Listing pages; backfill from `sitemap.xml` | `article:published_time` |
| `news` | `anthropic.com/news` (284), category pages excluded | Listing; backfill from `sitemap.xml` | `article:published_time` |
| `system_cards` | `anthropic.com/system-cards` (PDFs) | Page links, redirects resolved | The launch page (`/news/<model>`, `/<model>`), else the earliest dated page that linked the PDF in the same poll, else a date in the PDF's title block |
| `transformer_circuits` | `transformer-circuits.pub` (57) | Atom feed | Feed `<updated>` |
| `alignment` | `alignment.anthropic.com` (~70) | Index links `YYYY/slug/` | The post's author block, else the index's month heading |
| `governance` | `/transparency`, `/policy`, `/responsible-scaling-policy` | Subpages and asset PDFs; redlines skipped | Page meta. For PDFs: the page that linked it, else a date in the PDF's title block |

`red.anthropic.com` posts redirect to `/research` or `/news`, so those surfaces already cover them. The one exception is its live CVD dashboard, which is skipped.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, canonical URL)`. For PDF documents the canonical URL is the final PDF URL, so a revised document becomes a new Report.
- **Author:** `createdBy` is the Organization "Anthropic". **Marking:** TLP:CLEAR on the Report and on every file. **Confidence:** 50.
- **Published date:** the document's own date. Undated documents are skipped, never stamped with the ingestion time. A date taken at month precision is stated in the description.
  - Dates are never taken from the body text: the live run showed body dates are often update notes or citations ("Update (July 2026)").
  - Dead document links, such as an old RSP URL that now redirects to the homepage, are logged and skipped.
- **`report_types`:** `open-source-reporting` at write time, then the classifier service's type when one is configured (see below).
- **External References:** the document, then the paper. For PDF documents, also the URL it was linked as and the listing page.
- **Files:**
  - `anthropic-<slug>.pdf` is the rendered page, capped at 25 MB;
  - `anthropic-<slug>-paper.pdf` is the paper, capped at 100 MB;
  - a PDF document is attached as `anthropic-<surface>-<slug>.pdf`.
- **Description:** "Team: X." first when the page names a research team, then `og:description` or the feed summary. Plain text, no live links, at most 2,000 characters.
- **No labels, no entities, no relationships.**

## The paper rule

The paper is the first link whose whole text is a call to action: "Read the paper", "Read the technical report", "Read the report", "Full paper", "Full post and appendices", "Read in PDF", "See the PDF", "PDF" or "Download report". Citations, system-card mentions and appendix anchors such as `#page=21` are never taken.

| Link target | What is stored |
|---|---|
| Anthropic asset-host PDF | That PDF |
| `arxiv.org/abs/<id>` | `arxiv.org/pdf/<id>` |
| `transformer-circuits.pub`, `alignment.anthropic.com` | The page, rendered |
| Another host | The External Reference only |

## Dedup

- A document is skipped when a Report with its deterministic ID already exists. The check is never made by External Reference URL, because a paper URL can legitimately be a reference on another Report.
- Within a poll, a URL reached from two surfaces (a threat report on both the hub and `/news`) is processed once.
- The connector state holds `backfill_completed`, `last_run` and `classify_seeded`. The only local files are the classify queue (below).

## Report type (asynchronous classification)

- **Write first:** each Report is written at once with `ANTHROPIC_REPORT_TYPE` (`open-source-reporting`). The poll never waits on the classifier.
- **Then queue:** a job is added to the queue at `ANTHROPIC_CLASSIFY_QUEUE_DIR` (`/state/classify-queue`, on the `./state:/state` volume). There is one JSON file per Report, and the files survive restarts.
- **The worker:** one background worker asks the classifier service (`CRUCIBLE_COLLECTOR_URL`, endpoint `/classify`) about one job at a time.
  - It waits as long as the classifier takes. The only guards are a 10 s connect timeout and a 2-hour read guard.
  - When the classifier returns a different type, the worker replaces `report_types` on the Report. Each change is logged as `classified <url>: open-source-reporting -> <type>`.
  - If the classifier cannot be reached, the job waits 5 minutes and is tried again.
  - If the classifier itself falls back, the job is tried up to `ANTHROPIC_CLASSIFY_RETRIES` times (3), 30 minutes apart. After that the default type stays.
- **Needs update rights:** the worker needs the account to be able to update Reports (KNOWLEDGE_KNUPDATE). If it can't, the worker does not start and an error is logged. Jobs stay queued.
- **Existing Reports:** on the first start with this feature, Reports this author already wrote with the default type are queued once (`classify_seeded`).
- **Queue depth:** after every poll the log reports `classify queue: N pending, M done since start`.
- **Without a classifier:** with no `CRUCIBLE_COLLECTOR_URL`, nothing is queued and Reports keep the default type.

## Backfill

- **To run it:** set `ANTHROPIC_BACKFILL=true` for the first start, at a quiet time. That poll reads the full catalogue (the sitemap for research and news) with the freshness gate off. It takes about 3 to 5 hours for about 720 documents.
- **When it's recorded as done:** `backfill_completed` is set only if the renderer stayed up. Otherwise the next poll runs the backfill again; documents already written are skipped by ID.
- **After the backfill:** polls run every 6 hours and are forward-only (`CONNECTOR_MAX_AGE_DAYS=30`).

## Running and tests

```
python -m pytest -q tests                                        # offline, 41 tests
cd src && python main.py --dry-run --limit 3                     # live discovery, writes nothing
cd src && python main.py --dry-run --backfill                    # whole catalogue, writes nothing
```

The dry run fetches listing pages, articles and PDF documents (to date them). It never renders anything and never contacts OpenCTI.

## Deployment

- **Location:** the connector folder sits next to the shared `microservices/` folder in the compose project of the OpenCTI host.
- **Configuration:** a local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`, `OPENCTI_TOKEN` (the `[C]Anthropic` service account), `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- **Mounts:** the shared `microservices/` folder read-only at `/microservices`, and a writable `state/` folder at `/state` for the classify queue.

## Known limits

- **Living pages** (the Transparency Hub model report, for example) are captured once. A later edit at the same URL is not re-ingested.
- **System cards with no launch page** are dated from the first date printed in the PDF, at month or day precision. If there is none, the card is skipped.
- **Anthropic's class names are hashed.** The connector depends only on tags, meta tags, the Team list item and link texts, so a redesign that changes those needs a fix.
