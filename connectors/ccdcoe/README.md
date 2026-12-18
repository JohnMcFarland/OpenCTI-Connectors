# NATO CCDCOE connector

Imports news, publications and the national cyber strategy database of the [NATO Cooperative
Cyber Defence Centre of Excellence](https://ccdcoe.org) (CCDCOE) into OpenCTI. Each news item,
publication or country section becomes one Report with a PDF attached.

- Source: three public pages on ccdcoe.org: `/news/{year}`, `/library/publications` and
  `/library/strategy-and-governance`. No account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** a NATO-accredited research and training centre on cyber defence:
  - news on its exercises, training and research activity;
  - research papers on cyber law, strategy, operations and technology, often with the
    publisher's own PDF;
  - the strategy database: per country, its national cyber strategies and policy documents
    and its memberships.
- **Analyst use:**
  - authoritative background on cyber norms, international law and national cyber postures;
  - which countries have published which strategy documents, and when;
  - citable sourcing for finished products, with the paper itself attached.
- **What it is not:** no indicators and no threat data. It is policy and research material for
  reading, search and citation.

## Design philosophy

- **One page or section, one Report.** A news item or publication is one Report. In the
  strategy database each country section is one Report, identified by the page URL plus the
  country as a fragment.
- **Plain HTTP only.** The site renders its pages on the server, so a plain client reads them
  and no browser is needed.
- **Honest dates.** The publications list gives only a year, and the strategy database only
  document years. A publication's month is taken from the upload path of its PDF when that path
  is in the listed year or later, because a paper dated to one year may be posted in the next.
  The stored date is the first day of the known month or year. For the freshness gate, the
  item counts from the last day of that month or year, so a paper known only by its year is
  never judged stale before the year is over.
- **Read details only when needed.** A detail page is loaded only for an item that is fresh and
  not yet in OpenCTI.
- **Keep the paper.** When a publication links its own PDF, that file is downloaded and
  attached next to the rendered page. When the renderer refuses the page, the publisher's PDF
  takes its place.
- **Skip the Centre's own promotions.** Calls for papers, registration and recruitment posts
  are not research; a title rule drops them from the news.
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only what is
  specific to CCDCOE.

## What it does

On every poll the connector:

1. Reads the news listing for this year (and for last year during the first 14 days of
   January), the publications listing and the strategy database page, `CONNECTOR_REQUEST_DELAY`
   seconds apart.
2. Turns them into items:
   - news: link, title, date (`DD.MM.YYYY`) and excerpt from each card;
   - publications: link, title, excerpt, authors, focus areas, year (and month from the PDF
     path) and the publisher's PDF link;
   - strategies: one item per country, titled `National Cyber Strategy: <country>`, with its
     memberships, document count and up to 10 document names; dated by its newest document
     year.
3. Skips the following:
   - news titles matching `CCDCOE_PROMO_EXCLUDE`;
   - items that are undated or stale under `CONNECTOR_MAX_AGE_DAYS` (7), counted from the end
     of their month or year;
   - items already in OpenCTI;
   - news and publications whose detail page cannot be read.
4. For each remaining item, makes the PDF with the shared `pdf-renderer` service from the
   detail page's article block (the country section's HTML for strategies). For a publication,
   also downloads the publisher's PDF.
5. Writes the Report with both files attached and queues it for classification, then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The detail page heading, else the listing title; `National Cyber Strategy: <country>` for strategies |
| Published | The news date; for publications and strategies the first day of the known month or year |
| Description | The listing excerpt; for publications plus "Authors: ..." and "Focus areas: ..."; for strategies the memberships and document list. At most 2,000 characters. |
| Author | Organization "NATO CCDCOE" |
| Marking | TLP:CLEAR, on the Report and on every file |
| Confidence | 75 (set in `config.yml` and the compose file; the kit default is 50) |
| External reference | The page URL, "Source page on ccdcoe.org" |
| Files | `nato-ccdcoe-<slug>.pdf` (the rendered page), plus the publisher's PDF under its own file name |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, page URL)`; for strategies the URL ends in `#<country-slug>` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| One listing unreadable | Logged; the other listings are still processed. |
| All listings unreadable | The poll is skipped; the next poll tries again. |
| A listing returns no items | A warning says the page layout may have changed. |
| Detail page unreadable | The item is skipped; the next poll retries it. |
| Publisher PDF download fails | Retried `CCDCOE_RENDER_RETRIES` times (3) with a growing wait (capped at 60 s). |
| Publisher PDF not a PDF or over 50 MB | Not attached; the Report is written without it and the failure is logged. It is not retried later. |
| Publisher PDF cannot be attached | Logged; the Report and its rendered PDF stay. |
| PDF renderer down or busy | The run stops at that item and writes nothing for it; the next poll retries it. |
| Renderer refuses the page (HTTP 403/422) | The publisher's PDF is attached in its place when there is one; otherwise the item is logged and skipped. |
| An OpenCTI error while writing | The run ends and its work is closed in error; the next poll retries. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Invalid `CCDCOE_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `NATO_CCDCOE`, `ccdcoe` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds before every page load, and between items written |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `75` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `NATO CCDCOE` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `CCDCOE_BASE_URL` | `https://ccdcoe.org` | Site root |
| `CCDCOE_RENDER_RETRIES` | `3` | Download attempts for a publisher PDF |
| `CCDCOE_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive title regex for news promotions; `off` turns it off |

Older versions read `CCDCOE_*` names for the poll interval, delay, cap, confidence, type, TLP
and author. These are ignored now; use the kit names.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project.
   `docker-compose.yml` mounts it read-only at `/microservices` and mounts `./state` for the
   classify queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** three or four listing requests, plus one detail page for each fresh item not
  yet in OpenCTI.
- **News:** the items of the last 7 days.
- **Publications:** a publication known only by its year stays fresh until 7 days after that
  year ends, so the first run imports every publication listed for the current year. One dated
  to a month by its PDF path stays fresh until 7 days after that month ends.
- **Strategies:** a country stays fresh until 7 days after the end of its newest document year,
  so the first run imports every country with a document from the current year.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > NATO_CCDCOE.
   - *Expect:* active, with "last seen" within a day.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per day, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Fetched N items; news=..., publications=..., strategies=..." and a "Run
     complete" line.
   - *Problems:* "No items found on ... (page layout changed?)" or "Could not read".

### The data is right

4. **News.** Take a news item on ccdcoe.org from the last few days. Search its title under
   Analyses > Reports.
   - *Expect:* exactly one Report, author "NATO CCDCOE", TLP:CLEAR, confidence 75, dated on the
     news date.
5. **Publication.** Open a Report for a publication that has a PDF on the site.
   - *Expect:* two files: the rendered page and the publisher's PDF. The description lists the
     authors and focus areas.
6. **Strategy.** Search `National Cyber Strategy:` under Reports.
   - *Expect:* one Report per country with a document from this year, its description listing
     memberships and document names.
7. **Promotions skipped.** Find a "call for papers" or "registration open" news post.
   - *Expect:* no Report for it.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for items already imported, and reads no detail
     pages for them.
9. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start | Invalid promotion regex, or the TLP marking not found |
| "No items found" warnings | The site's listing markup changed |
| Publications without the publisher PDF | Download failing, file over 50 MB, or no PDF link in the listing |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- **Strategy sections are captured once.** A country's Report is never updated when new
  documents are added to its section, because its id stays the same.
- **Countries without a recent document are never imported.** A section whose newest document
  year has passed (plus 7 days) is stale, including at first run.
- **Dates are coarse.** Publications and strategies carry the first day of their month or year,
  not the real publication day.
- **No backfill.** Older news, publications and strategies are not imported.
- **File names for strategies** contain the `#` fragment of the section URL.
- **Publications listing is one page.** If the site paginates it, later pages are not read.
- The promotion rule applies to news titles only.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live site, writes nothing
```

The tests cover:

- reading the news listing, the publications listing and the strategy database;
- the end of a month or year for the gate, and the detail page;
- that the Report id format is unchanged;
- the skip rules (promotions, freshness, items already present, detail page failures);
- a partial or failed listing fetch;
- downloading the publisher's PDF (retries, not a PDF, too big);
- a run that attaches the publisher's PDF;
- that items already present are neither written nor read again;
- the publisher's PDF replacing a refused page, and a download failure not being fatal.
