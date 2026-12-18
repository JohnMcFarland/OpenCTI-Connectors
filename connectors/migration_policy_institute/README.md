# Migration Policy Institute connector

Imports new research, commentary and press releases from the
[Migration Policy Institute](https://www.migrationpolicy.org) (MPI), a nonpartisan migration
policy research institute, into OpenCTI. Each article becomes one Report with a PDF of the
article attached.

- Source: the public MPI listings `/research` and `/about/newsroom`, and the article pages, read
  with a plain HTTP client. No account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** migration policy research, commentary, data-driven reports and press releases,
  including the MPI Europe and Spanish-language sub-brands. Topics include border management,
  asylum, irregular migration, smuggling, labor migration and integration.
- **Analyst use:**
  - policy and research context on migration flows and the actors around them;
  - background for products on border security and migration-related crime;
  - citable sources, with a preserved copy of the article.
- **What it is not:** no structured data or indicators. Podcasts, events, the data hub,
  multimedia and staff pages are out of scope, as are the institute's own promotion posts.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. Authors, type,
  topics and sub-brand go into the description, not into labels or entities.
- **Walk the listings, newest first.** The site has no usable feed. Each listing is read page by
  page (`?page=0, 1, 2, ...`) and the walk stops at the first page with no new article inside
  the freshness window, or after 10 pages. Each listing card gives the link and date, so only
  articles that can be new are loaded.
- **Month-only dates handled honestly.** MPI dates many reports by month ("November 2026"). Such
  a report counts as fresh until `CONNECTOR_MAX_AGE_DAYS` after the end of that month, so it is
  not missed, and its Report is dated the first of the month. The Report id check stops repeats.
- **No browser.** The pages are served to a plain HTTP client with an honest User-Agent. A 403, a
  429 or a challenge page stops all further requests for that run; nothing is worked around.
- **Load each page once.** A loaded article page is reused on the next poll instead of being
  fetched again.
- **A readable PDF either way.** The PDF is made from the cleaned body. When the body is thin
  (under 200 characters), the renderer prints the live page instead; if it refuses that page,
  the PDF is made from the title and summary.
- **Idempotent.** The Report id is derived from the article URL (no query, no trailing slash).
  An article already in OpenCTI is skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, the cap, the run
  loop and dry runs. This connector holds only what is specific to the site.

## What it does

On every run the connector:

1. Walks each listing in `MPI_LISTING_URLS`: page 0, then `?page=1`, `?page=2`, ..., waiting
   `CONNECTOR_REQUEST_DELAY` seconds between pages. It reads every listing card (link, title,
   date) and keeps in-scope URLs inside the window. Undated cards are kept, since the page may
   carry a date.
2. Loads each kept article page once (reusing pages loaded on the previous poll), waiting
   `CONNECTOR_REQUEST_DELAY` seconds between loads. It parses the title, date, content label,
   authors, topics, summary, and the body with footnotes, removing share links, cards, contact
   blocks, buttons and forms.
3. Skips unloaded pages, promotion posts (`MPI_PROMO_EXCLUDE` on the title and slug), stale or
   undated articles, articles with no text, and articles already in OpenCTI.
4. Renders the PDF with the shared `pdf-renderer`, writes the Report with the PDF attached and
   queues the report-type job.
5. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, 6 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page `h1` (else the card title) |
| Published | The card or page-header date (UTC). For a month-only date, the first of the month. |
| Description | `By <authors>. Published by <sub-brand>. Type: <label>. Topics: <topics>. <summary>`, the parts that exist, at most 2,000 characters |
| Author | Organization "Migration Policy Institute" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL ("Source article on migrationpolicy.org") |
| File | `mpi-<slug>.pdf`, with the authors on the byline |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| No listing gives a single article card | Logged as an error; the run is skipped (no work item). |
| A listing has no cards | Logged as an error ("template changed?"); the other listings are still used. |
| A later listing page fails | Logged; the pages already read are used. |
| Site refuses a request (403, 429, challenge page) | Logged as an error; no further requests that run. Articles not yet loaded are skipped and retried next run. |
| One article page fails | That article is skipped and retried next run. |
| pdf-renderer down or busy | The run stops at that article and writes nothing for it; the next run retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Jobs wait in `/state/classify-queue`, which survives restarts. |
| Invalid promotion regex | The connector refuses to start. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Migration Policy Institute`, `migration_policy_institute` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between runs |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between page loads and between items |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; also ends the listing walk |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Migration Policy Institute` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `MPI_BASE_URL` | `https://www.migrationpolicy.org` | Site root |
| `MPI_LISTING_URLS` | `/research,/about/newsroom` | Comma-separated listing paths or URLs |
| `MPI_PROMO_EXCLUDE` | built-in list | Case-insensitive regex on title and slug; empty = built-in list, `off` = no rule |

Older versions read `MPI_POLL_INTERVAL`, `MPI_REQUEST_DELAY`, `MPI_MAX_REPORTS`,
`MPI_CONFIDENCE`, `MPI_REPORT_TYPE`, `MPI_TLP`, `MPI_AUTHOR_NAME`, `MPI_PDF_RENDER_TIMEOUT`,
`MPI_PLAYWRIGHT_NAV_TIMEOUT` and `MPI_RENDER_RETRIES`. These are ignored now; use the kit names.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's account needs the right
   to update Reports, for the report-type step.
3. Run once with `CONNECTOR_DRY_RUN=true` to check that the site answers this host.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results, then set it to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each run:** usually page 0 of each listing (a walk goes deeper only when a whole page is
  inside the window), at most 10 pages per listing.
- **New Reports:** the articles published since the previous run; a few a week.
- **First run:** only articles inside the 7-day window, plus month-dated reports of the current
  month (and the previous month during its first 7 days).
- **Load on the site:** the listing pages and one GET per new article, 3 seconds apart, every 6
  hours.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Migration Policy Institute.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll interval, completed.
3. **Log.** Read `docker logs opencti-connector-migration-policy-institute`.
   - *Expect:* "Fetched N items; listing cards: ..., article pages: ..." and a "Run complete"
     line.
   - *Problems:* "Site refused" or "has no article cards".

### The data is right

4. **Fresh articles arrive.** Open the newest item on migrationpolicy.org/research that is at
   least one poll old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the description starts with "By <authors>." and lists the type and topics; the
     author is "Migration Policy Institute"; TLP:CLEAR.
   - For a report dated by month only, the published date is the first of that month.
6. **PDF.** Open the attached file.
   - *Expect:* the article body and footnotes, without share links, related cards or the media
     contact block.
7. **Out of scope.** Find a podcast or event page in the listing.
   - *Expect:* no Report for it.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next run counts imported articles as "already present" and writes none.
9. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No works for more than a day | No listing readable: the site refused the client or the template changed (check the log) |
| "Site refused" errors | Rate limit (HTTP 429) or a challenge page; a longer `CONNECTOR_REQUEST_DELAY` may help |
| Reports with summary-only PDFs | The body selectors (`.c-node__contents`) no longer match and the live page was refused |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than the window at first run are never imported.
- Month-only dates lose the day. The Report is dated the first of the month, which can be weeks
  before the real release.
- A run where the site refuses every listing writes no work item, so it looks like an idle run;
  only the log shows the error.
- The page cache holds only the last poll's pages and is lost on restart, so a restart reloads
  every page in the window.
- Only the two listings are read. Content that never appears on them is missed.
- On the first run after a start, Reports already present with only the default type are queued
  for classification again.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live site, writes nothing
```

The tests cover:

- the defaults and that the URL form keeps the earlier Report ids;
- scope rules and date parsing, including month-only dates that stay fresh for the month plus the
  window;
- listing parsing (cards only) and article parsing (body cleaned, no related-card dates);
- the listing walk stopping although featured cards repeat on every page;
- a failed fetch, a rate limit that stops every further request, and a failed article page;
- the dry-run totals, the promotion setting and a bad regex;
- sub-brands and building an article with a month-only date;
- end-to-end runs: writing, skipping existing Reports, and the thin-body path (live page, then
  summary).
