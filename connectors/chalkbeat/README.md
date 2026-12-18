# Chalkbeat connector

Imports new articles from [Chalkbeat](https://www.chalkbeat.org), a nonprofit news organization
covering schools and education policy across the United States, into OpenCTI. Each article
becomes one Report with a PDF of the article attached.

- Source: the site's own search index (the Queryly search API that the site's search box uses),
  then the article pages. Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** US schools and education policy, from national and local reporting: what happens
  in school systems, and how state and federal policy reaches them.
- **Analyst use:** keeps a searchable, dated record of what was reported and when. This is
  useful for:
  - local and state context on events that touch schools;
  - timelines ("when was this first reported?");
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** articles change or disappear. The attached PDF is the article as it stood when
  imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source reporting
  for reading, search and citation. Entity extraction, if wanted, is left to enrichment
  downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships of its own.
- **Use the site's own index.** The site runs on Arc Publishing: there is no WordPress REST API,
  and its feed and sitemaps cover only a short recent window. The Queryly search index lists the
  whole corpus newest first, so it is a complete and ordered list to read from.
- **Read only the window, keep no cursor.** Each poll reads the index newest first until an entry
  is older than the freshness window (plus one day, because index dates can trail the page date).
  Anything older could never be written, so no cursor is needed; the Report id check makes
  re-reading the window safe.
- **Plain HTTP, no browser.** Article pages are server-rendered, so a plain HTTP client reads
  them. The PDF is made by the shared `pdf-renderer` service from the cleaned article HTML.
- **The page date wins.** The page's `article:published_time` (or JSON-LD `datePublished`) is
  used; the index date only when the page has none. Undated articles are skipped.
- **Skip the publisher's own promotions.** Event invitations ("Join our virtual event", "RSVP")
  are not reporting. They are dropped by a title rule before their page is loaded.
- **Recent only.** The freshness gate (7 days) keeps the connector to new reporting. There is no
  archive backfill, so a first run or a restart never floods the platform.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI
  is skipped before any PDF is made, so re-runs neither duplicate nor re-render.
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only what is
  specific to Chalkbeat.

## What it does

On every poll the connector:

1. Reads the search index in batches of 100, newest first, until an entry is older than
   `CONNECTOR_MAX_AGE_DAYS` plus one day, a batch is short, or 10 batches (1,000 entries) have
   been read. It waits `CONNECTOR_REQUEST_DELAY` seconds between batches.
2. For each entry in that range that is not an event promotion, loads the article page and
   reads:
   - title, description and date from the `og:` meta tags, with JSON-LD filling gaps and
     `.b-headline` as the last title fallback;
   - the author names from JSON-LD, for the PDF byline;
   - the body from `.article-body-wrapper`, `.body-paragraph` or `article`, with ads,
     newsletter sign-ups, related stories, share and comment blocks, `nav`, `footer` and `aside`
     removed.
3. Skips the following:
   - event promotions (`PROMO_TITLE_RE` on the index or page title);
   - articles whose page could not be loaded, or that have no article body;
   - articles with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - articles already in OpenCTI.
4. For each remaining article, sends the cleaned HTML to `pdf-renderer`. If the text is under 200
   characters, the PDF is made from the title and summary with the note "Article body not
   available from source."
5. Writes the Report with the PDF attached, queues it for report-type classification, then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
6. Closes the work item with a summary, then sleeps `CONNECTOR_POLL_INTERVAL` seconds (24 hours
   by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title (`og:title`), else the index title, else the URL |
| Published | The page date, else the index date (UTC) |
| Description | The page `og:description`, else the index description; at most 2,000 characters |
| Author | Organization "Chalkbeat" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `chalkbeat-<slug>.pdf` |
| PDF byline | Publisher, date and the JSON-LD author names |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| First index batch fails (network, HTTP error, non-JSON) | The poll is skipped; the next poll tries again. |
| A later index batch fails | The entries already read are used. |
| Article page error, or no article body found | That article is skipped this poll and retried on the next one while it is in the window. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped; it is tried again on later polls while it is in the window. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts, and are retried (5 minutes after an error, 30 minutes after a classifier fallback). |
| Account cannot update Reports | The classify worker is not started; jobs stay queued and an error is logged. |
| TLP marking not found at startup | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Chalkbeat`, `chalkbeat` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between index batches, page loads and written Reports |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and index window (environment only; 0 or invalid means 7) |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service (environment only) |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Chalkbeat` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts when it falls back |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `CHALKBEAT_BASE_URL` | `https://www.chalkbeat.org` | Site root; prefix for site-relative index links |
| `CHALKBEAT_QUERYLY_KEY` | empty | Search key for the index; empty = the public key the site's own search box sends (built in). Set it only if the site changes its key. |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. The compose file mounts `./state` at `/state` for the classify queue.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** one or two index requests (100 entries each), plus one page load for every
  article in the 8-day range. Already-imported articles in the range are loaded again on every
  poll, because the page is read before the duplicate check.
- **New Reports:** the articles published since the previous poll.
- **Hard cap:** 1,000 index entries per poll.
- **First run:** only articles from the last 7 days.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Chalkbeat.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "Chalkbeat poll" work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup, "Queryly index reachable: N articles reported"; on each poll,
     "Fetched N items; N index entries in window, N pages loaded" and a "Run complete" line.
   - *Problems:* "Queryly index unreachable", "Index returned HTTP ..." or renderer errors.

### The data is right

4. **Fresh articles arrive.** Open the newest article on chalkbeat.org that is at least one poll
   interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "Chalkbeat", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, readable, without ads, newsletter boxes or related stories.
   - A short PDF with "Article body not available from source." means the body selectors found
     too little text.
7. **Promotions skipped.** Find a virtual-event or RSVP post on the site.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for articles already imported.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Works skipped with "Fetch failed" | The search index is unreachable, or the built-in search key no longer works (set `CHALKBEAT_QUERYLY_KEY`) |
| Many articles skipped as "no article content found" | The article layout changed (`ARTICLE_CONTENT_SELECTORS`) |
| Summary-only PDFs | The body selectors match a container with little text |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- The index is a third-party search service used with the site's public key. If the site changes
  its key or its search provider, collection stops until the key or the code is updated.
- Every article in the window is fetched again on every poll, even when it is already imported.
- The promotion rule matches titles only. A promotion with an unusual title is imported.
- An article whose page has no recognizable body is never written; it is retried until it leaves
  the window.

## Tests

```
python -m pytest -q test_main.py      # offline; no network, no OpenCTI
python main.py --dry-run              # reads the live index and pages, writes nothing
```

The tests cover:

- date parsing (ISO dates, the index timestamp, placeholder years);
- article page parsing (metadata, byline and the cleaned body);
- the promotion rule;
- the index window and the page loads;
- index failures on the first and later batches;
- the article fields and the date and title fallbacks;
- one item end to end.
