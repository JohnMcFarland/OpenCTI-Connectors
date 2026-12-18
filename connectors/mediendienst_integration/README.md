# Mediendienst Integration connector

Imports the German-language news stream of [Mediendienst
Integration](https://mediendienst-integration.de), a Berlin information service for journalists
on migration, integration and asylum, into OpenCTI. Each news item becomes one Report with a PDF
of the page attached. Titles and bodies are in German.

- Source: the site's news listing (`/news/`, the site has no feed and no sitemap) and the linked
  pages, public.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** German migration and asylum statistics, research summaries, expert pieces and
  fact-sheet updates, including crime statistics.
- **Analyst use:** sourced German figures and context on migration, integration and crime, for
  background and for checking claims made elsewhere. The service is supportive of integration,
  and its author description in OpenCTI says so.
- **Why a PDF:** fact sheets are evergreen pages that change over time. The PDF keeps the page
  as it stood when the update was imported.
- **What it is not:** no entities and no structured data. Events, podcasts, newsletters and
  donation items are not imported.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships of its own.
- **The listing is the only index.** The site has no RSS feed and no sitemap, so the connector
  reads the news listing cards: link, headline, kicker, section tag and time.
- **Walk only as far as needed.** The walk follows the listing's own next-page link only while
  every card on the page is inside the freshness window, up to 10 pages. Normally page 1 is
  enough.
- **Two kinds of item.** A card links either to a news article (`/news/<slug>/`) or to an
  evergreen fact-sheet page, often with a text fragment pointing at the new passage. The
  fragment is dropped, so the Report URL is the page URL. The Report keeps the card's headline
  and date; the PDF holds the whole fact sheet.
- **No self-promotion.** Events, podcasts, newsletters, donation and job items are skipped by a
  rule over the section tag, title and slug, because they carry no reporting.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI
  is skipped before any PDF is made, so re-runs neither duplicate nor re-render.
- **The poll never waits on the classifier.** Reports are written with the default type. A
  background worker asks the classifier service later and replaces the type. Jobs are files on a
  volume, so they survive restarts.
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only what is
  specific to the source, so fixes in the kit reach every kit connector at once.

## What it does

On every poll the connector:

1. Reads listing page 1, then the next page while every card is fresh (at most 10 pages,
   `CONNECTOR_REQUEST_DELAY` seconds apart). A failure on page 1 skips the poll; a later failure
   keeps the cards already read.
2. For each fresh card that is not a promotion and whose URL was not already seen this poll,
   loads the linked page and reads `og:description` and the body (the `.news-text-wrap`
   container, without side boxes, related items and embeds).
3. Skips cards with no title, promotion items, stale or undated cards, failed page loads, pages
   without a body container, and items already in OpenCTI.
4. Sends the body to the shared `pdf-renderer` for a PDF. A body under 200 characters of text
   gives a summary PDF with the note "Article body not available from source."
5. Writes the Report with the PDF attached and queues a classify job. Then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds (6 hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The card headline (German) |
| Published | The card's `<time datetime>` value |
| Description | `<kicker>: <og:description>` (either part alone when the other is missing), at most 2,000 characters |
| Author | Organization "Mediendienst Integration" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name "Mediendienst Integration", description "Source page on mediendienst-integration.de") |
| File | `mediendienst-<slug>.pdf`, where the slug is the last URL path segment |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Listing page 1 unreachable | The poll is skipped; the next poll tries again. |
| A later listing page fails | The cards already read are used. |
| Listing page 1 has no cards | Logged as a warning (the listing template may have changed). |
| One linked page fails | That item is skipped this poll and retried while it is still fresh. |
| Invalid `MEDIENDIENST_INTEGRATION_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped for this run. No Report exists, so the next poll tries it again while it is inside the window. |
| An OpenCTI error while writing | The run's work is closed in error. The loop carries on at the next poll. |
| Classifier service down or erroring | The Report keeps `open-source-reporting`. The job waits in `/state/classify-queue` and is retried after 5 minutes. |
| Classifier answers with a fallback | Retried 30 minutes later, up to `CLASSIFY_RETRIES` times, then the default type stays. |
| Connector account cannot update Reports | The classify worker is not started; jobs stay queued. The log says so at startup. |
| TLP marking not found at startup | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector. `CONNECTOR_MAX_AGE_DAYS` is read from the environment only.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Mediendienst Integration` |  |
| `CONNECTOR_SCOPE` | `mediendienst_integration` |  |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls (6 hours) |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between listing pages, page loads and articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written, once per poll interval, and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; also ends the listing walk |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` |  |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and on the file |
| `REPORT_AUTHOR_NAME` | `Mediendienst Integration` | Author Organization |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier tries when it answers with a fallback |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume) |
| `MEDIENDIENST_INTEGRATION_BASE_URL` | `https://mediendienst-integration.de` | Site root; cards linking to other hosts are ignored |
| `MEDIENDIENST_INTEGRATION_LISTING_URL` | empty | Listing URL; empty = `<base_url>/news/` |
| `MEDIENDIENST_INTEGRATION_PROMO_EXCLUDE` | `^veranstaltung$\|podcast\|newsletter\|spende\|stellenangebot\|stellenausschreibung` | Case-insensitive regex on the section tag, title and slug; `off` or empty = rule off |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices` (required) and mounts `./state` for the
   classify queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's account needs the
   right to update Reports, for the report-type step.
3. Run `python main.py --dry-run` once to see what would be written. Then start with
   `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** listing page 1 (rarely more) and one page load per fresh card, including cards
  already imported; only new items are written.
- **Per week:** the site's news stream, typically a few items.
- **First run:** items from the last 7 days only.
- **Load on the site:** one or two listing pages plus one page per fresh card, 3 seconds apart.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Mediendienst Integration.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "Mediendienst Integration poll" work per poll interval, completed with a line
     such as "Run complete: N created ..., M already present, K stale/undated, 0 refused by
     renderer".
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup, "Listing reachable: https://mediendienst-integration.de/news/ (N
     cards on page 1)"; each poll, a "Fetched N items; ..." line with the counts.
   - *Problems:* "Failed to fetch listing ...", "Listing page 1 has no cards", or "pdf-renderer
     unavailable".

### The data is right

4. **Fresh items arrive.** Open the newest item on mediendienst-integration.de/news/ that is at
   least one poll interval old. Search its headline under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches the card headline, the published date is the card's date, the
     author is "Mediendienst Integration", the marking is TLP:CLEAR and the external reference
     is the page URL without a `#` fragment.
6. **PDF.** Open the attached file.
   - *Expect:* the article body, or for a fact-sheet update the whole fact sheet, without side
     boxes.
7. **Exclusions.** Find a recent event ("Veranstaltung") card on the listing.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, some time after import
     (the worker runs in the background).

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work counts the earlier articles as "already present" and writes no new
     Reports for them.
   - Searching one article title still returns exactly one Report.
10. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists `WOULD WRITE` or `SKIP (reason)` per item and changes nothing in
     OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| "Listing page 1 has no cards" | The listing markup changed (`div.article` cards) |
| Items skipped as "no content container" | The page body container changed (`CONTENT_SELECTORS`) |
| No Report for a fact-sheet update | That fact sheet already has a Report from an earlier update (same URL) |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: items older than the window at first run are never imported.
- A fact sheet gets one Report, for its first update in OpenCTI. Later updates to the same page
  count as already present, so they are not imported and the PDF is not refreshed.
- Pages are loaded before the dedup check, so every poll reloads the pages of all fresh cards,
  including items already imported.
- The connector depends on the listing's HTML structure and pager links; a site redesign stops
  it.
- Titles and text stay in German; there is no translation.
- If the PDF upload fails after the Report is created, the Report stays without a PDF. Later
  runs see it as present and do not retry the file.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the listing and pages, writes nothing
```

The tests cover:

- parsing listing cards and their kinds;
- the pager link;
- parsing a page's body and summary;
- the promotion filter;
- the article fields and the skip reasons;
- the listing walk until a stale card, and a listing failure;
- one item end to end.
