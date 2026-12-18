# The Diplomat connector

Imports new articles from [The Diplomat](https://thediplomat.com), an Asia-Pacific current
affairs magazine, into OpenCTI. Each article becomes one Report with a PDF of the live article
page attached.

- Source: The Diplomat RSS feed (`/feed/`, then `/feed/?paged=N` for older pages), public, no
  account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** security, diplomacy, politics, economy, environment and society across the
  Asia-Pacific: China and Taiwan, the Korean Peninsula, Japan, South and Southeast Asia,
  Central Asia and the Pacific islands.
- **Analyst use:** keeps a searchable, dated record of what the regional press reported and
  when. This is useful for:
  - background on regional disputes, elections, military moves and alliances;
  - timelines ("when was this first reported?");
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** articles change or disappear behind paywalls and redesigns. The attached PDF
  is the article as it stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source
  reporting for reading, search and citation. Entity extraction, if wanted, is left to
  enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not interpret the article or add labels, entities or relationships of its own.
- **The feed lists, the renderer reads.** The feed gives the URL, title, author, date and a
  one-sentence excerpt. It has no article text, so the shared `pdf-renderer` loads and prints
  the live page. The connector itself requests nothing but the feed and needs no browser.
- **Walk the feed pages, then stop.** One feed page holds 96 items. The connector reads pages
  until one holds no article inside the freshness window, because everything after it is
  older still. A hard cap of `THE_DIPLOMAT_MAX_FEED_PAGES` pages bounds a run.
- **Articles only.** Podcasts, videos, photo essays and the publisher's own magazine, hiring,
  event and subscription posts are not reporting, so they are skipped by URL and by a
  title/slug rule that can be changed in settings. A bad rule stops the connector at start
  instead of silently matching nothing.
- **Recent only.** A freshness gate (7 days) keeps the connector to new reporting. There is
  no archive backfill, so a first run or a restart never floods the platform.
- **Idempotent.** The Report id is derived from the article URL (with a trailing slash, the
  same form earlier versions used). An article already in OpenCTI is skipped before any PDF
  is made, so re-runs neither duplicate nor re-render.
- **Kit first.** The shared kit handles everything common to Report connectors: writing,
  PDFs, report type, freshness, caps, the run loop and dry runs. This connector holds only
  what is specific to The Diplomat, so fixes in the kit reach every kit connector at once.

## What it does

On every poll the connector:

1. Reads feed page 1, then page 2, 3, ... (`CONNECTOR_REQUEST_DELAY` seconds apart). It stops
   after the first page with no new article inside the freshness window, at a page that
   fails, or after `THE_DIPLOMAT_MAX_FEED_PAGES` pages (5). A URL seen on an earlier page is
   not counted twice.
2. Skips the following:
   - URLs under `/category/podcast`, `/category/videos`, `/category/video`,
     `/category/photo-essay`, `/photo-essays/` and `/the-pulse/`;
   - posts whose title or URL slug matches `THE_DIPLOMAT_PROMO_EXCLUDE` (magazine, hiring and
     podcast notices, Diplomat Risk Intelligence, webinars, "register now", subscription
     sales);
   - items with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - items already in OpenCTI.
3. For each remaining item, sends the article URL to the shared `pdf-renderer`
   (`POST /render/url`, generic article extraction) for a PDF of the live page.
4. Writes the Report, attaches the PDF, queues the report-type job, then waits
   `CONNECTOR_REQUEST_DELAY` seconds before the next item.
5. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The article title |
| Published | The feed's publish date (else its updated date), UTC |
| Description | `By <author>. <feed excerpt>`. At most 2,000 characters. |
| Author | Organization "The Diplomat" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL ("Source article on thediplomat.com") |
| File | `the-diplomat-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. The classifier reads only the description above. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed page 1 unreachable, HTTP error or unparseable | The poll is skipped; the next poll tries again. |
| A later feed page fails | The walk ends there and the items already read are processed. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped; it is tried again on the next poll. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| The account cannot update Reports | The classify worker does not start (logged as an error); jobs stay queued. |
| Invalid `THE_DIPLOMAT_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between feed pages and between articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate (environment only) |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `The Diplomat` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume) |
| `THE_DIPLOMAT_BASE_URL` | `https://thediplomat.com` | |
| `THE_DIPLOMAT_MAX_FEED_PAGES` | `5` | Most feed pages read per poll (96 items each) |
| `THE_DIPLOMAT_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on the title and the URL slug (hyphens read as spaces); `off` turns it off; an empty value falls back to the default |

Older versions read `THE_DIPLOMAT_POLL_INTERVAL`, `_REQUEST_DELAY`, `_MAX_REPORTS`,
`_CONFIDENCE`, `_REPORT_TYPE`, `_TLP` and `_AUTHOR_NAME`. These are ignored now; use the kit
names.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Keep the `./state` volume: it holds the classify queue.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** at most 5 feed pages of 96 items. Page 2 is read whenever page 1 holds any
  article from the last 7 days, so most polls read at least two pages. New Reports are the
  articles published since the previous poll, about one day's output.
- **First run:** every article from the last 7 days that the first 5 feed pages reach.
- **Load on the site:** one request per feed page read, plus one page load per new article by
  the renderer.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > The Diplomat.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "The Diplomat poll" work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Fetched N items; feed pages: M", then "Run complete: X created, Y already
     present, Z stale/undated, W refused by renderer".
   - *Problems:* "Feed page 1 failed", or "Stopped: pdf-renderer unavailable".

### The data is right

4. **Fresh articles arrive.** Open the newest article on thediplomat.com that is at least one
   poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the description
     starts "By <author>.", the author is "The Diplomat", the marking is TLP:CLEAR and the
     external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, readable. A paywall notice or a page of site chrome
     means the generic extraction did not find the article.
7. **Skips.** Find a podcast, video or magazine-promotion post in the feed.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within a few minutes
     of import.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work counts the imported articles as "already present" and writes no
     new Reports for them. Searching one article title still returns exactly one Report.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write or skip and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a day | Container stopped or crashing at start (check the log, e.g. a bad promo regex) |
| Works complete, but no new Reports while the site has new articles | Feed page 1 failing, or every item skipped as stale (check the run summary) |
| Many "refused by renderer" | The site blocks the renderer, or the page layout no longer has a recognizable article |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- The description and the classifier input are only the feed excerpt (one sentence). The full
  text exists only in the PDF.
- The PDF depends on the renderer's generic article extraction. A paywalled or unusual page
  can give a thin PDF.
- The Report is written before the PDF is attached. If the attach call fails, the Report
  stays without a PDF and later polls count it as present, so it is not retried.
- `CONNECTOR_MAX_AGE_DAYS` is read from the environment only, not from `config.yml`. A value
  of 0 or less means the default (7), not "no limit".

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live feed, writes nothing
```

The tests cover:

- the URL form and Report id, which match earlier versions;
- HTML stripping;
- the feed-page walk: stopping at a stale page, the page cap and page failures;
- article fields (title, date, description, byline);
- the skip rules and the promotion setting (including `off` and a bad regex);
- a full run through the kit with a fake OpenCTI.

The full-run test imports `microservices/test_report_connector.py`, which is not in this
repository, so that one test fails here; the others pass.
