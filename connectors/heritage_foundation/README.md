# The Heritage Foundation connector

Imports new immigration and border-security pieces from [The Heritage
Foundation](https://www.heritage.org), a US conservative public policy research organization,
into OpenCTI. Each piece becomes one Report with a PDF of the article attached.

- Source: the Heritage site-wide RSS feed (`/rss`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** Heritage commentary, reports and analysis on immigration, asylum, border
  security, enforcement and related US policy. Pieces filed under other topics are included
  when their title is about immigration.
- **Analyst use:**
  - tracking the policy positions and proposals of an influential US think tank;
  - background and timelines on US immigration and border policy debates;
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** web pages change or disappear. The attached PDF is the article as it stood
  when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured data. It is advocacy and policy
  analysis for reading, search and citation. The connector keeps the source's own framing and
  does not judge it.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not interpret the article or add labels, entities or relationships of its own.
- **Read the feed, never the pages.** Each feed item carries the full article HTML. The
  article pages refuse automated clients and the feed does not, so the connector makes one
  request per poll and never loads an article page.
- **Topic scope from the URL, with a title safety net.** The site has no per-topic feed.
  Heritage URLs have the form `/<topic>/<type>/<slug>`, so an item is kept when its topic
  segment is `immigration` or `border-security`. A title regex of immigration terms also keeps
  pieces filed under another topic.
- **Skip the publisher's own promotions.** Events, videos, podcasts, explainers, press pages,
  fundraising and job notices are dropped by a title/URL regex, because they are not analysis.
- **Identify the client.** Requests carry an identifying User-Agent, not a browser one.
- **Recent only.** A freshness gate (7 days) keeps the connector to new reporting. There is
  no archive backfill, so a first run or a restart never floods the platform.
- **Idempotent.** The Report id is derived from the article URL (query string and fragment
  removed). An article already in OpenCTI is skipped before any PDF is made.
- **Fail closed on bad settings.** An invalid scope or promotion regex stops the connector at
  start instead of silently importing everything.
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only what is
  specific to Heritage.

## What it does

On every poll the connector:

1. Fetches the feed. A network error, a non-200 status or a response whose content type is
   not XML or RSS counts as a failed fetch.
2. Keeps the items in scope: topic segment in `HERITAGE_FOUNDATION_TOPICS`, or title matching
   `HERITAGE_FOUNDATION_TITLE_SCOPE`. Items out of scope are dropped before any other step.
3. Skips the following:
   - publisher promotions matching `HERITAGE_FOUNDATION_PROMO_EXCLUDE` (title or URL path);
   - items with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - items already in OpenCTI.
4. For each remaining item, sends the feed's article HTML to the shared `pdf-renderer`
   service, with the title, author, date and source URL. If the item has under 200 characters
   of text, the PDF is made from the title and summary with the note "Article body not
   available from source".
5. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds
   before the next item.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 6 hours in `config.yml`.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the URL when the title is empty) |
| Published | The feed `pubDate` (or the updated date when there is none) |
| Description | The first paragraph of the article, at most 600 characters |
| Author | Organization "The Heritage Foundation" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL, without query string or fragment |
| File | `heritage-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type from the title, summary and article text. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

The feed's author, when present, is printed on the PDF byline. No labels, entities,
observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable, non-200, or not a feed | The poll is skipped; the next poll tries again. |
| PDF renderer down or busy | The run stops at that item and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That item is logged and skipped; it is tried again on the next poll while it is fresh. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts, and are retried (5 minutes after an error, 30 minutes after a classifier fallback, up to `CLASSIFY_RETRIES` times). |
| Connector account cannot update Reports | The classify worker does not start; jobs stay queued and an error is logged. |
| Invalid scope or promotion regex | The connector refuses to start and says why. |
| TLP marking not found | The connector refuses to start. |
| Feed unreachable at start | Logged as an error; the connector still starts and retries on each poll. |

## Settings

Environment variables override `config.yml`. An empty variable falls back to the default. The
kit settings have the same names in every kit connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `The Heritage Foundation`, `heritage_foundation` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls (set in `config.yml`; the kit default is 3600) |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between Reports |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `The Heritage Foundation` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `HERITAGE_FOUNDATION_BASE_URL` | `https://www.heritage.org` | Site root |
| `HERITAGE_FOUNDATION_FEED_URL` | `{base_url}/rss` | Feed URL |
| `HERITAGE_FOUNDATION_TOPICS` | `immigration,border-security` | URL topic segments kept, comma-separated; `off` = no topic rule |
| `HERITAGE_FOUNDATION_TITLE_SCOPE` | immigration terms (see `config.yml`) | Case-insensitive title regex for pieces under other topics; `off` turns it off |
| `HERITAGE_FOUNDATION_PROMO_EXCLUDE` | event, media and job terms (see `config.yml`) | Case-insensitive regex on title and URL path; `off` turns it off |
| `HERITAGE_FOUNDATION_USER_AGENT` | an identifying connector User-Agent | HTTP User-Agent for the feed request |

With both the topic rule and the title rule off, every feed item is in scope.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`; it is required. The `pdf-renderer`
   service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. The compose file mounts `./state` at `/state` for the classify queue.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** the feed holds about the 20 newest items site-wide, across all topics. Only
  the immigration and border-security share of them is kept, so most polls write nothing or a
  handful of Reports.
- **First run:** only in-scope items from the last 7 days.
- **Load on the site:** one feed request per poll, plus one at start. Article pages are never
  requested.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > The Heritage Foundation.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Feed reachable at ...: N items" at start, then per poll a "Fetched N items; M
     feed items, N in scope (topics ...; title rule on)" line and a "Run complete" summary.
   - *Problems:* "returned HTTP 403" or "not a feed" (the site now blocks the feed client).

### The data is right

4. **Fresh articles arrive.** Open the newest piece on heritage.org/immigration that is at
   least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "The Heritage Foundation", the marking is TLP:CLEAR and the external reference is the
     article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text with the author on the byline.
   - A PDF with only the title and summary means the feed item had almost no body text.
7. **Scope.** Find a recent Heritage piece on another topic (for example the economy) with no
   immigration terms in its title.
   - *Expect:* no Report for it.
8. **Promotions skipped.** Find an event or podcast item in the feed.
   - *Expect:* no Report for it.
9. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within a few minutes of
     import.

### Nothing is duplicated

10. **Re-run.** Restart the container.
    - *Expect:* the next work writes no Reports for articles already imported.
    - Searching one article title still returns exactly one Report.
11. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a day | Container stopped or crashing at start (bad regex, missing marking) |
| Works complete, but never any Reports | Feed blocked or changed, or the URL topic segments changed so nothing is in scope |
| Reports with summary-only PDFs | The feed stopped carrying the full article HTML |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- The feed holds only about 20 items site-wide. On a very busy stretch, in-scope items can
  drop off the feed between 6-hourly polls; shortening `CONNECTOR_POLL_INTERVAL` avoids this.
- Scope depends on the URL topic segment and on title words. An immigration piece filed under
  another topic with no matching word in its title is missed.
- The connector depends on the feed carrying the full article. If the feed is cut to
  summaries, the PDFs become summaries too; article pages are never loaded as a fallback.
- Promotions are counted as "stale/undated" in the run summary.
- A renderer refusal (403/422) is not remembered; the item is rendered again on every poll
  while it is fresh.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live feed, writes nothing
```

The tests cover:

- feed parsing and the topic taken from the URL;
- the scope filter (topic rule and title rule);
- the promotion filter;
- that a poll keeps only the in-scope items;
- the article fields;
- the skip reasons;
- one item end to end.
