# The Jamestown Foundation connector

Imports new articles from [The Jamestown Foundation](https://jamestown.org), a Washington, D.C.
think tank that publishes analysis on Eurasia, China and global terrorism, into OpenCTI. Each
article becomes one Report with a PDF of the article attached.

- Source: the Jamestown RSS feed (`https://jamestown.org/feed/`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** analysis of Eurasia, China and global terrorism. It is expert commentary on
  political, military and security developments rather than breaking news.
- **Analyst use:** keeps a searchable, dated record of what Jamestown published and when. This
  is useful for:
  - regional and political background for state-linked activity;
  - expert reading of military, security and leadership developments;
  - timelines and citable sourcing for finished products.
- **Why a PDF:** pages change or move. The attached PDF is the article as it stood when
  imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source analysis
  for reading, search and citation. Entity extraction, if wanted, is left to enrichment
  downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships.
- **The feed is the only open surface.** The site blocks its WordPress REST API and its XML
  sitemaps (HTTP 403, to plain clients and to browsers alike). The main RSS feed is reachable
  with a plain HTTP client and carries the full article HTML (`content:encoded`), so the
  connector makes one request per poll and never loads the article page.
- **Forward-only.** The feed is a window of recent items, not an archive, so collection starts
  when the connector is turned on. There is no backfill.
- **Take the whole feed.** Every item in the main posts feed becomes a Report. There is no
  series or category filter, and no per-series feed is read.
- **Categories are observed, not bound.** The feed's category terms are logged on each run but
  not written to the Report, its labels or its reference. This shows the full set of terms
  before any decision to use them.
- **Hourly polls.** The feed window is shallow, so it is sampled every hour to keep the margin
  wide on busy days.
- **Dedup on the Report id.** The Report id is derived from the article URL and checked before
  anything is rendered. Keying on the Report id, not the External Reference, means a crash
  between two writes never hides an article for good: the next poll finds no Report and writes
  it.
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only the
  feed-specific parts, so fixes in the kit reach every kit connector at once.

## What it does

On every poll the connector:

1. Fetches the feed (`JAMESTOWN_FEED_URL`, default `{JAMESTOWN_BASE_URL}/feed/`) with a
   browser-like User-Agent, and logs the distinct category terms it saw.
2. Skips the following:
   - items with no link;
   - items with no parseable date, or older than `CONNECTOR_MAX_AGE_DAYS` (7);
   - items already in OpenCTI.
3. For each remaining item, sends the article HTML from the feed to the shared `pdf-renderer`
   service (`/render/html`) with the title, date and URL. If the item has under 200 characters
   of text, the PDF is made from the title and summary with the note "Article body not
   available from source."
4. Writes the Report with the PDF attached and queues it for classification, then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
5. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 1 hour by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the link when empty) |
| Published | The feed `pubDate` (RFC 822), else the updated date |
| Description | The feed summary as plain text, at most 2,000 characters |
| Author | Organization "The Jamestown Foundation" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL, "Source article on jamestown.org" |
| File | `jamestown-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable or HTTP error | The poll is skipped; the next poll tries again. |
| Feed unreachable at startup | Logged as an error; the connector starts anyway. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it while it is still in the feed and fresh. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped; the next poll tries it again. |
| An OpenCTI error while writing | The run ends and its work is closed in error; the next poll retries. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts, and are retried 5 minutes later. |
| Classifier answers with its own fallback | Retried 30 minutes later, up to `CLASSIFY_RETRIES` times; then the default type stays. |
| The account cannot update Reports | The classify worker does not start; jobs stay queued. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `The Jamestown Foundation`, `jamestown` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `3600` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `The Jamestown Foundation` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `JAMESTOWN_BASE_URL` | `https://jamestown.org` | Site root |
| `JAMESTOWN_FEED_URL` | empty | Feed URL; empty = `{JAMESTOWN_BASE_URL}/feed/` |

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

- **Each poll:** at most the items in the feed window, which is set by the site. Usually only
  the articles published since the previous poll are new.
- **First run:** only articles from the last 7 days that are still in the feed.
- **Load on the site:** one feed request per poll. Article pages are never requested.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > The Jamestown Foundation.
   - *Expect:* active, with "last seen" within the hour.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "The Jamestown Foundation poll" work per hour, completed with 0
     errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Fetched N items; categories: [...]" and a "Run complete" line with counts.
   - *Problems:* repeated "Failed to fetch feed" or renderer errors.

### The data is right

4. **Fresh articles arrive.** Take the newest article on jamestown.org that is at least an
   hour old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "The Jamestown Foundation", the marking is TLP:CLEAR and the external reference is the
     article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, readable.
   - A PDF with only the summary and "Article body not available from source." means the
     feed item carried no body.
7. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for articles already imported.
9. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for hours | Container stopped, or the feed blocked (check the log) |
| Works complete, but no new Reports while the site has new articles | Feed format changed, or items skipped as undated |
| Summary-only PDFs | The feed stopped carrying `content:encoded` |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- **Burst days.** The feed window is shallow. If more articles appear between two polls than
  the window holds, the extra ones roll off and are missed without a warning. The hourly poll
  narrows this risk but does not remove it.
- **No backfill.** The REST API and sitemaps are blocked, so the archive cannot be read.
  Articles older than 7 days at first run are never imported.
- **Posts only.** Other content types on the site (briefs, reports, interviews, books) and
  per-series feeds are not read.
- **Categories are not used.** They are logged only.
- Article images in the PDF depend on the renderer reaching the publisher's image hosts.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live feed, writes nothing
```

The tests cover:

- date parsing from the feed;
- building an article from a feed entry (title, summary, body and its text);
- one item end to end through the kit, with OpenCTI and the renderer mocked.
