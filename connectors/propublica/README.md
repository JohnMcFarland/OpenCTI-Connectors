# ProPublica connector

Imports new articles from [ProPublica](https://www.propublica.org), a nonprofit
investigative newsroom, into OpenCTI. Each feed item becomes one Report with a PDF of the
article attached.

- Source: the ProPublica WordPress RSS feed (`/feed/`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** long-form US investigative journalism: government accountability, criminal
  justice, immigration, health, labor, the environment, finance and national security.
- **Analyst use:**
  - background on investigations into agencies, companies and officials;
  - timelines ("when was this first reported?");
  - sourcing finished products with a citable article URL and a preserved copy of the
    text.
- **Why a PDF:** articles are updated and pages change. The attached PDF is the article as it
  stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source
  reporting for reading, search and citation. Entity extraction, if wanted, is left to
  enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not interpret the article or add labels, entities or relationships.
- **Read the feed, never the page.** Each feed item carries the full article HTML
  (`content:encoded`), so the connector makes one request per poll and never loads article
  pages.
- **Remove the publisher's own promotion.** ProPublica embeds related-story boxes, reader
  call-outs asking for tips, reporter-contact boxes and buttons inside the article body, and
  WordPress appends "The post ... appeared first on ProPublica." These are removed before the
  PDF is made, so the PDF holds the story and nothing else.
- **A useful description.** The feed summary is often only the WordPress footer. The
  description is built as author, topics, then the summary, or the opening of the article
  when the summary is empty.
- **Podcasts out.** Podcast items are audio show notes, not articles, so they are skipped.
- **Recent only.** The kit's freshness gate (7 days) keeps the connector to new reporting.
  There is no archive backfill.
- **Idempotent.** The Report id is derived from the article URL. An article already in
  OpenCTI is skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only what is specific to ProPublica.

## What it does

On every poll the connector:

1. Fetches the RSS feed with a browser User-Agent (the origin is behind a CDN). An HTTP error,
   or a parse error with no entries, counts as a failed fetch.
2. Skips the following:
   - podcast items (a `podcast` or `podcasts` category, or `/podcast` in the URL);
   - items with no URL, no date (a year before 2000 counts as no date), or older than
     `CONNECTOR_MAX_AGE_DAYS`;
   - items already in OpenCTI.
3. For each remaining item, it cleans the article HTML from the feed (promotional blocks,
   scripts, navigation, the feed footer) and sends it to the shared `pdf-renderer` service.
   If the cleaned body holds under 200 characters of text, the PDF is made from the title
   and description with the note "Article body not available from source."
4. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds.
5. Sleeps `CONNECTOR_POLL_INTERVAL` seconds (24 hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed item title (the URL if the title is empty) |
| Published | The feed's published date, else its updated date (UTC) |
| Description | `By <author>. Topics: <categories>.` then the feed summary without the footer, or the first ~500 characters of the article when the summary is empty. At most 2,000 characters. |
| Author | Organization "ProPublica" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `propublica-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

The PDF byline carries the feed author when there is one. No labels, entities, observables
or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable, HTTP error or unparseable | The poll is skipped; the next poll tries again. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it while it is still in the feed. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Jobs wait in `/state/classify-queue`, which survives restarts, and are retried 5 minutes later (30 minutes after a classifier fallback). |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between written articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `ProPublica` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `PROPUBLICA_BASE_URL` | `https://www.propublica.org` | Site root |
| `PROPUBLICA_FEED_PATH` | `/feed/` | Feed path, appended to the base URL |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   `pdf-renderer` service must be on the same Docker network. The compose file mounts
   `../microservices` read-only and `./state` for the classify queue.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** at most the items in the feed at that moment, minus podcasts. Usually only
  the articles published since the previous poll are new.
- **First run:** only articles from the last 7 days that are still in the feed.
- **Load on the site:** one feed request per poll. Article pages are never requested.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > ProPublica.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* a "Fetched N items; M podcast items" line and a "Run complete" line.
   - *Problems:* repeated "Failed to fetch feed" or renderer errors.

### The data is right

4. **Fresh articles arrive.** Open the newest propublica.org article that is at least one poll
   interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "ProPublica", the marking is TLP:CLEAR and the external reference is the article URL.
   - The description starts with "By <author>." and lists the topics.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, without "Read More" story boxes, tip call-outs,
     reporter-contact boxes or the "appeared first on ProPublica" line.
7. **Podcasts skipped.** Find a podcast item in the feed.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work counts earlier articles as "already present" and writes no new
     Reports for them.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a day | Container stopped or crashing at start (check the log) |
| Repeated feed fetch errors | The CDN is blocking the client, or the feed path changed |
| PDFs show only the summary | The feed stopped carrying full text (`content:encoded`) |
| Promotional boxes appear in PDFs | ProPublica changed its block class names (`STRIP_SELECTORS`) |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- Only the main feed is read. Articles that never appear in it are missed.
- With a daily poll, a busy publishing day can push items out of the feed before the next
  poll. Shortening `CONNECTOR_POLL_INTERVAL` avoids this.
- The PDF is made from the feed HTML, not the live page, so images and layout follow what the
  feed carries.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live feed, writes nothing
```

The tests cover:

- date parsing;
- body cleaning (promotion removed, content kept);
- the description and the feed footer;
- the podcast filter;
- building an article from a feed entry;
- one item end to end.
