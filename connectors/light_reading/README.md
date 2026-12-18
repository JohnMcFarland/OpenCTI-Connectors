# Light Reading connector

Imports new articles from [Light Reading](https://www.lightreading.com), a news and analysis
outlet on the global telecom industry, into OpenCTI. Each article becomes one Report with a
PDF of the live page attached.

- Source: the public Light Reading RSS feed (`/rss.xml`, the latest 50 items). No account
  needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every 30 minutes by default.
- Output: Report containers only (no entities, observables or relationships).
- Self-contained connector. It uses the shared `microservices/` package for the PDF renderer
  client and the report-type classifier, but not the shared connector kit.

## Expected utility

- **Coverage:** telecom operators and vendors, 5G, broadband and fiber, cable, satellite,
  optical networks, data centers, telecom finance and policy, and people moves. It includes the
  daily "Eurobites" roundup, the weekly "The Buildout" column and opinion pieces.
- **Analyst use:**
  - background on carriers, network buildouts, mergers and spectrum policy;
  - context for incidents and supply-chain questions that involve telecom companies;
  - timelines and citable sources, with a preserved copy of each article.
- **What it is not:** no indicators and no structured data. It is trade press for reading,
  search and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document ("what the
  world says"). No labels or entities are added.
- **Keep everything.** Every section of the feed is in scope, roundups and opinion included,
  because the whole site is telecom reporting.
- **A shorter poll.** The feed holds about 8 days at about 6 items a day. A 30-minute poll keeps
  well inside it.
- **Author on the PDF.** The feed names the writer (`dc:creator`), so the PDF byline carries it.
- **Dedup from the graph, not a state file.** An article counts as imported when an External
  Reference with its URL exists and a Report cites it. This also prevents duplicates of an
  article another connector already imported under the same URL.
- **Light on the platform.** At most two batched lookups per poll, one write per new article,
  and no work item for a poll with nothing new. Descriptions are capped at 2,000 characters.
- **Failures are sorted by cause.** A renderer outage never counts against an item; a site
  failure is retried on later polls; a page with no usable article still gets its Report,
  without a PDF.

## What it does

On every poll the connector:

1. Fetches the feed, repairs common XML faults and keeps only links on `www.lightreading.com`.
2. Skips items older than 30 days.
3. Looks up which links are already imported (two batched queries). If the lookup fails, the
   poll is skipped.
4. Opens a work item and, for each new article:
   - sends the page URL to the shared `pdf-renderer` (`/render/url`) with the body selector
     `.ArticleBase-BodyContent`, removing in-body "Related" links, share buttons, the author box
     and the subscribe footer;
   - creates the External Reference and the Report with the PDF attached;
   - waits `LIGHT_READING_REQUEST_DELAY` seconds.
5. Closes the work item with the counts, then sleeps `LIGHT_READING_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The article title |
| Published | The feed date (UTC) |
| Description | The feed summary as plain text, at most 2,000 characters |
| Author | Organization "Light Reading" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `light_reading-rendered-<slug>.pdf`, with the writer on the byline; none when the page had no usable article or the PDF was over 25 MB |
| Report type | From the classifier service when `CRUCIBLE_COLLECTOR_URL` is set; otherwise `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable or unparseable | The poll is skipped; nothing is written. |
| Dedup lookup fails | The poll is skipped. If only the second query fails, every matching reference counts as imported. |
| pdf-renderer down, busy or timed out | Retried `LIGHT_READING_RENDER_RETRIES` times with backoff, then the poll stops; remaining items wait and are not counted against. |
| The site fails during rendering (navigation error, HTTP 408/425/429/5xx, bot challenge) | Retried on later polls, up to 5 polls. |
| No usable article (HTTP 422/403) or PDF over 25 MB | The Report is created without a PDF; a warning is logged. |
| No usable date | Skipped for the life of the process. |
| Classifier error or timeout | The Report gets `open-source-reporting`. |
| TLP marking not found | The connector refuses to start. |
| None of the feed items were already imported | A warning: items may have scrolled off the feed. |

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Light Reading`, `light_reading` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `LIGHT_READING_FEED_URL` | `https://www.lightreading.com/rss.xml` | Comma-separated feed URLs |
| `LIGHT_READING_POLL_INTERVAL` | `1800` | Seconds between polls |
| `LIGHT_READING_REQUEST_DELAY` | `3` | Seconds between items |
| `LIGHT_READING_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit |
| `LIGHT_READING_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `LIGHT_READING_RENDER_RETRIES` | `3` | Render attempts when the renderer is unavailable |
| `LIGHT_READING_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `LIGHT_READING_CONFIDENCE` | `50` | |
| `LIGHT_READING_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `LIGHT_READING_TLP` | `TLP:CLEAR` | |
| `LIGHT_READING_AUTHOR_NAME` | `Light Reading` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. It is
   mounted read-only at `/microservices` and is required. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose -f light_reading/docker-compose.yml up -d --build`.
4. Start with `LIGHT_READING_MAX_REPORTS=3` and check the PDFs, then set it to `0`.

## Expected volume

- **Feed:** 50 items, about 8 days (about 6 a day, as noted in the code).
- **Typical poll:** zero to a few new articles; about 6 Reports a day.
- **First run:** the whole feed (all 50 items are inside the 30-day window).
- **Load on the site:** one feed request per poll and one render per new article.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Light Reading.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Works.** Open the connector's works.
   - *Expect:* several works a day, completed.
3. **Log.** Read `docker logs opencti-connector-light-reading`.
   - *Expect:* "Feed returned 50 items, M new: ..." lines.

### The data is right

4. **Fresh articles arrive.** Pick a Light Reading article from today that is at least one poll
   old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report, author "Light Reading", TLP:CLEAR, the article URL as external
     reference.
5. **PDF.** Open the attached file.
   - *Expect:* the article text with the writer's name on the byline, and no "Related:" links,
     share bar or subscribe footer.

### Nothing is duplicated

6. **Restart.** Restart the container.
   - *Expect:* the next poll writes nothing for articles already imported.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No works for hours on a weekday | Container stopped, or the feed is failing (check the log) |
| Reports without a PDF | The article layout changed (`.ArticleBase-BodyContent`) |
| Works in error with "pdf-renderer unavailable" | The renderer is down or not on the network |
| Warning that no feed item was already imported | A long outage; articles scrolled off the 50-item feed |

## Known limitations

- No archive backfill. Only the feed's 50 items are ever seen; an outage longer than about 8 days
  loses articles.
- The feed has no categories. The site section is only visible in the URL path.
- Some short news briefs have no writer; their PDFs carry no author.
- Permanent skips and retry counts are lost on restart.
- There is no dry-run mode.
- The code carries unused discovery modes shared with sibling connectors; only the feed mode is
  used.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

The tests cover:

- feed parsing, merging and failing feeds;
- link handling, XML repair and date parsing;
- the scope rules on real titles from the feed (all kept);
- the byline switch (the writer on the PDF);
- dedup by External Reference URL, including orphan references and lookup failures;
- rendering: selectors, retries, renderer outage, site failures, no-content and oversized PDFs;
- descriptions and the classifier text;
- whole polls: idle polls, the cap, a bad item, giving up after repeated failures and the
  scroll-off warning.
