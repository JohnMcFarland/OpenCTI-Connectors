# Cofense connector

Imports new research posts from the [Cofense blog](https://cofense.com/blog), published by an
email security and phishing defense company, into OpenCTI. Each post becomes one Report with a
PDF of the live page attached.

- Source: the public Cofense RSS feed (`/feed`, the 12 newest posts). No account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- Self-contained connector. It uses the shared `microservices/` package for the PDF renderer
  client and the report-type classifier, but not the shared connector kit.

## Expected utility

- **Coverage:** phishing research from the Cofense Intelligence team and Phishing Defense
  Center: campaigns, lures, malware delivered by email, and trends.
- **Analyst use:**
  - background on phishing campaigns and delivery techniques;
  - indicator tables to read and pivot from (they are kept in the PDF);
  - citable sources, with a preserved copy of each post.
- **What it is not:** no indicators are extracted. IOC tables in a post stay in the PDF as text.
  Company news and best-practice posts are skipped.

## Design philosophy

- **Research only.** Only posts in the categories "Threat Intelligence Insights" and
  "Cybersecurity Trends" are kept. "Cofense News", "Industry Best Practices" and uncategorized
  posts are skipped before any lookup or render, because they are marketing rather than threat
  reporting.
- **One post, one Report.** The Report is a container for the source document ("what the world
  says"). Categories are used for scope only, never applied as labels.
- **Dedup from the graph, not a state file.** A post counts as imported when an External
  Reference with its URL exists and a Report cites it. This also prevents duplicates of a post
  that another connector imported earlier under the same URL.
- **Light on the platform.** At most two batched lookups per poll, one write per new post, and no
  work item for a poll with nothing new. Descriptions are capped at 2,000 characters.
- **Full text for the classifier.** The feed carries the full post, so the classifier gets the
  whole text without an extra page request.
- **Failures are sorted by cause.** A renderer outage never counts against an item; a site
  failure is retried on later polls; a page with no usable article still gets its Report,
  without a PDF.

## What it does

On every poll the connector:

1. Fetches the feed, repairs common XML faults and keeps only links on `cofense.com`.
2. Skips posts outside the two research categories, and posts older than 30 days.
3. Looks up which links are already imported (two batched queries). If the lookup fails, the
   poll is skipped.
4. Opens a work item and, for each new post:
   - sends the page URL to the shared `pdf-renderer` (`/render/url`) with the body selector
     `#blog_content .rich-content` (fallback `#blog_content`);
   - creates the External Reference and the Report with the PDF attached;
   - waits `COFENSE_REQUEST_DELAY` seconds.
5. Closes the work item with the counts, then sleeps `COFENSE_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title |
| Published | The feed date (UTC; the feed gives the day only) |
| Description | The feed summary as plain text, at most 2,000 characters |
| Author | Organization "Cofense" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The post URL |
| File | `cofense-rendered-<slug>.pdf`, with the feed author on the byline; none when the page had no usable article or the PDF was over 25 MB |
| Report type | From the classifier service when `CRUCIBLE_COLLECTOR_URL` is set; otherwise `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, post URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable or unparseable | The poll is skipped; nothing is written. |
| Dedup lookup fails | The poll is skipped. If only the second query fails, every matching reference counts as imported. |
| pdf-renderer down, busy or timed out | Retried `COFENSE_RENDER_RETRIES` times with backoff, then the poll stops; remaining items wait and are not counted against. |
| The site fails during rendering (navigation error, HTTP 408/425/429/5xx, bot challenge) | Retried on later polls, up to 5 polls. |
| No usable article (HTTP 422/403) or PDF over 25 MB | The Report is created without a PDF; a warning is logged. |
| No usable date | Skipped for the life of the process. |
| Classifier error or timeout | The Report gets `open-source-reporting`. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Cofense`, `cofense` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `COFENSE_FEED_URL` | `https://cofense.com/feed` | Comma-separated feed URLs |
| `COFENSE_POLL_INTERVAL` | `3600` | Seconds between polls |
| `COFENSE_REQUEST_DELAY` | `3` | Seconds between items |
| `COFENSE_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit |
| `COFENSE_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `COFENSE_RENDER_RETRIES` | `3` | Render attempts when the renderer is unavailable |
| `COFENSE_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `COFENSE_CONFIDENCE` | `50` | |
| `COFENSE_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `COFENSE_TLP` | `TLP:CLEAR` | |
| `COFENSE_AUTHOR_NAME` | `Cofense` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

The category filter is fixed in the code (`CATEGORY_ALLOW`); it has no setting.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. It is
   mounted read-only at `/microservices` and is required. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose -f cofense/docker-compose.yml up -d --build`.
4. Start with `COFENSE_MAX_REPORTS=3` and check the PDFs, then set it to `0`.

## Expected volume

- **Feed:** the 12 newest posts, about six weeks (as noted in the code), of which only the
  research categories are kept.
- **Typical poll:** nothing new; a few Reports a month.
- **First run:** the research posts from the last 30 days.
- **Load on the site:** one feed request per poll and one render per new post.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Cofense.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Log.** Read `docker logs opencti-connector-cofense`.
   - *Expect:* "connector started" and no repeated feed errors. Works appear only when a post is
     new.

### The data is right

3. **Research posts arrive.** Pick the newest "Threat Intelligence Insights" post on the Cofense
   blog. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report, author "Cofense", TLP:CLEAR, the post URL as external
     reference.
4. **Scope.** Pick a recent "Cofense News" post.
   - *Expect:* no Report for it.
5. **PDF.** Open the attached file.
   - *Expect:* the full post, IOC tables included.

### Nothing is duplicated

6. **Restart.** Restart the container.
   - *Expect:* no new Reports for posts already imported.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No Reports although research posts appear | Cofense renamed its categories; the fixed allow list no longer matches |
| Reports without a PDF | The page layout changed (`#blog_content .rich-content`) |
| Works in error with "pdf-renderer unavailable" | The renderer is down or not on the network |

## Known limitations

- Scope depends on Cofense's category names. A renamed category silently stops the import.
- The feed date has no time of day, so `published` is midnight UTC of that day.
- The feed author is always "Cofense", so the PDF byline names the company, not a person.
- IOCs in posts are not turned into observables.
- No archive backfill. Posts older than 30 days at first run are not imported.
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
- the category rules (allow, deny and keep) and the scope switches set for this site;
- the byline switch;
- dedup by External Reference URL, including orphan references and lookup failures;
- rendering: selectors, retries, renderer outage, site failures, no-content and oversized PDFs;
- descriptions and the classifier text;
- whole polls: idle polls, the cap, a bad item, giving up after repeated failures and the
  scroll-off warning.
