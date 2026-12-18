# Intel 471 Blog connector

Imports new posts from the free [Intel 471 blog](https://www.intel471.com/blog), published by a
cyber threat intelligence provider, into OpenCTI. Each post becomes one Report with a PDF of the
live page attached.

- Source: the public Intel 471 blog RSS feed (`/blog/feed`, 50 items). No account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- Self-contained connector. It uses the shared `microservices/` package for the PDF renderer
  client and the report-type classifier, but not the shared connector kit.

## Expected utility

- **Coverage:** cybercrime research: threat actor and malware write-ups, "Emerging Threat"
  summaries, threat-hunting case studies, and a few product announcements.
- **Analyst use:**
  - background on criminal groups, malware families and underground trends;
  - leads for hunting and for enrichment by other sources;
  - citable sources, with a preserved copy of each post.
- **What it is not:** not Intel 471's paid intelligence. "Emerging Threat" posts are short
  public summaries that end in a link to a gated report; only the summary is captured. No
  indicators or entities are extracted.

## Design philosophy

- **One post, one Report.** The Report is a container for the source document ("what the world
  says"). No labels or entities are added.
- **Keep everything.** The blog is free and mostly substantive, so product announcements are
  kept rather than filtered by a fragile rule.
- **Dedup from the graph, not a state file.** A post counts as imported when an External
  Reference with its URL exists and a Report cites it. This also prevents duplicates of a post
  another connector already imported under the same URL.
- **Light on the platform.** At most two batched lookups per poll, one write per new post, and no
  work item for a poll with nothing new. Descriptions are capped at 2,000 characters.
- **Real dates only.** `published` is the feed's date. An item with no usable date is skipped.
- **Failures are sorted by cause.** A renderer outage never counts against an item; a site
  failure is retried on later polls; a page with no usable article still gets its Report,
  without a PDF.

## What it does

On every poll the connector:

1. Fetches the feed, repairs common XML faults and keeps only links on `www.intel471.com`.
2. Skips items older than 30 days.
3. Looks up which links are already imported (two batched queries). If the lookup fails, the
   poll is skipped.
4. Opens a work item and, for each new post:
   - sends the page URL to the shared `pdf-renderer` (`/render/url`) with the body selector
     `main.max-w-content` (fallback `.rich-text`);
   - creates the External Reference and the Report with the PDF attached;
   - waits `INTEL471_REQUEST_DELAY` seconds.
5. Closes the work item with the counts, then sleeps `INTEL471_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title |
| Published | The feed date (UTC) |
| Description | The feed description as plain text, at most 2,000 characters |
| Author | Organization "Intel 471" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The post URL |
| File | `intel471-rendered-<slug>.pdf`; none when the page had no usable article or the PDF was over 25 MB |
| Report type | From the classifier service when `CRUCIBLE_COLLECTOR_URL` is set; otherwise `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, post URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable or unparseable | The poll is skipped; nothing is written. |
| Dedup lookup fails | The poll is skipped. If only the second query fails, every matching reference counts as imported. |
| pdf-renderer down, busy or timed out | Retried `INTEL471_RENDER_RETRIES` times with backoff, then the poll stops; remaining items wait and are not counted against. |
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Intel 471 Blog`, `intel471` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `INTEL471_FEED_URL` | `https://www.intel471.com/blog/feed` | Comma-separated feed URLs |
| `INTEL471_POLL_INTERVAL` | `3600` | Seconds between polls |
| `INTEL471_REQUEST_DELAY` | `3` | Seconds between items |
| `INTEL471_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit |
| `INTEL471_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `INTEL471_RENDER_RETRIES` | `3` | Render attempts when the renderer is unavailable |
| `INTEL471_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `INTEL471_CONFIDENCE` | `50` | |
| `INTEL471_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `INTEL471_TLP` | `TLP:CLEAR` | |
| `INTEL471_AUTHOR_NAME` | `Intel 471` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. It is
   mounted read-only at `/microservices` and is required. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose -f intel471/docker-compose.yml up -d --build`.
4. Start with `INTEL471_MAX_REPORTS=3` and check the PDFs, then set it to `0`.

## Expected volume

- **Feed:** 50 posts spanning almost a year (about one post a week, as noted in the code).
- **Typical poll:** nothing new; about one Report a week.
- **First run:** only the posts from the last 30 days, a handful.
- **Load on the site:** one feed request per poll and one render per new post.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Intel 471 Blog.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Log.** Read `docker logs opencti-connector-intel471`.
   - *Expect:* "connector started" and no repeated feed errors. Works appear only when a post is
     new.

### The data is right

3. **Fresh posts arrive.** Pick the newest post on the Intel 471 blog. Search its title under
   Analyses > Reports.
   - *Expect:* exactly one Report, author "Intel 471", TLP:CLEAR, the post URL as external
     reference.
4. **PDF.** Open the attached file.
   - *Expect:* the post body without the hero banner or site navigation. For an "Emerging
     Threat" post, the public summary only.

### Nothing is duplicated

5. **Restart.** Restart the container.
   - *Expect:* no new Reports for posts already imported.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Reports without a PDF | The page layout changed (`main.max-w-content`) |
| Works in error with "pdf-renderer unavailable" | The renderer is down or not on the network |
| Known post missing | It was older than 30 days at first run |

## Known limitations

- No archive backfill. Posts older than 30 days at first run are not imported, although the feed
  holds almost a year.
- Gated reports are not captured, only their public summaries.
- The feed has no author or categories.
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
- the scope rules on real titles from the feed (all kept, product posts included);
- dedup by External Reference URL, including orphan references and lookup failures;
- rendering: selectors, retries, renderer outage, site failures, no-content and oversized PDFs;
- descriptions and the classifier text;
- whole polls: idle polls, the cap, a bad item, giving up after repeated failures and the
  scroll-off warning.
