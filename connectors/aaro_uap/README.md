# AARO UAP releases connector

Imports official US government news releases about unidentified anomalous phenomena (UAP) and
the All-domain Anomaly Resolution Office (AARO) into OpenCTI. It reads the war.gov news
release feed and keeps only the UAP releases. Each release becomes one Report with a PDF of the
live page attached.

- Source: the public war.gov news releases RSS feed (`/DesktopModules/ArticleCS/RSS.ashx`,
  100 items). No account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- Self-contained connector. It uses the shared `microservices/` package for the PDF renderer
  client and the report-type classifier, but not the shared connector kit.

## Expected utility

- **Coverage:** official announcements on UAP and AARO: releases of UAP case files, policy
  waivers and similar disclosures.
- **Analyst use:**
  - a complete, dated record of what the department officially said about UAP;
  - citable primary sources, with a preserved copy of each release.
- **What it is not:**
  - not AARO's own document library: case resolution reports and annual reports are PDFs on
    aaro.mil, which has no feed and blocks plain clients;
  - no other defense news (all non-UAP releases are skipped);
  - no structured data or indicators.

## Design philosophy

- **Read the department's release feed, not aaro.mil.** AARO announcements are issued as
  department news releases. The release feed is the only machine-readable source for them, so
  the connector reads it and filters.
- **Filter by title.** A release is kept only when its title mentions "Unidentified Anomalous",
  UAP, UFO, AARO or "All-domain Anomaly". Everything else in the feed is out of scope and costs
  no lookup or render.
- **One release, one Report.** The Report is a container for the source document. No labels or
  entities are added.
- **Dedup from the graph, not a state file.** A release counts as imported when an External
  Reference with its URL exists and a Report cites it.
- **Light on the platform.** At most two batched lookups per poll, one write per new release,
  and no work item for a poll with nothing new.
- **Real dates only.** `published` is the feed's date. An item with no usable date is skipped.
- **Failures are sorted by cause.** A renderer outage never counts against an item; a site
  failure is retried on later polls; a page with no usable article still gets its Report,
  without a PDF.

## What it does

On every poll the connector:

1. Fetches the feed (100 items), repairs common XML faults and keeps only links on
   `www.war.gov`.
2. Skips items whose title does not match the UAP terms, and items older than 30 days.
3. Looks up which links are already imported (two batched queries). If the lookup fails, the
   poll is skipped.
4. Opens a work item and, for each new release:
   - sends the page URL to the shared `pdf-renderer` (`/render/url`) with the release body
     selector `.adetail .content` and the tag list removed;
   - creates the External Reference and the Report with the PDF attached;
   - waits `AARO_UAP_REQUEST_DELAY` seconds.
5. Closes the work item with the counts, then sleeps `AARO_UAP_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The release title |
| Published | The feed date (UTC) |
| Description | The feed excerpt as plain text, at most 2,000 characters |
| Author | Organization "U.S. Department of War" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The release URL |
| File | `aaro_uap-rendered-<slug>.pdf`; none when the page had no usable article or the PDF was over 25 MB |
| Report type | From the classifier service when `CRUCIBLE_COLLECTOR_URL` is set; otherwise `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, release URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable or unparseable | The poll is skipped; nothing is written. |
| Dedup lookup fails | The poll is skipped. If only the second query fails, every matching reference counts as imported. |
| pdf-renderer down, busy or timed out | Retried `AARO_UAP_RENDER_RETRIES` times with backoff, then the poll stops; remaining items wait and are not counted against. |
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `AARO UAP releases (Department of War)`, `aaro_uap` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `AARO_UAP_FEED_URL` | `https://www.war.gov/DesktopModules/ArticleCS/RSS.ashx?ContentType=9&Site=945&max=100` | Comma-separated feed URLs |
| `AARO_UAP_POLL_INTERVAL` | `3600` | Seconds between polls |
| `AARO_UAP_REQUEST_DELAY` | `3` | Seconds between items |
| `AARO_UAP_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit |
| `AARO_UAP_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `AARO_UAP_RENDER_RETRIES` | `3` | Render attempts when the renderer is unavailable |
| `AARO_UAP_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `AARO_UAP_CONFIDENCE` | `50` | |
| `AARO_UAP_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `AARO_UAP_TLP` | `TLP:CLEAR` | |
| `AARO_UAP_AUTHOR_NAME` | `U.S. Department of War` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

The title filter is fixed in the code (`EXCLUDE_TITLE_RE`); it has no setting.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. It is
   mounted read-only at `/microservices` and is required. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose -f aaro_uap/docker-compose.yml up -d --build`.
4. Expect long stretches with no new Reports. That is normal for this source.

## Expected volume

- **Feed:** 100 releases, about three months of all department releases (about one a day).
- **Kept:** very few. The code notes 9 matching releases in about 20 months of history.
- **Typical poll:** nothing new. Polls with nothing new write no work item.
- **Load on the site:** one feed request per poll and one render per new UAP release.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > AARO UAP releases (Department of War).
   - *Expect:* active, with "last seen" within the poll interval.
2. **Log.** Read `docker logs opencti-connector-aaro-uap`.
   - *Expect:* "connector started" and no repeated "Failed to fetch feed" errors. Works appear
     only when a UAP release is new.

### The data is right

3. **A UAP release arrives.** When the department publishes a UAP release, search its title
   under Analyses > Reports after the next poll.
   - *Expect:* exactly one Report, author "U.S. Department of War", TLP:CLEAR, the release URL as
     external reference.
4. **Filter.** Pick a recent non-UAP release from the feed.
   - *Expect:* no Report for it.
5. **PDF.** Open the attached file.
   - *Expect:* the release body, without the tag list.

### Nothing is duplicated

6. **Restart.** Restart the container.
   - *Expect:* no new Reports for releases already imported.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| A known UAP release is missing | Its title does not contain any of the filter terms, or it was older than 30 days at first run |
| Repeated feed errors in the log | The feed URL changed or the site blocks the client |
| Reports without a PDF | The release layout changed (`.adetail .content`) |

## Known limitations

- The filter reads the title only. A UAP release whose title avoids the filter terms is missed.
- AARO's own PDFs on aaro.mil are not collected.
- No archive backfill: releases older than 30 days at first run are not imported. The feed
  holds about three months.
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
- the title filter on real release titles, including that counter-drone ("counter-UAS") and
  unrelated releases are skipped;
- dedup by External Reference URL, including orphan references and lookup failures;
- rendering: selectors, retries, renderer outage, site failures, no-content and oversized PDFs;
- descriptions and the classifier text;
- whole polls: idle polls, the cap, a bad item, giving up after repeated failures and the
  scroll-off warning.
