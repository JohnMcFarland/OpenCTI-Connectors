# Europol Newsroom connector

Imports new releases from the [Europol newsroom](https://www.europol.europa.eu/media-press/newsroom),
the press office of the EU agency for law enforcement cooperation, into OpenCTI. Each release
becomes one Report with a PDF of the live page attached.

- Source: the public Europol newsroom RSS feed (`/rss.xml`). No account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- Self-contained connector. It uses the shared `microservices/` package for the PDF renderer
  client and the report-type classifier, but not the shared connector kit.

## Expected utility

- **Coverage:** Europol operations and takedowns, arrests, threat assessment reports, EU Most
  Wanted updates, and releases on serious and organized crime, cybercrime, fraud, trafficking
  and terrorism.
- **Analyst use:**
  - a dated record of law enforcement actions announced at EU level;
  - context on criminal groups, infrastructure seizures and the countries involved;
  - citable sources for products, with a preserved copy of the release.
- **Why a PDF:** the newsroom pages are built in the browser and change over time. The attached
  PDF is the release as it stood when imported.
- **What it is not:** no indicators, no actor or malware entities and no case data. It is
  official press reporting for reading, search and citation.

## Design philosophy

- **One release, one Report.** The Report is a container for the source document ("what the
  world says"). No labels or entities are added.
- **Every item is in scope.** The feed carries operational and threat news only, so no topic
  filter is applied.
- **Dates from the page.** The feed has no publication date, author or categories. The
  connector reads the date from the release page (one plain GET per new item), because an item
  is never stamped with the import time.
- **The renderer loads the page.** The release body is drawn by scripts in the browser, so the
  shared `pdf-renderer` loads the live page and extracts `.two-column-node > section`, which
  leaves out the sidebar. Photo galleries and the standard agency boilerplate box are removed.
- **Dedup from the graph, not a state file.** A release counts as imported when an External
  Reference with its URL exists and a Report cites it. A reference left behind by a failed
  create does not block a retry.
- **Light on the platform.** At most two batched lookups per poll, one write per new release,
  and no work item for a poll with nothing new. Descriptions are capped at 2,000 characters.
- **Failures are sorted by cause.** A renderer outage never counts against an item. A site
  failure is retried on later polls. A page with no usable article still gets its Report,
  without a PDF.

## What it does

On every poll the connector:

1. Fetches the feed, repairs common XML faults and keeps only links on `www.europol.europa.eu`.
2. Looks up which links are already imported (two batched queries). If the lookup fails, the
   poll is skipped.
3. For each new item, loads its page once to read the date (and the title if missing), at most
   50 pages per poll, waiting `EUROPOL_NEWSROOM_REQUEST_DELAY` seconds between them. Items older
   than 30 days are then skipped.
4. Opens a work item and, for each dated item:
   - sends the page URL to the `pdf-renderer` (`/render/url`) with the site selectors;
   - creates the External Reference and the Report with the PDF attached;
   - waits `EUROPOL_NEWSROOM_REQUEST_DELAY` seconds.
5. Closes the work item with the counts, then sleeps `EUROPOL_NEWSROOM_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title |
| Published | The date read from the release page (UTC) |
| Description | The feed teaser as plain text, at most 2,000 characters |
| Author | Organization "Europol" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The release URL |
| File | `europol_newsroom-rendered-<slug>.pdf`; none when the page had no usable article or the PDF was over 25 MB |
| Report type | From the classifier service when `CRUCIBLE_COLLECTOR_URL` is set; otherwise `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, release URL)` |

No labels, entities, observables or relationships are created. When the classifier is set, it
receives the title, teaser, URL and the page text; the text is not stored on the Report.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable or unparseable | The poll is skipped; nothing is written. |
| Dedup lookup fails | The poll is skipped. If only the second query fails, every matching reference counts as imported. |
| Release page cannot be loaded for its date | The item is retried on the next poll, up to 5 polls. |
| No date found on the page | Skipped for the life of the process. |
| pdf-renderer down, busy or timed out | Retried `EUROPOL_NEWSROOM_RENDER_RETRIES` times with backoff, then the poll stops; remaining items wait and are not counted against. |
| The site fails during rendering (navigation error, HTTP 408/425/429/5xx, bot challenge) | Retried on later polls, up to 5 polls. |
| No usable article (HTTP 422/403) or PDF over 25 MB | The Report is created without a PDF; a warning is logged. |
| Classifier error or timeout | The Report gets `open-source-reporting`. |
| TLP marking not found | The connector refuses to start. |
| None of the feed items were already imported | A warning: items may have scrolled off the feed. |

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Europol Newsroom`, `europol_newsroom` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `EUROPOL_NEWSROOM_FEED_URL` | `https://www.europol.europa.eu/rss.xml` | Comma-separated feed URLs |
| `EUROPOL_NEWSROOM_POLL_INTERVAL` | `3600` | Seconds between polls |
| `EUROPOL_NEWSROOM_REQUEST_DELAY` | `2` | Seconds between page loads and between items |
| `EUROPOL_NEWSROOM_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit |
| `EUROPOL_NEWSROOM_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `EUROPOL_NEWSROOM_RENDER_RETRIES` | `3` | Render attempts when the renderer is unavailable |
| `EUROPOL_NEWSROOM_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `EUROPOL_NEWSROOM_CONFIDENCE` | `50` | |
| `EUROPOL_NEWSROOM_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `EUROPOL_NEWSROOM_TLP` | `TLP:CLEAR` | |
| `EUROPOL_NEWSROOM_AUTHOR_NAME` | `Europol` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. It is
   mounted read-only at `/microservices` and is required. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose -f europol_newsroom/docker-compose.yml up -d --build`.
4. Start with `EUROPOL_NEWSROOM_MAX_REPORTS=3` and check the PDFs, then set it to `0`.

## Expected volume

- **Feed:** 10 items, covering about a month (two to three releases a week, as noted in the
  code).
- **Typical poll:** zero or one new release.
- **First run:** the feed's items from the last 30 days, each needing one page load for its date.
- **Load on the site:** one feed request per poll, one page GET and one render per new release.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Europol Newsroom.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Works.** Open the connector's works.
   - *Expect:* a work only for polls with new releases, completed.
3. **Log.** Read `docker logs opencti-connector-europol-newsroom`.
   - *Expect:* "Europol Newsroom connector started" and "Feed returned N items, M new: ...".

### The data is right

4. **Fresh releases arrive.** Pick the newest release in the Europol newsroom that is at least
   one poll old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Date.** Compare the Report's published date with the date on the release page.
   - *Expect:* the same day (the feed has no date, so this checks the page-date step).
6. **PDF.** Open the attached file.
   - *Expect:* the release text, without the sidebar, gallery thumbnails or boilerplate box.

### Nothing is duplicated

7. **Restart.** Restart the container.
   - *Expect:* the next poll writes nothing for releases already imported.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Releases skipped as "no usable publication date" | The page no longer carries a machine-readable date |
| Reports without a PDF | The page layout changed (`.two-column-node > section`) or the renderer could not draw the page |
| Works in error with "pdf-renderer unavailable" | The renderer is down or not on the network |
| Warning that no feed item was already imported | Releases scrolled off the 10-item feed between polls |

## Known limitations

- No archive backfill. Only the feed's 10 items are ever seen.
- Every new item costs a page load before it can be dated. An item older than 30 days is
  discovered as such only after that load. The skip is kept in memory, so after a restart the
  page is loaded again.
- The PDF depends on the renderer drawing a script-built page. A site redesign breaks the
  selectors.
- Permanent skips and retry counts are lost on restart.
- There is no dry-run mode.
- The code carries unused discovery modes shared with sibling connectors; only the feed mode is
  used.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

The tests cover:

- feed parsing (RSS and Atom), merging and failing feeds;
- link handling, XML repair and date parsing, including dates read from the page for undated
  items and the per-poll cap on page loads;
- the scope rules on real titles from the feed;
- dedup by External Reference URL, including orphan references and lookup failures;
- rendering: selectors, retries, renderer outage, site failures, no-content and oversized PDFs;
- descriptions and the classifier text;
- whole polls: idle polls, the cap, a bad item, giving up after repeated failures and the
  scroll-off warning.
