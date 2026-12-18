# World Health Organization connector

Imports new items from the [WHO News Room](https://www.who.int/news) into OpenCTI: news
releases, statements, departmental updates, notes for media, medical product alerts and
feature stories. Each item becomes one Report with a PDF of the article attached.

- Source: the site's public news API (`/api/news/newsitems`, OData) for the listing, and the
  article pages for the body, both read with a plain HTTP client. No account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** official statements from the UN health agency: outbreak and emergency news,
  health policy, medical product alerts (falsified or substandard medicines), and
  departmental updates. Recruitment notices are skipped.
- **Analyst use:**
  - a dated record of what WHO said about an outbreak or health emergency, and when;
  - medical product alerts for supply-chain and counterfeit-goods work;
  - citable sources, with a preserved copy of each item.
- **What it is not:** only the News Room is read, not the rest of the site (for example the
  publications library). No structured data or indicators.

## Design philosophy

- **One item, one Report.** The Report is a container for the source document. No labels or
  entities are added.
- **List through the API.** The API returns metadata only (title, URL slug, date, news type). It
  is cheap to query, so each run asks only for the items published inside the freshness window,
  oldest first, 50 per request. No cursor is kept; the Report id check makes re-reading the
  window safe.
- **Body from the page, only when needed.** The API has no body or summary, so the article page
  is fetched with a plain GET (it is rendered on the server). An item already in OpenCTI is
  passed on before its page is loaded, so known items cost no page request.
- **Skip recruitment.** Every news type is kept except `Employment`, which is job notices.
- **Idempotent.** The Report id is derived from the article URL. An item already in OpenCTI is
  skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, the cap, the run
  loop and dry runs. This connector holds only what is specific to the site.

## What it does

At start, the connector probes the API for its item count (informational).

On every run it:

1. Reads the API for items with `PublicationDateAndTime` inside the window, oldest first, 50 per
   request (`$skip` paging), waiting `CONNECTOR_REQUEST_DELAY` seconds between requests.
2. Builds each article URL as `{base_url}/news/item{ItemDefaultUrl}`.
3. Skips `Employment` items and stale or undated items. Items already in OpenCTI are counted as
   present without loading their page.
4. For each new item, loads the article page, takes the article container
   (`.sf-detail-body-wrapper`, then fallbacks), removes share blocks, related posts, navigation
   and scripts, and reads the meta description. An item whose page fails is skipped.
5. Sends the body HTML to the shared `pdf-renderer` (`/render/html`), writes the Report with the
   PDF attached and queues the report-type job. Waits `CONNECTOR_REQUEST_DELAY` seconds between
   items.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, 24 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The API title |
| Published | `PublicationDateAndTime` (UTC) |
| Description | The page's meta description, at most 2,000 characters |
| Author | Organization "World Health Organization" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL ("Source article on who.int") |
| File | `who-<slug>.pdf`. When the body has under 200 characters of text, the PDF holds the summary and a note. |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

No labels, entities, observables or relationships are created. The news type is used for scope
only and is not stored.

## Errors and retries

| Situation | What happens |
|---|---|
| First API request fails (network, HTTP error, bad JSON) | The run is skipped (no work item); the next run tries again. |
| A later API page fails | Logged; the pages already read are used. |
| Article page fails, or has no article container | The item is skipped and retried next run while it is in the window. |
| Report lookup fails for one item | That item is skipped and retried next run. |
| pdf-renderer down or busy | The run stops at that item and writes nothing for it; the next run retries it. |
| Renderer refuses the content (HTTP 403/422) | That item is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Jobs wait in `/state/classify-queue`, which survives restarts. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `World Health Organization`, `world_health_organization` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between runs |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between items and API pages |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; also the API window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `World Health Organization` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `WORLD_HEALTH_ORGANIZATION_BASE_URL` | `https://www.who.int` | Site root |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's account needs the right
   to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results, then set it to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each run:** one API request per 50 items in the 7-day window, then one page GET per new
  item.
- **New Reports:** what WHO published in the last day; typically a few.
- **First run:** only items from the last 7 days.
- **Load on the site:** a few API requests and one page GET per new item, 2 seconds apart, once
  a day.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > World Health Organization.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Startup probe.** Read `docker logs opencti-connector-world-health-organization`.
   - *Expect:* "OData endpoint reachable: N news items; window 7 days".
3. **Runs complete.** Open the connector's works.
   - *Expect:* one work per day, completed. The log shows the counts per news type.

### The data is right

4. **Fresh items arrive.** Open the newest news release on who.int/news that is at least a day
   old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report, author "World Health Organization", TLP:CLEAR, the article URL
     as external reference.
5. **PDF.** Open the attached file.
   - *Expect:* the article body without share blocks or related posts.
6. **Recruitment skipped.** Find an `Employment` news item.
   - *Expect:* no Report for it.

### Nothing is duplicated

7. **Re-run.** Restart the container.
   - *Expect:* the next run counts imported items as "already present" and writes none.
8. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No works and "unreachable" errors | The API path changed or the site blocks the client from this host |
| Items skipped as "article page unavailable" | The page URL form changed, or the site refuses page requests |
| PDFs with page furniture or the wrong text | The article container changed and a broad fallback (`article`, `main`) was used |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: items older than 7 days at first run are never imported.
- Only the News Room API is read. Content that WHO publishes elsewhere on the site, and not as a
  news item, is not covered.
- The fallback selectors include `article` and `main`, which almost every page has. A changed
  layout gives a PDF with extra page content rather than a skip.
- An item already in OpenCTI is looked up twice per run (once by this connector, once by the
  kit).
- On the first run after a start, Reports already present with only the default type are queued
  for classification again.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live API, writes nothing
```

The tests cover:

- HTML stripping and the article URL form;
- date parsing;
- article extraction from a page;
- reading the window oldest first across API pages;
- a failure on the first API page (nothing) versus a later page (pages kept);
- the skip rules and article building;
- one run end to end.
