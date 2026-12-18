# Mixed Migration Centre connector

Imports new research, updates and articles from the [Mixed Migration Centre](https://mixedmigration.org)
(MMC), a research centre on refugees and migrants moving along the same routes, into OpenCTI.
Each item becomes one Report with a PDF of the item attached.

- Source: the site's public WordPress REST API (`/wp-json/wp/v2/<post type>`). No account
  needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** three content types:
  - `article`: articles and commentary;
  - `resource`: research reports, quarterly regional updates and briefing papers;
  - `mmr-article`: chapters of the annual Mixed Migration Review.

  Topics include smuggling, trafficking, abuse and protection risks on migration routes, and
  route-by-route data.
- **Analyst use:**
  - field-based context on migration routes and the criminal markets around them;
  - background for products on smuggling networks and border regions;
  - citable sources, with a preserved copy of each item.
- **What it is not:** no structured data or indicators. The centre's own calls, vacancies,
  webinars, newsletters, donation and podcast items are skipped.

## Design philosophy

- **Read the API, not the pages.** The REST listing carries the full body
  (`content.rendered`), so every item is fetched once and no article page is loaded.
- **Custom post types, not posts.** The site keeps its content in custom post types, not in the
  WordPress `posts` type. The types read are a setting.
- **Read only the window.** Each poll asks for the items published inside the freshness window,
  oldest first, 100 per page. Older items could never pass the gate, so no cursor is kept; the
  Report id check makes re-reading the window safe.
- **Whole site in scope.** Everything the centre publishes in these types is about mixed
  migration, so only the publisher's own non-editorial items are filtered, by a title and slug
  regex.
- **Never work around bot protection.** The site is fronted by a bot-protection service. A
  challenge page instead of JSON is logged and that post type is left out of the run.
- **Real dates only.** `published` is `date_gmt` (else `modified_gmt`). Dates before 2000 are
  treated as placeholders, so the item is undated and skipped.
- **Idempotent.** The Report id is derived from the item URL. An item already in OpenCTI is
  skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, the cap, the run
  loop and dry runs. This connector holds only what is specific to the site.

## What it does

At start, the connector probes the first post type for its site-wide total (informational).

On every run it:

1. For each post type in `MIXED_MIGRATION_CENTRE_POST_TYPES`, reads all items published after
   the window start, 100 per page, oldest first, waiting `CONNECTOR_REQUEST_DELAY` seconds
   between pages and between types.
2. Skips items with no title, promotion items (`MIXED_MIGRATION_CENTRE_PROMO_EXCLUDE` on the
   title and slug), stale or undated items, items with neither body nor excerpt, and items
   already in OpenCTI.
3. Sends the body HTML to the shared `pdf-renderer` (`/render/html`), writes the Report with the
   PDF attached and queues the report-type job. Waits `CONNECTOR_REQUEST_DELAY` seconds between
   items.
4. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, 6 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The item title |
| Published | `date_gmt` (else `modified_gmt`), UTC |
| Description | The excerpt, else the SEO description, at most 2,000 characters |
| Author | Organization "Mixed Migration Centre" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The item URL ("Source item on mixedmigration.org") |
| File | `mixedmigration-<slug>.pdf`. When the body has under 200 characters of text, the PDF holds the summary and a note. |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, item URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Every post type fails | The run is skipped (no work item); the next run tries again. |
| One post type fails on its first page | Logged; that type is left out of this run. |
| A later page fails | Logged; the pages already read are used. |
| Bot-protection challenge | Logged as an error; treated as a failure of that request. |
| HTTP 400 past the last page | Treated as the end of the list. |
| pdf-renderer down or busy | The run stops at that item and writes nothing for it; the next run retries it. |
| Renderer refuses the content (HTTP 403/422) | That item is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Jobs wait in `/state/classify-queue`, which survives restarts. |
| Empty post type list or invalid promotion regex | The connector refuses to start. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Mixed Migration Centre`, `mixed_migration_centre` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between runs |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between requests and between items |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; also the REST "after" window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Mixed Migration Centre` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `MIXED_MIGRATION_CENTRE_BASE_URL` | `https://mixedmigration.org` | Site root |
| `MIXED_MIGRATION_CENTRE_POST_TYPES` | `article,resource,mmr-article` | WordPress REST bases read each run |
| `MIXED_MIGRATION_CENTRE_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on title and slug; `off` turns it off |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's account needs the right
   to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results, then set it to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each run:** one REST request per post type when the window holds fewer than 100 items (three
  requests with the default types).
- **New Reports:** what the centre published in the window; a few a week.
- **First run:** only items from the last 7 days.
- **Load on the site:** three to a few API requests every 6 hours, 3 seconds apart. No page
  loads.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Mixed Migration Centre.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Startup probe.** Read `docker logs opencti-connector-mixed-migration-centre`.
   - *Expect:* "REST endpoint reachable: N article items site-wide".
   - *Problem:* "unreachable at startup" or "bot-protection challenge".
3. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll interval, completed; the log line shows the window and the
     count per post type.

### The data is right

4. **Fresh items arrive.** Open the newest item under mixedmigration.org/resources or /articles.
   Search its title under Analyses > Reports.
   - *Expect:* exactly one Report, author "Mixed Migration Centre", TLP:CLEAR, the item URL as
     external reference.
5. **PDF.** Open the attached file.
   - *Expect:* the full item body.
6. **Promotions skipped.** Find a vacancy or webinar post.
   - *Expect:* no Report for it.

### Nothing is duplicated

7. **Re-run.** Restart the container.
   - *Expect:* the next run counts imported items as "already present" and writes none.
8. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No works and "bot-protection challenge" errors | The site blocks the plain client from this host |
| A post type always "failed" | The REST base was renamed or removed on the site |
| Reports with summary-only PDFs | The item has no body in the API (for example a resource that is only a file download) |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: items older than 7 days at first run are never imported.
- The PDF is made from the API body. Downloadable report files linked from an item are not
  attached.
- The REST "after" filter uses the site's local publication time while the gate uses
  `date_gmt`, so an item right at the window edge can be skipped by one or the other.
- A run where every post type fails writes no work item, so it looks like an idle run; only the
  log shows the error.
- On the first run after a start, Reports already present with only the default type are queued
  for classification again.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live API, writes nothing
```

The tests cover:

- the post types setting;
- dates, descriptions and challenge detection;
- the promotion filter;
- building an article and the skip reasons;
- a fetch that reads each post type, and every type failing;
- one item end to end.
