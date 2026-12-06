# Mixed Migration Centre OpenCTI Connector

External-import connector that ingests research, updates and articles from the
[Mixed Migration Centre](https://mixedmigration.org) into OpenCTI as Report
containers, one per item, each with a PDF of the item attached. The centre
publishes data and analysis on mixed migration routes, including smuggling and
abuse of people on the move.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the kit
writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Source: WordPress REST API.** The site keeps its content in custom post
  types: `article` (/articles/), `resource` (/resources/: reports, quarterly
  updates, briefing papers, infographics) and `mmr-article` (Mixed Migration
  Review chapters). `posts` is unused. Each poll reads, per post type, the items
  published inside the freshness window (`after=`), oldest first. The listing
  carries the full body (`content.rendered`), so no page is fetched twice.
- **Cadence.** The centre publishes a few items a week across the three types
  (articles roughly monthly). Quiet weeks produce empty runs; that is normal.
- **Scope.** Every item of the configured post types.
- **Promotion filter.** Calls for applications, vacancies, terms of reference,
  webinars, newsletters, donation and podcast items are skipped by a title/slug
  regex (`MIXED_MIGRATION_CENTRE_PROMO_EXCLUDE`).
- **PDF.** Made by the shared `pdf-renderer` (`POST /render/html`) from the body
  HTML. A resource whose page is only a download stub (under 200 characters of
  text) gets the summary fallback PDF with the note "Article body not available
  from source".
- **Bot protection.** The site sits behind a bot-protection service that can
  answer a plain HTTP client with a challenge page instead of JSON. That is
  logged as a challenge and the cycle is skipped; no browser is used to get
  past it.

- **Name:** the item title. **Published:** `date_gmt`.
- **Description:** the excerpt (else the SEO description), at most 2,000 characters.
- **Author:** the Organization "Mixed Migration Centre". **Confidence:** 50.
- **File:** `mixedmigration-<slug>.pdf`.

## Source settings

| Variable | Default | Description |
|---|---|---|
| `MIXED_MIGRATION_CENTRE_BASE_URL` | `https://mixedmigration.org` | Source site root. |
| `MIXED_MIGRATION_CENTRE_POST_TYPES` | `article,resource,mmr-article` | WordPress REST bases read each poll. |
| `MIXED_MIGRATION_CENTRE_PROMO_EXCLUDE` | see `config.yml` | Title/slug regex for publisher promotion items; `off` = rule off. |

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Marking:** `REPORT_TLP` (TLP:CLEAR) on the Report and on the file.
- **External Reference:** the article URL.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. Jobs are files under `/state/classify-queue` and
  survive restarts. The connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Source error:** the cycle is skipped (or cut short and the items already read
  are used); the next poll retries.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it while it is still in the window.
- **Renderer refuses the content (HTTP 403/422):** the item is logged and skipped.
- **Classifier unreachable or busy:** the Report keeps the default type; the job
  stays queued and is retried.

## Kit settings

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`. These have the same names in every kit connector.

| Variable | Default | Description |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | (none) | Platform URL and the connector's service-account token. |
| `CONNECTOR_ID` | (none) | Unique connector ID (`uuidgen`). |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | see `config.yml` | Seconds between requests and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate (forward-only; no archive backfill). |
| `PDF_RENDERER_URL`, `PDF_RENDER_TIMEOUT` | `http://pdf-renderer:8000`, `120` | The shared PDF service. |
| `REPORT_CONFIDENCE` | see `config.yml` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | connector name | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES`, `CLASSIFY_QUEUE_DIR` | `3`, `/state/classify-queue` | Classify retries and job folder. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the source, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
