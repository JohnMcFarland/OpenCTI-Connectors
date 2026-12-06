# Brookings Institution OpenCTI Connector

External-import connector that ingests articles from the
[Brookings Institution](https://www.brookings.edu) into OpenCTI as Report
containers, one per article, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Source.** The WordPress REST API custom post type `article`
  (`/wp-json/wp/v2/article`), read with a plain HTTP client. The live article
  page is never loaded.
- **Topic scope.** A lightweight listing pass (`_fields`) reads every article
  in the window. All topics are kept by default. `BROOKINGS_INSTITUTION_TOPIC_IDS`
  (comma-separated topic ids, e.g. `69` for Foreign Policy) narrows this
  client-side, because the site ignores server-side topic filters; topic ids
  are read from `acf.helper_taxonomies.topics`.
- **Body.** Each kept article is re-fetched on its own; the body is the HTML of
  the `layout_wysiwyg` blocks in `acf.page_layout` (`content.rendered` is empty
  on this site). Images, related-content and author blocks are left out.
- **Skipped.** Podcasts, videos, and entries with no ACF body (links to pieces the
  authors published on other sites carry none).
- **Window.** Each poll reads only the articles published inside the freshness
  window (`CONNECTOR_MAX_AGE_DAYS`, default 7), oldest first. Older articles
  could never be written, so no cursor is kept; the Report ID check makes
  re-reading the window safe.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from
  the article HTML, with the title, date and source URL. If an article has
  under 200 characters of text, the PDF is made from the title and description
  with the note "Article body not available from source".

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the article title. **Published:** `date_gmt` (else `modified_gmt`).
- **Description:** the excerpt when the API exposes one, else the article's SEO
  description (at most 2,000 characters).
- **Author:** the Organization "Brookings Institution". **Marking:** TLP:CLEAR
  on the Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `brookings-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. Jobs are files under `/state/classify-queue` and
  survive restarts; a classifier fallback is retried 30 minutes later, up to
  `CLASSIFY_RETRIES` times. On the first run after a start, items
  already present with the default type are queued once. The connector's
  account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Listing error on the first page:** the cycle is skipped; the next poll retries.
  A later page failing keeps the pages already read.
- **Single-article fetch error:** that article is skipped this poll and retried
  on the next while it is still in the window.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it.
- **Renderer refuses the content (HTTP 403/422):** the item is logged and skipped.
- **Classifier unreachable or busy:** the Report keeps the default type; the job
  stays queued and is retried (5 minutes after an error, 30 after a fallback).

## Configuration

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`. The connector-kit settings have the same names in every kit connector.

| Variable | Default | Description |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | (none) | Platform URL and the connector's service-account token. |
| `CONNECTOR_ID` | (none) | Unique connector ID (`uuidgen`). |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Brookings Institution`, `brookings_institution` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (24h). |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between REST requests and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and listing window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Brookings Institution` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `BROOKINGS_INSTITUTION_BASE_URL` | `https://www.brookings.edu` | Source site root. |
| `BROOKINGS_INSTITUTION_PER_PAGE` | `100` | Articles per listing request (max 100). |
| `BROOKINGS_INSTITUTION_TOPIC_IDS` | (empty) | Comma-separated topic ids to keep; empty = all topics. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the API, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
