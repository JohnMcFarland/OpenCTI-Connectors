# Microsoft Security Research OpenCTI Connector

External-import connector that ingests research articles from the
[Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/content-type/research/)
into OpenCTI as Report containers, one per post, each with a PDF of the live
article page attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **One source surface.** The blog's WordPress REST API
  (`{base_url}/wp-json/wp/v2/posts`) is read with a plain HTTP client. Research
  posts are the ones in the custom taxonomy `content-type`, term `3663`
  ("Research"), filtered server-side.
- **Window.** Each poll reads only the research posts published inside the
  freshness window (`CONNECTOR_MAX_AGE_DAYS`, plus one day of margin), oldest
  first, up to `MICROSOFT_SECURITY_RESEARCH_PER_PAGE` per request. No cursor is
  kept: older posts are never written, and the Report id check makes re-reading
  the window safe.
- **Per post.** Title, excerpt, publication date (`date_gmt`, else
  `modified_gmt`) and link come from the REST payload. The article body is read
  as plain text for the report-type classifier only.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/url`), which
  loads and prints the live article page. It keeps the post body
  (`.entry-content`, falling back to `main`) and drops the in-article table of
  contents.
- **Freshness gate.** Items older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  items without a usable date are skipped.
- **Forward-only.** Collection starts when the connector is turned on; the
  archive is not backfilled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the post title (the URL when the title is empty). **Published:** `date_gmt`.
- **Description:** the post excerpt (at most 2,000 characters).
- **Author:** the Organization "Microsoft Security Research". **Marking:** TLP:CLEAR
  on the Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL ("Source article on the Microsoft Security Blog").
- **File:** `msft-research-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The
  poll never waits on the classifier. Jobs are files under
  `/state/classify-queue` and survive restarts; a classifier fallback is retried
  30 minutes later, up to `CLASSIFY_RETRIES` times. On the first run after a
  start, items already present with the default type are queued once. The
  connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **REST error on the first page:** the cycle is skipped; the next poll retries.
  A failure on a later page keeps the posts already read.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it while it is still in the window.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Microsoft Security Research`, `microsoft_security_research` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (kit default 3600). |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between items and between REST pages (kit default 2). |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and REST window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Microsoft Security Research` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `MICROSOFT_SECURITY_RESEARCH_BASE_URL` | `https://www.microsoft.com/en-us/security/blog` | Blog root. |
| `MICROSOFT_SECURITY_RESEARCH_CONTENT_TYPE_ID` | `3663` | WordPress `content-type` term id for "Research". |
| `MICROSOFT_SECURITY_RESEARCH_PER_PAGE` | `100` | Posts per REST request (1..100). |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the REST API, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
