# Hungarian Conservative OpenCTI Connector

External-import connector that ingests new articles from
[Hungarian Conservative](https://www.hungarianconservative.com) into OpenCTI as
Report containers, one per WordPress post, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **One source surface.** The WordPress REST API (`/wp-json/wp/v2/posts`), which
  is open (no key, no challenge). Each post carries its title, excerpt, dates,
  link, author, categories and the full article HTML (`content.rendered`).
- **Scope.** Every category; all of them are editorial content.
- **Window.** Each poll reads only the posts published inside the freshness
  window (`CONNECTOR_MAX_AGE_DAYS`), oldest first, `HUNGARIAN_CONSERVATIVE_PER_PAGE`
  posts per request with `CONNECTOR_REQUEST_DELAY` seconds between requests. No
  cursor is kept; the Report ID check makes re-reading the window safe.
- **Article body.** `content.rendered` with the site furniture removed (in-article
  ad slots, the donation box, embeds of the site's own articles, scripts). When the
  REST body has under 200 characters of text, the body is taken from the live
  article page instead (the Elementor post-content widget), cleaned the same way.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  cleaned article HTML, with the title, author, date and source URL. If the body
  still has under 200 characters of text, the PDF is made from the title and
  description with the note "Article body not available from source".
- **Freshness gate.** Items older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  items without a usable date are skipped.
- **Forward-only.** Collection starts from the posts inside the window when the
  connector is turned on; the archive is not back-filled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the post title (HTML removed). **Published:** `date_gmt` (fallback
  `modified_gmt`), UTC.
- **Description:** "By <author>." followed by the post excerpt (at most 2,000
  characters). The author name comes from the WordPress users endpoint when it is
  readable, else from the post's SEO metadata ("Written by").
- **Author:** the Organization "Hungarian Conservative". **Marking:** TLP:CLEAR
  on the Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `hungarian-conservative-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) with the article text when `CRUCIBLE_COLLECTOR_URL` is set.
  The poll never waits on the classifier. Jobs are files under
  `/state/classify-queue` and survive restarts; a classifier fallback is retried
  30 minutes later, up to `CLASSIFY_RETRIES` times. On the first run after a
  start, items already present with the default type are queued once. The
  connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.** Category names are
  logged per run, not written.

## Failure handling

- **REST error on the first page:** the cycle is skipped; the next poll retries.
  A later page failing keeps the pages already read.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Hungarian Conservative`, `hungarian_conservative` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `3600` (compose: `86400`) | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between items and between REST pages. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and REST window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Hungarian Conservative` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `HUNGARIAN_CONSERVATIVE_BASE_URL` | `https://www.hungarianconservative.com` | Source site root. |
| `HUNGARIAN_CONSERVATIVE_PER_PAGE` | `100` | Posts per REST request (max 100). |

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
