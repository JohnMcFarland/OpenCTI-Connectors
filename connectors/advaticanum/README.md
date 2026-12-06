# AdVaticanum OpenCTI Connector

External-import connector that ingests new articles from
[AdVaticanum](https://advaticanum.com), a Catholic news and analysis site
covering the Vatican and the wider Church, into OpenCTI as Report containers,
one per article, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the site-specific parts.

- **One source surface.** The "Latest" category listing
  (`{base_url}/category/latest/page/{n}/`, newest first, about 6 articles per
  page) is fetched with a plain HTTP client. The site has no API, RSS feed or
  sitemap. Each article card carries the link, title, excerpt, article text,
  author byline and date, so the article page is not fetched to build the item.
- **Walk.** From page 1 forward, `CONNECTOR_REQUEST_DELAY` seconds between pages.
  The walk stops at the first page with no article inside the freshness window,
  at a page past the end (HTTP 404 or not the "Latest" listing), or after 200 pages.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/url`), which
  loads the live article page with a browser User-Agent and prints the article
  body (generic extraction) with the title, author, publisher and date.
- **Freshness gate.** Articles older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  articles without a parseable date are skipped.
- **Forward-only.** Collection starts when the connector is turned on; the archive
  is not back-filled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the card title (a trailing "- AdVaticanum" is removed).
- **Published:** the card date ("Sep. 8, 2026"), at midnight UTC.
- **Description:** the card excerpt (at most 2,000 characters).
- **Author:** the Organization "AdVaticanum". **Marking:** TLP:CLEAR on the Report
  and on the file. **Confidence:** 50.
- **External Reference:** the article URL, described as
  "By <byline>. Source article on advaticanum.com".
- **File:** `advaticanum-<slug>.pdf`.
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

- **Listing error or bot challenge on page 1:** the cycle is skipped; the next poll
  retries. A failure on a later page keeps the pages already read.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `AdVaticanum`, `advaticanum` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls (6 h). |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between listing pages and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `AdVaticanum` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `ADVATICANUM_BASE_URL` | `https://advaticanum.com` | Source site root. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the listing, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
