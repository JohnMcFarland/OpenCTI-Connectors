# Chalkbeat OpenCTI Connector

External-import connector that ingests new articles from
[Chalkbeat](https://www.chalkbeat.org), a nonprofit education news organization,
into OpenCTI as Report containers, one per article, each with a PDF of the
article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Index.** Chalkbeat runs on Arc Publishing; there is no WordPress REST API and
  the RSS feed and sitemaps cover only a short recent window. The site's own
  Queryly search API (`api.queryly.com/json.aspx`, public site-search key) lists
  the whole corpus newest first. Each poll reads it in batches of 100 until an
  entry is older than the freshness window (plus one day), at most 1,000 entries.
  No cursor is kept; the Report id check makes re-reading the window safe.
- **Article page.** Each entry in the window is loaded with a plain HTTP client
  (no browser). Title, description and date come from the `og:` meta tags and
  JSON-LD (`datePublished`); the body from `.article-body-wrapper`,
  `.body-paragraph` or `article`, with ad, newsletter, related-story, share,
  comment, `nav`, `footer` and `aside` blocks removed.
- **Scope.** The site's own event promotions ("Join our virtual event", "Join
  Chalkbeat's ...", "RSVP for ...", "Virtual event: ...", "You're invited") are
  skipped by a title rule.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  cleaned article HTML, with the title, date, author and source URL. If an article
  has under 200 characters of text, the PDF is made from the title and summary
  with the note "Article body not available from source".
- **Freshness gate.** Articles older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  articles without a parseable date are skipped. The page date is used; the index
  date only when the page has none.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the page `og:title` (index title as fallback). **Published:** the page
  date.
- **Description:** the page `og:description` (at most 2,000 characters).
- **Author:** the Organization "Chalkbeat". **Marking:** TLP:CLEAR on the Report and
  on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `chalkbeat-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) with the article text when `CRUCIBLE_COLLECTOR_URL` is
  set. The poll never waits on the classifier. Jobs are files under
  `/state/classify-queue` and survive restarts; a classifier fallback is retried
  30 minutes later, up to `CLASSIFY_RETRIES` times. On the first run after a
  start, items already present with the default type are queued once. The
  connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Index error on the first batch:** the cycle is skipped; the next poll retries.
  A later batch failing keeps the entries already read.
- **Article page error or no body found:** that article is skipped this poll and
  retried on the next one while it is in the window.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Chalkbeat`, `chalkbeat` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between index and page requests. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and index window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Chalkbeat` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `CHALKBEAT_BASE_URL` | `https://www.chalkbeat.org` | Source site root (prefix for index links). |
| `CHALKBEAT_QUERYLY_KEY` | (empty) | Queryly search key; empty = the public key the site's own search box uses (built in). Set it only if the site changes its key. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the index and pages, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
