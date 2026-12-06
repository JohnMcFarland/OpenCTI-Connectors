# InSight Crime OpenCTI Connector

External-import connector that ingests new articles from
[InSight Crime](https://insightcrime.org) (investigative journalism on
organized crime in Latin America and the Caribbean) into OpenCTI as Report
containers, one per post, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the site-specific parts.

- **One source surface.** The WordPress REST API (`/wp-json/wp/v2/posts`). Each
  post carries its title, excerpt, dates, author, categories, tags and full
  article HTML (`content.rendered`), so the article page itself is never loaded.
- **Window.** Each poll reads only the posts published within
  `CONNECTOR_MAX_AGE_DAYS`, oldest first, `INSIGHTCRIME_PER_PAGE` per request.
  No cursor is kept; re-reading the window is safe because existing Reports are
  skipped by ID.
- **Names.** WordPress authors, categories and tags are looked up once per poll
  so the description can name them. If the category names cannot be read, the
  poll is skipped (the audio filter depends on them).
- **Scope.** Posts in the "InSight Crime Podcast" and "Audio" categories (audio
  content) and job listings (`/work-with-us...`) are skipped.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  article HTML with site widgets removed (donation boxes, pop-ups, sharing and
  related-post blocks, navigation, comments, footers), with the title, author,
  date and source URL. If a post has under 200 characters of text, the PDF is
  made from the title and description with the note "Article body not available
  from source".
- **Freshness gate.** Posts older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  posts without a parseable date are skipped.
- **Forward-only.** Collection starts when the connector is turned on; the
  archive is not backfilled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the post title. **Published:** the post's `date_gmt` (else `modified_gmt`).
- **Description:** "By <author>. Categories: ... Tags: ..." followed by the
  excerpt (at most 2,000 characters).
- **Author:** the Organization "InSight Crime". **Marking:** TLP:CLEAR on the
  Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `insightcrime-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) with the article text when `CRUCIBLE_COLLECTOR_URL` is
  set. The poll never waits on the classifier. Jobs are files under
  `/state/classify-queue` and survive restarts; a classifier fallback is retried
  30 minutes later, up to `CLASSIFY_RETRIES` times. On the first run after a
  start, items already present with the default type are queued once. The
  connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.** Categories and tags are
  named in the description only.

## Failure handling

- **REST error:** a failure on the first page skips the cycle; a later page
  failure keeps the posts already read. The next poll retries.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `InSight Crime`, `insightcrime` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (24 h). |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between items and between REST pages. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and REST window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `InSight Crime` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `INSIGHTCRIME_BASE_URL` | `https://insightcrime.org` | Source site root. |
| `INSIGHTCRIME_PER_PAGE` | `100` | Posts per REST request (max 100). |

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
