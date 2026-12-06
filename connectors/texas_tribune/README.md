# The Texas Tribune OpenCTI Connector

External-import connector that ingests new articles from
[The Texas Tribune](https://www.texastribune.org) (nonprofit Texas newsroom) into OpenCTI as Report containers, one per article, limited to immigration and border coverage, each with a PDF attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **One source surface.** The WordPress REST API (`/wp-json/wp/v2/posts`). One
  query per page reads the posts published inside the freshness window that
  carry a category in `TEXAS_TRIBUNE_CATEGORY_IDS` (default `14` = Immigration)
  OR a tag in `TEXAS_TRIBUNE_TAG_IDS` (default `1779,1780,1812,1838`: U.S.-Mexico
  border, border, border security, U.S. border policy). The full article HTML is
  in `content.rendered`, so article pages are never loaded.
- **Client.** A plain, self-describing User-Agent is sent; the origin answers a
  browser-like User-Agent from a non-browser client with HTTP 429.
- **Window.** Only posts inside `CONNECTOR_MAX_AGE_DAYS` are requested, oldest
  first, at most 10 pages of 100. No cursor is kept; the Report id makes re-reading
  the window safe.
- **PDF body.** `content.rendered` without the audio player and its disclaimer,
  related-story boxes, homepage article lists, embedded video and file downloads.
- **Promotion skipped.** Sponsored posts (sponsor taxonomy set) and the
  publisher's events, newsletter, membership and donation posts
  (`TEXAS_TRIBUNE_PROMO_EXCLUDE` on the title and slug).
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) with the
  title, author, date and source URL. If the body has under 200 characters of
  text, the PDF is made from the title and description with the note
  "Article body not available from source".
- **Freshness gate.** Items older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  items without a parseable date are skipped.
- **Forward-only.** Collection starts when the connector is turned on; the
  archive is not backfilled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the article title. **Published:** the article's published date (UTC).
- **Description:** `By <author>.` followed by the excerpt (else the article opening). At most 2,000 characters.
- **Author:** the Organization "The Texas Tribune". **Marking:** TLP:CLEAR on the Report
  and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `texas-tribune-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. Jobs are files under `/state/classify-queue` and
  survive restarts. The connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **API error on page 1:** the cycle is skipped; a later page error keeps the posts already read.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it.
- **Renderer refuses the content (HTTP 403/422):** the item is logged and skipped.
- **Classifier unreachable or busy:** the Report keeps the default type; the job
  stays queued and is retried.

## Configuration

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`. The connector-kit settings have the same names in every kit connector.

| Variable | Default | Description |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | (none) | Platform URL and the connector's service-account token. |
| `CONNECTOR_ID` | (none) | Unique connector ID (`uuidgen`). |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `The Texas Tribune`, `texas_tribune` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between requests and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; also bounds each poll. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `The Texas Tribune` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `TEXAS_TRIBUNE_BASE_URL` | `https://www.texastribune.org` | Source site root. |
| `TEXAS_TRIBUNE_CATEGORY_IDS` | `14` | WordPress category ids in scope (OR with the tags). |
| `TEXAS_TRIBUNE_TAG_IDS` | `1779,1780,1812,1838` | WordPress tag ids in scope (OR with the categories). Both lists empty: refuses to start. |
| `TEXAS_TRIBUNE_PROMO_EXCLUDE` | (empty = built-in rule) | Promotion regex on title and slug (hyphens as spaces); `off` = rule off. |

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
