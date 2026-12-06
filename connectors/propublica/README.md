# ProPublica OpenCTI Connector

External-import connector that ingests new articles from
[ProPublica](https://www.propublica.org) (nonprofit investigative journalism in
the public interest) into OpenCTI as Report containers, one per RSS feed item,
each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the feed-specific parts.

- **One source surface.** The WordPress RSS feed (`{base_url}{feed_path}`,
  default `/feed/`) is fetched with a plain HTTP client. Each item carries the
  full article HTML (`content:encoded`), so the article page itself is never
  loaded.
- **Podcasts skipped.** Items with a `podcast`/`podcasts` category or a
  `/podcast` URL are not written.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  article HTML, with the title, author, date and source URL. ProPublica's in-body
  promotion is removed first: related-story promos ("Read More" boxes), reader
  call-outs asking for tips, reporter-contact boxes and their buttons, and the
  feed footer "The post ... appeared first on ProPublica." If an item has under
  200 characters of text, the PDF is made from the title and summary with the
  note "Article body not available from source".
- **Freshness gate.** Items older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  items without a parseable date are skipped.
- **Forward-only.** The feed exposes the latest items (about 10), not the archive.
  Collection starts when the connector is turned on; the daily poll keeps up with
  the publishing rate.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the item title. **Published:** the RSS `pubDate`.
- **Description:** `By <author>. Topics: <categories>.` followed by the feed
  summary; when the summary is only the feed footer, the opening of the article
  text (about 500 characters) is used. At most 2,000 characters.
- **Author:** the Organization "ProPublica". **Marking:** TLP:CLEAR on the Report
  and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `propublica-<slug>.pdf`.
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

- **Feed error:** the cycle is skipped; the next poll retries.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it while it is still in the feed.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `ProPublica`, `propublica` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (24 h). |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `ProPublica` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `PROPUBLICA_BASE_URL` | `https://www.propublica.org` | Source site root. |
| `PROPUBLICA_FEED_PATH` | `/feed/` | RSS feed path. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the feed, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
