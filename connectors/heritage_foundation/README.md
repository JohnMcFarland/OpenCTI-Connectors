# The Heritage Foundation OpenCTI Connector

External-import connector that ingests new immigration and border-security
pieces from [The Heritage Foundation](https://www.heritage.org/immigration) into
OpenCTI as Report containers, one per article, each with a PDF of the article
attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Source.** The site-wide RSS feed (`{base_url}/rss`), read with a plain HTTP
  client. Each item's `<description>` carries the full article HTML, so article
  pages are never loaded (they refuse automated clients; the feed does not).
  The site offers no per-topic feed.
- **Scope.** Heritage URLs have the form `/<topic>/<type>/<slug>`. An item is
  kept when its topic segment is one of `HERITAGE_FOUNDATION_TOPICS` (default
  `immigration,border-security`), or when its title matches
  `HERITAGE_FOUNDATION_TITLE_SCOPE` (immigration terms), which catches pieces
  filed under another topic. `off` turns the title rule off.
- **Promotion filter.** Event, video, podcast and explainer pages and
  fundraising or job notices are skipped by a title/URL regex
  (`HERITAGE_FOUNDATION_PROMO_EXCLUDE`; `off` turns it off).
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  feed HTML, with the title, author, date and source URL. If an item has under 200
  characters of text, the PDF is made from the title and summary with the note
  "Article body not available from source".
- **Freshness gate.** Items older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  items without a parseable date are skipped.
- **Forward-only.** The feed holds the latest 20 items site-wide (about one to
  two weeks), not the archive. Collection starts when the connector is turned
  on; the 6-hour poll keeps the window sampled often enough that items do not
  roll off between polls.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the item title. **Published:** the RSS `pubDate`.
- **Description:** the first paragraph of the article (at most 600 characters).
- **Author:** the Organization "The Heritage Foundation". **Marking:** TLP:CLEAR on the
  Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `heritage-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. Jobs are files under `/state/classify-queue` and
  survive restarts.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Feed unreachable, non-200 or not a feed:** the cycle is skipped; the next
  poll retries.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it.
- **Renderer refuses the content (HTTP 403/422):** the item is logged and skipped.

## Configuration

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`; an empty variable falls back to the default. The connector-kit
settings have the same names in every kit connector.

| Variable | Default | Description |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | (none) | Platform URL and the connector's service-account token. |
| `CONNECTOR_ID` | (none) | Unique connector ID (`uuidgen`). |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `The Heritage Foundation`, `heritage_foundation` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls (set here; the kit default is 3600). |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between requests. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `The Heritage Foundation` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `HERITAGE_FOUNDATION_BASE_URL` | `https://www.heritage.org` | Source site root. |
| `HERITAGE_FOUNDATION_FEED_URL` | `{base_url}/rss` | RSS feed URL. |
| `HERITAGE_FOUNDATION_TOPICS` | `immigration,border-security` | URL topic segments kept; `off` = no topic rule. |
| `HERITAGE_FOUNDATION_TITLE_SCOPE` | immigration terms | Title regex for pieces under other topics; `off` = rule off. |
| `HERITAGE_FOUNDATION_PROMO_EXCLUDE` | event/media/job terms | Promotion regex on title and URL path; `off` = rule off. |
| `HERITAGE_FOUNDATION_USER_AGENT` | identifying connector UA | HTTP User-Agent for the feed request. |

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
