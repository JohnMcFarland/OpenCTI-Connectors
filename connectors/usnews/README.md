# U.S. News & World Report OpenCTI Connector

External-import connector that ingests new articles from
[U.S. News & World Report](https://www.usnews.com) into OpenCTI as Report
containers, one per RSS feed item, each with a PDF of the live article page
attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the feed-specific parts.

- **Source.** The per-section RSS feeds at `https://www.usnews.com/rss/{key}`,
  chosen with `USNEWS_FEEDS` (default `money,health,education,opinion`; also
  available: `news`, `travel`). Each feed is a rolling window of recent items
  with no pagination; every poll re-reads all configured feeds. Items are
  de-duplicated by link across feeds (the first feed listed wins).
- **Feed fetch needs a browser.** The site's CDN blocks plain HTTP clients
  (the request hangs with no response). A plain GET is tried first; for the
  feeds it cannot read, a headless Chromium is started once per poll, a page is
  parked on `www.usnews.com` and each feed is read with a same-origin `fetch()`
  from that page. The browser is used **only** for this feed fetch.
- **Item fields.** Everything comes from the feed: link, title, description,
  `pubDate` and author (`<author>email (Name)</author>` or `<dc:creator>`).
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/url`), which
  loads and prints the live article page with its generic article selectors.
  The PDF byline carries the item's author when the feed names one.
- **Freshness gate.** Items older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  items without a parseable date are skipped.
- **Forward-only.** The feeds expose a recent-items window, not the archive.
  Collection starts when the connector is turned on.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the item title (the link when the title is empty). **Published:** the RSS `pubDate`.
- **Description:** `By {author}. {feed description}` when the item names an
  author, otherwise the feed description (at most 2,000 characters).
- **Author:** the Organization "US News". **Marking:** TLP:CLEAR on the Report
  and on the file. **Confidence:** 50.
- **External Reference:** the article URL ("Source article on usnews.com").
- **File:** `usnews-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. Jobs are files under `/state/classify-queue` and
  survive restarts; a classifier fallback is retried 30 minutes later, up to
  `CLASSIFY_RETRIES` times. On the first run after a start, items already
  present with the default type are queued once. The connector's account
  needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **One feed unreadable:** logged; the other feeds are still processed.
- **No feed readable (or the browser cannot start):** the cycle is skipped; the
  next poll retries.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `US News`, `usnews` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` here (kit default `3600`) | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `US News` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `USNEWS_FEEDS` | `money,health,education,opinion` | Feed keys to read (`money`, `news`, `health`, `education`, `opinion`, `travel`). |
| `USNEWS_NAV_TIMEOUT` | `60000` | Milliseconds for the browser page load used by the feed fetch. |

## Running and tests

```
python -m pytest -q test_main.py      # offline; no browser needed
python main.py --dry-run              # reads the feeds (needs Playwright + Chromium), writes nothing
```

## Deployment

- The image is based on the Playwright image and keeps Chromium, which this
  source needs for the feed fetch only. For that reason the container keeps
  `mem_limit: 2g` instead of the 512m used by browser-free kit connectors.
- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
