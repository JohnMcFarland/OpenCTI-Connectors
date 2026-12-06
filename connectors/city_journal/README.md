# City Journal OpenCTI Connector

External-import connector that ingests new immigration, crime and
public-safety articles from [City Journal](https://www.city-journal.org/)
(Manhattan Institute) into OpenCTI as Report containers, one per article, each
with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Discovery.** The site RSS feed (`{base_url}/rss.xml`), read with a plain HTTP
  client. It carries the title, summary, date, author and the article's topic
  categories, but not the body. The WordPress REST API is not public on this
  site.
- **Scope.** An item is kept when one of its categories (for example "Public
  Safety") or its title matches `CITY_JOURNAL_SCOPE_REGEX` (immigration, public
  safety, crime, policing and related terms). `off` keeps every article.
- **Promotion filter.** The daily newsletter digest, multimedia, podcast and
  video items and fundraising or job notices are skipped by a regex over title,
  URL path and categories (`CITY_JOURNAL_PROMO_EXCLUDE`; `off` turns it off).
- **Article page.** Each kept item that is fresh and not a promotion is loaded
  once. The body is the `#article-content` container with the in-article
  newsletter sign-up block, forms, scripts and the closing author bio removed.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  cleaned body HTML, with the title, author, date and source URL. If the body has
  under 200 characters of text, the PDF is made from the title and summary with
  the note "Article body not available from source".
- **Freshness gate.** Items older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  items without a parseable date are skipped; their pages are not loaded.
- **Forward-only.** The feed holds the latest 10 items (two to three days), not
  the archive. Collection starts when the connector is turned on; the 4-hour
  poll keeps the window sampled often enough that items do not roll off
  between polls.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the item title. **Published:** the RSS `pubDate`.
- **Description:** the feed summary (at most 2,000 characters).
- **Author:** the Organization "City Journal". **Marking:** TLP:CLEAR on the
  Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `city-journal-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. Jobs are files under `/state/classify-queue` and
  survive restarts.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Feed unreachable, non-200 or not a feed:** the cycle is skipped; the next
  poll retries.
- **Article page error:** that article is skipped and retried on the next poll
  while it is inside the window.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `City Journal`, `city_journal` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `14400` | Seconds between polls (set here; the kit default is 3600). |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between requests. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `City Journal` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `CITY_JOURNAL_BASE_URL` | `https://www.city-journal.org` | Source site root. |
| `CITY_JOURNAL_FEED_URL` | `{base_url}/rss.xml` | RSS feed URL. |
| `CITY_JOURNAL_SCOPE_REGEX` | immigration/crime/public-safety terms | Scope regex over categories and title; `off` keeps every article. |
| `CITY_JOURNAL_PROMO_EXCLUDE` | newsletter/media/job terms | Promotion regex over title, URL path and categories; `off` = rule off. |
| `CITY_JOURNAL_USER_AGENT` | identifying connector UA | HTTP User-Agent for feed and page requests. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the feed and pages, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
