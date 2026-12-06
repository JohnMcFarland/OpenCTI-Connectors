# Carnegie Endowment for International Peace OpenCTI Connector

External-import connector that ingests new research articles from the
[Carnegie Endowment for International Peace](https://carnegieendowment.org)
into OpenCTI as Report containers, one per article, each with a PDF of the
article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the site-specific parts.

- **One source surface.** The research sitemap (`{base_url}/sitemaps/research-0.xml`)
  is fetched with a plain HTTP client. The site has no RSS feed.
- **English only.** Translated variants (paths starting `/ru/`, `/zh/`, `/ar/`,
  `/fr/`, `/hi/`) are dropped.
- **Window.** Only sitemap entries whose `<lastmod>` is inside the freshness window
  (`CONNECTOR_MAX_AGE_DAYS`) are loaded; older entries could never pass the gate.
  Article pages are loaded `CONNECTOR_REQUEST_DELAY` seconds apart.
- **Article page.** Title, description and authors come from the schema.org
  JSON-LD, then Open Graph and meta tags. The published date is the first
  parseable of `article:published_time`, `citation_publication_date` and the
  JSON-LD `datePublished`; without one, the first day of the `/YYYY/MM/` month in
  the URL. The article body is the first of `.cms-html.html-block`,
  `.white-scheme`, `article` that holds text (largest match); a chart embed
  (`.cms-html.html-block`) inside the `.white-scheme` body gives way to that body.
  Navigation, scripts, styles, iframes and share/related blocks are removed.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  cleaned article body, with the title, authors, date and source URL. If the body
  has under 200 characters of text, the PDF is made from the title and
  description with the note "Article body not available from source".
- **Freshness gate.** Articles older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  articles without a usable date are skipped.
- **Forward-only.** Collection starts when the connector is turned on; the daily
  poll keeps well inside the 7-day window.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)` over the sitemap URL. An existing
  Report is skipped before anything is rendered, so every write is idempotent
  (`update=False`).
- **Name:** the article title. **Published:** the article date (see above).
- **Description:** the article description (at most 2,000 characters).
- **Author:** the Organization "Carnegie Endowment for International Peace".
  **Marking:** TLP:CLEAR on the Report and on the file. **Confidence:** 50.
- **External References:** the article URL; and, when the article links the
  publisher's full-text PDF on `assets.carnegieendowment.org`, that PDF URL.
- **File:** `carnegie-<slug>.pdf`.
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

- **Sitemap error:** the cycle is skipped; the next poll retries.
- **Article page error (network or non-200):** the article is skipped this poll and
  retried on the next poll while it is inside the window.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Carnegie Endowment for International Peace`, `carnegie_endowment` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between article requests and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and sitemap window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Carnegie Endowment for International Peace` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `CARNEGIE_ENDOWMENT_BASE_URL` | `https://carnegieendowment.org` | Source site root. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the sitemap and pages, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
