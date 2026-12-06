# American Immigration Council OpenCTI Connector

External-import connector that ingests articles from the
[American Immigration Council](https://www.americanimmigrationcouncil.org) into OpenCTI as Report containers, one per
article, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Source.** The WordPress REST API, read with a plain HTTP client: post types
  `blog` (`/wp-json/wp/v2/blog`), `report` (research reports, fact sheets and
  local spotlights) and `posts` (press releases, case studies and news analysis).
  `content.rendered` carries the full article HTML, so the article page is never
  loaded.
- **Window.** Each poll reads only the entries published inside the freshness
  window (`CONNECTOR_MAX_AGE_DAYS`, default 7; REST `after=`), oldest first. No
  cursor is kept; the Report ID check makes re-reading the window safe.
- **Scope.** Everything the three post types publish (all immigration policy).
  `AMERICAN_IMMIGRATION_COUNCIL_POST_TYPES` narrows or widens the list.
- **Promotion filter.** The publisher's own impact reports and snapshots,
  donation, gala, webinar, event and job posts are skipped by a title/slug regex
  (`AMERICAN_IMMIGRATION_COUNCIL_PROMO_EXCLUDE`).
- **Rate limit.** The site's CDN answers bursts with an HTTP 429 challenge.
  Requests are spaced by `CONNECTOR_REQUEST_DELAY` (default 10 s here); a 429 is
  retried twice, after 30 and 60 seconds, and a post type that still fails is
  skipped for that poll only.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from
  the article HTML, with the title, date and source URL. If an article has
  under 200 characters of text, the PDF is made from the title and description
  with the note "Article body not available from source".

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the article title. **Published:** `date_gmt` (else `modified_gmt`).
- **Description:** the excerpt, else the SEO description (`yoast_head_json`) (at most 2,000 characters).
- **Author:** the Organization "American Immigration Council". **Marking:** TLP:CLEAR
  on the Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `aic-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. On the first run after a start, items already present
  with the default type are queued once. The connector's account needs the
  right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Listing error (any post type):** the other post types are still read; when
  every post type fails, the cycle is skipped. The next poll retries.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `American Immigration Council`, `american_immigration_council` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (24h). |
| `CONNECTOR_REQUEST_DELAY` | `10` | Seconds between requests and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and listing window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `American Immigration Council` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `AMERICAN_IMMIGRATION_COUNCIL_BASE_URL` | `https://www.americanimmigrationcouncil.org` | Source site root. |
| `AMERICAN_IMMIGRATION_COUNCIL_POST_TYPES` | `blog,report,posts` | Comma-separated REST post types to read. |
| `AMERICAN_IMMIGRATION_COUNCIL_PROMO_EXCLUDE` | see `config.yml` | Title/slug regex for publisher promotion posts; `off` = rule off. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the API, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
