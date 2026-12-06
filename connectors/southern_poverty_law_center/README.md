# Southern Poverty Law Center OpenCTI Connector

External-import connector that ingests new articles from the
[Southern Poverty Law Center](https://www.splcenter.org) (hate and extremism
tracking, civil rights litigation and research) into OpenCTI as Report
containers, one per article, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the site-specific parts.

- **One source surface.** The Yoast SEO sitemaps (`{base_url}/sitemap_index.xml`);
  the site's REST API returns nothing and its RSS feed answers 403. Only these
  post types are read: Hatewatch, stories, reports, press releases, extremist
  files, case docket, Hopewatch, guides and policies.
- **Window.** A sub-sitemap is read only when its `<lastmod>` in the index is
  inside the freshness window, and only its URLs whose own `<lastmod>` is inside
  the window are loaded (an article is never published after its last change).
  At most 300 article pages are loaded per poll, newest first.
- **URL scope.** English article pages only: `/resources/<type>/<slug>/` and
  `/presscenter/<slug>/`. Language variants (`/es/`, `/zh/`, ...) and archive
  listing pages are dropped.
- **Article page.** One plain HTTP request per article for the metadata (Yoast
  JSON-LD, then Open Graph) and the body (`.entry-content`, without navigation,
  related-content, newsletter and alert blocks). Requests are
  `CONNECTOR_REQUEST_DELAY` seconds apart (the site's robots.txt asks for 10).
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  cleaned article HTML, with the title, date, author and source URL. If an article
  has under 200 characters of text, the PDF is made from the title and summary
  with the note "Article body not available from source".
- **Freshness gate.** Articles older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  articles without a parseable date are skipped. No cursor is kept; the archive
  is not backfilled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the page title. **Published:** the page `datePublished` (then
  `article:published_time`, `article:modified_time`, the sitemap `<lastmod>`).
- **Description:** `[<post type>] <page description>`, e.g. `[Hatewatch] ...`
  (at most 2,000 characters).
- **Author:** the Organization "Southern Poverty Law Center". **Marking:** TLP:CLEAR
  on the Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `splc-<slug>.pdf`.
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

- **Sitemap index error:** the cycle is skipped; the next poll retries.
- **Sub-sitemap or article page error:** logged and skipped for this poll; the
  next poll retries while the article is inside the window.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Southern Poverty Law Center`, `southern_poverty_law_center` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (24 h). |
| `CONNECTOR_REQUEST_DELAY` | `10` | Seconds between requests (robots.txt crawl delay). |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Southern Poverty Law Center` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `SPLC_BASE_URL` | `https://www.splcenter.org` | Source site root. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the sitemaps and pages, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
