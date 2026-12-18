# Migration Observatory OpenCTI Connector

External-import connector that ingests articles from the
[Migration Observatory](https://migrationobservatory.ox.ac.uk) into OpenCTI as Report containers, one per
article, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Source.** The Yoast sitemaps of the three publication types
  (`briefing-sitemap.xml`, `commentary-sitemap.xml`, `report-sitemap.xml`), then
  one plain HTTP GET per article page. The WordPress REST API does not expose
  these post types, and the RSS feed only carries a 2019 placeholder post.
- **Scope.** Briefings, commentaries and reports (UK migration data and
  analysis). Press releases, charts, people and project pages are not read. The
  section index pages (`/resources/briefings/`, ...) are skipped.
- **Dates.** Briefings and many commentaries are living documents revised in
  place. The page shows the date of its current edition under the title, and
  that date is the Report's published date (JSON-LD `datePublished`, the first
  edition, is the fallback). A minor edit that keeps the shown date does not
  make a page fresh. Since the Report ID is the URL, a document revised again
  later is not written twice.
- **Window.** Only sitemap entries whose `<lastmod>` falls inside the freshness
  window (`CONNECTOR_MAX_AGE_DAYS`, default 7) are loaded, oldest first.
- **Politeness.** `robots.txt` asks for a 600-second crawl delay, so
  `CONNECTOR_REQUEST_DELAY` defaults to 600 here. The site publishes a few items a
  month, so a daily poll loads only a handful of pages.
- **Promotion filter.** Event, webinar, conference and video announcements,
  vacancy, newsletter and podcast posts are skipped by a title/slug regex
  (`MIGRATION_OBSERVATORY_PROMO_EXCLUDE`).
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from
  the article HTML, with the title, date and source URL. If an article has
  under 200 characters of text, the PDF is made from the title and description
  with the note "Article body not available from source".

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the article title. **Published:** the edition date shown under the title (else JSON-LD `datePublished`).
- **Description:** the page's `og:description` (at most 2,000 characters).
- **Author:** the Organization "Migration Observatory". **Marking:** TLP:CLEAR
  on the Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `migobs-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. On the first run after a start, items already present
  with the default type are queued once. The connector's account needs the
  right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Sitemap error:** a failed section is logged and the others are still read;
  when every section fails, the cycle is skipped. The next poll retries.
- **Single-page error:** that article is skipped this poll and retried on the
  next while its lastmod is still in the window.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Migration Observatory`, `migration_observatory` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (24h). |
| `CONNECTOR_REQUEST_DELAY` | `600` | Seconds between requests and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and listing window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Migration Observatory` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `MIGRATION_OBSERVATORY_BASE_URL` | `https://migrationobservatory.ox.ac.uk` | Source site root. |
| `MIGRATION_OBSERVATORY_SECTIONS` | `briefing,commentary,report` | Comma-separated Yoast sitemap names to read ({name}-sitemap.xml). |
| `MIGRATION_OBSERVATORY_PROMO_EXCLUDE` | see `config.yml` | Title/slug regex for publisher promotion posts; `off` = rule off. |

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
