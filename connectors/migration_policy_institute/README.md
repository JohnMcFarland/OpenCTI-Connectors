# Migration Policy Institute OpenCTI Connector

External-import connector that ingests new research, commentary and press releases from the
[Migration Policy Institute](https://www.migrationpolicy.org) into OpenCTI as Report containers, one per article, each with
a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the site-specific parts.

- **Source.** The listings `/research` and `/about/newsroom`, newest first, then
  `?page=1`, `?page=2`, ... until a page has no new article inside the freshness window
  (at most 10 pages). The site rate-limits fast walks (HTTP 429).
- **Month-only dates.** The site dates its reports by month ("November 2026"). Such a
  report counts as fresh until `CONNECTOR_MAX_AGE_DAYS` after the end of that month; the
  Report id check stops repeats.
- **Article pages.** Each article in the window is loaded once (title, authors, topics,
  body and footnotes). Share links, cards, media contacts and buttons are removed.
- **Languages and sub-brands.** Spanish and MPI Europe pages in the listings are kept.
- **Out of scope.** Podcasts, data hub, multimedia, events and staff pages.
- **No browser.** The pages are served to a plain HTTP client with an honest
  User-Agent. A 403, a 429 or a challenge page stops the fetch for that poll and
  is logged as an error; nothing is worked around.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  cleaned body HTML. If the body has under 200 characters of text, the renderer
  prints the live page instead (`POST /render/url`); if it refuses that too, the
  PDF is made from the title and summary.
- **Promotion posts.** Webinar, fundraising and hiring posts of the publisher are
  skipped by a regex on the title and slug (`MPI_PROMO_EXCLUDE`).
- **Forward-only.** Articles older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  articles without a date are skipped; the archive is not backfilled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **URL form:** the article URL without query and trailing slash, the same as in
  earlier versions, so the ids are the same.
- **Name:** the page's `h1`. **Published:** the date on the listing card or page header; for a month-only date, the first of the month.
- **Description:** `By {authors}. Published by {sub-brand}. Type: ... Topics: ...` and the page summary (at most 2,000 characters).
- **Author:** the Organization "Migration Policy Institute". **Marking:** TLP:CLEAR on the Report and on
  the file. **Confidence:** 50.
- **External Reference:** the article URL. **File:** `mpi-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by the shared
  background worker that asks the classifier service when
  `CRUCIBLE_COLLECTOR_URL` is set. Jobs are files under `/state/classify-queue`
  and survive restarts. The connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **No listing readable, or no article cards (site template changed):** logged as an
  error; the cycle is skipped.
- **Article page error:** that article is skipped and retried next poll.
- **pdf-renderer unavailable:** the run stops and writes nothing for that item; the
  next poll retries it.
- **Renderer refuses the content (HTTP 403/422):** the item is logged and skipped.

## Configuration

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`. The connector-kit settings have the same names in every kit connector.

| Variable | Default | Description |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | (none) | Platform URL and the connector's service-account token. |
| `CONNECTOR_ID` | (none) | Unique connector ID (`uuidgen`). |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Migration Policy Institute`, `migration_policy_institute` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between page loads and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; also bounds the listing walk. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Migration Policy Institute` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `MPI_BASE_URL` | `https://www.migrationpolicy.org` | Site root. |
| `MPI_LISTING_URLS` | `/research,/about/newsroom` | Comma-separated listing paths or URLs. |
| `MPI_PROMO_EXCLUDE` | (built-in list) | Case-insensitive regex of promotion posts to skip. `off` = rule off. |

The settings of earlier versions that the kit replaces (`MPI_POLL_INTERVAL`,
`MPI_REQUEST_DELAY`, `MPI_MAX_REPORTS`, `MPI_CONFIDENCE`, `MPI_REPORT_TYPE`,
`MPI_TLP`, `MPI_AUTHOR_NAME`, `MPI_PDF_RENDER_TIMEOUT`, `MPI_PLAYWRIGHT_NAV_TIMEOUT`,
`MPI_RENDER_RETRIES`) are no longer read. Remove them, and any old
`MPI_LISTING_URLS` value, from the override.

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the site, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Run once with `CONNECTOR_DRY_RUN=true` to check that the site answers that host,
  then with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
