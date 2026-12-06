# Mediendienst Integration OpenCTI Connector

External-import connector that ingests the news stream of
[Mediendienst Integration](https://mediendienst-integration.de) into OpenCTI as
Report containers, one per news item, each with a PDF of the page attached. The
service publishes German-language articles, research pieces and fact sheets on
migration, integration and asylum, including crime statistics. Titles and bodies
are German.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the kit
writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Source: the news listing** (`{base_url}/news/`, a TYPO3 news list). The site
  has no RSS feed and no sitemap. Page 1 holds about 100 cards (several months),
  so a normal poll reads one listing page; the walk only follows the pager while
  every card on a page is inside the freshness window.
- **Two kinds of card.** A news article (`/news/<slug>/`) and a fact-sheet update,
  which links to an evergreen fact-sheet page (for example
  `/kriminalitaet/menschenhandel/...`), often with a text fragment pointing at the
  new passage. The fragment is dropped and the Report URL is the page URL. The
  Report keeps the card's headline and date; the PDF holds the whole fact sheet.
- **Per item:** one plain HTTP GET of the page for `og:description` (the summary)
  and the body (`.news-text-wrap`; side boxes, related items and chart iframes
  are removed).
- **Promotion filter.** Events (section tag "Veranstaltung"), podcasts, newsletter,
  donation and job items are skipped by a regex over the tag, title and slug
  (`MEDIENDIENST_INTEGRATION_PROMO_EXCLUDE`).
- **Known limit.** A fact sheet that already has a Report keeps it: a later update
  to the same fact sheet has the same URL and is counted as already present.

- **Name:** the card headline. **Published:** the card's `datetime`.
- **Description:** the card kicker and `og:description`, at most 2,000 characters.
- **Author:** the Organization "Mediendienst Integration". **Confidence:** 50.
- **File:** `mediendienst-<slug>.pdf`.

## Source settings

| Variable | Default | Description |
|---|---|---|
| `MEDIENDIENST_INTEGRATION_BASE_URL` | `https://mediendienst-integration.de` | Source site root. |
| `MEDIENDIENST_INTEGRATION_LISTING_URL` | (empty) | Listing URL; empty = `{base_url}/news/`. |
| `MEDIENDIENST_INTEGRATION_PROMO_EXCLUDE` | see `config.yml` | Tag/title/slug regex for publisher promotion items; `off` = rule off. |

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Marking:** `REPORT_TLP` (TLP:CLEAR) on the Report and on the file.
- **External Reference:** the article URL.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. Jobs are files under `/state/classify-queue` and
  survive restarts. The connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Source error:** the cycle is skipped (or cut short and the items already read
  are used); the next poll retries.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it while it is still in the window.
- **Renderer refuses the content (HTTP 403/422):** the item is logged and skipped.
- **Classifier unreachable or busy:** the Report keeps the default type; the job
  stays queued and is retried.

## Kit settings

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`. These have the same names in every kit connector.

| Variable | Default | Description |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | (none) | Platform URL and the connector's service-account token. |
| `CONNECTOR_ID` | (none) | Unique connector ID (`uuidgen`). |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | see `config.yml` | Seconds between requests and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate (forward-only; no archive backfill). |
| `PDF_RENDERER_URL`, `PDF_RENDER_TIMEOUT` | `http://pdf-renderer:8000`, `120` | The shared PDF service. |
| `REPORT_CONFIDENCE` | see `config.yml` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | connector name | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES`, `CLASSIFY_QUEUE_DIR` | `3`, `/state/classify-queue` | Classify retries and job folder. |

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
