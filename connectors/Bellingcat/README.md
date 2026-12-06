# Bellingcat OpenCTI Connector

External-import connector that ingests [Bellingcat](https://www.bellingcat.com)
investigative output into OpenCTI as Report containers, one per article, each
with a PDF of the live article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the Bellingcat-specific parts.

- **Archives, not the API.** The site's WordPress REST content routes are
  disabled, so the connector walks the public archives in `BELLINGCAT_ARCHIVES`
  (category or tag paths): `/<archive>/`, then `/<archive>/page/N/`. Article
  links are taken from the server-rendered listing by the dated permalink shape
  `/<segment>/YYYY/MM/DD/<slug>/` (any first segment). A URL listed in more than
  one archive is read once.
- **Window.** An archive walk stops at the first page with no permalink inside
  the freshness window, at a 404 (end of pagination) or at a page with no
  article links, so each poll reads only a page or two per archive.
- **Metadata.** For each article inside the window, one plain HTTP request reads
  the page's Open Graph tags: `og:title` (a trailing "- bellingcat" is removed),
  `og:description`, and `article:published_time` (JSON-LD `datePublished` as a
  fallback), and the article body text for the classifier. Articles outside the
  window are never loaded.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/url`), which
  loads and prints the live article (article container
  `.singular__content__text__content`; related-post cards removed). No browser
  runs in this container.
- **Freshness gate.** Articles older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  articles without a published timestamp are skipped.
- **Forward-only.** Collection starts when the connector is turned on; the archive
  history is not backfilled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`). Articles
  already held by a Report from an earlier version of this connector are found
  by their External Reference URL and skipped.
- **Name:** the page title. **Published:** the page's `article:published_time`.
- **Description:** the page's `og:description` (at most 2,000 characters).
- **Author:** the Organization "Bellingcat", never the article byline.
  **Marking:** TLP:CLEAR on the Report and on the file. **Confidence:** 60.
- **External Reference:** the article URL.
- **File:** `bellingcat-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The classifier is
  given the title, the description and the article body text (read from the
  same page load, same container as the PDF). The poll never waits on the
  classifier. Jobs are files under `/state/classify-queue` and
  survive restarts; a classifier fallback is retried 30 minutes later, up to
  `CLASSIFY_RETRIES` times. On the first run after a start, items already present
  with the default type are queued once. The connector's account needs the right
  to update Reports.
- **No labels, entities, observables or relationships.** The archive an article
  came from is not recorded on the Report.

## Failure handling

- **No archive readable:** the cycle is skipped; the next poll retries. One
  failing archive does not stop the others.
- **Article page unreachable:** the article is skipped; the next poll retries it
  while it is inside the window.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Bellingcat`, `bellingcat` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls (compose value; kit default 3600). |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between page loads and between written Reports. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and archive window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `60` | OpenCTI confidence (compose value; kit default 50). |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Bellingcat` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `BELLINGCAT_BASE_URL` | `https://www.bellingcat.com` | Source site root. |
| `BELLINGCAT_ARCHIVES` | `/category/news/,/category/resources/,/tag/open-source-in-short/` | Archive paths to walk, comma-separated, each starting and ending with `/`. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the archives, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.

## License note

Bellingcat content is published under a Creative Commons license (check the
exact variant against the publisher's terms). Internal ingestion under TLP:CLEAR
with attribution is consistent with those terms; any redistribution must respect
NonCommercial/NoDerivatives conditions if present.
