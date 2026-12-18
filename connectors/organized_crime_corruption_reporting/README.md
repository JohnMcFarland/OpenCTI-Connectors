# Organized Crime and Corruption Reporting Project OpenCTI Connector

External-import connector that ingests new articles from
the [Organized Crime and Corruption Reporting Project](https://www.occrp.org)
(OCCRP, investigative journalism) into
OpenCTI as Report containers, one per article, each with a PDF of the article
attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the site-specific parts.

- **Sitemaps.** Every poll reads `/sitemap.xml` and all `sitemap_articles_N.xml` files in
  full and takes the English (`/en/`) URLs whose `lastmod` is inside the freshness
  window, newest first, at most 100. No position is kept between polls.
- **Per article.** One plain GET of the page gives the title, description, publish date
  (page date element, `article:published_time` or JSON-LD) and body.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from that body.
- **No headline-only PDFs.** A page with under 100 words of body is not written; the
  run log warns with the count, and the page is tried again at the next poll. Many
  such pages mean the page template changed or the body needs a browser.
- **Skipped.** Announcement, event and job sections (by URL), and posts matching
  `ORGANIZED_CRIME_CORRUPTION_REPORTING_PROMO_EXCLUDE`.
- **Freshness gate.** Articles older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  articles without a parseable date are skipped. The archive is not backfilled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`, the same id earlier versions of this
  connector wrote. An existing Report is skipped before anything is rendered.
- **Name:** the article title. **Published:** the article's publish date.
- **Description:** the page's `og:description`. At most 2,000 characters.
- **Author:** the Organization "Organized Crime and Corruption Reporting Project". **Marking:** TLP:CLEAR on
  the Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL. **File:** `occrp-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker that asks the classifier service when `CRUCIBLE_COLLECTOR_URL` is set.
  Jobs are files under `/state/classify-queue` and survive restarts. The
  connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Sitemap index error, or no sub-sitemap readable:** the cycle is skipped.
- **Article page error:** that article is skipped; the next poll retries it.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it.
- **Renderer refuses the content (HTTP 403/422):** the item is logged and skipped.

## Configuration

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`. The connector-kit settings have the same names in every kit connector.

| Variable | Default | Description |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | (none) | Platform URL and the connector's service-account token. |
| `CONNECTOR_ID` | (none) | Unique connector ID (`uuidgen`). |
| `CONNECTOR_POLL_INTERVAL` | `86400` (config) | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `1` (config) | Seconds between requests and items (robots.txt crawl-delay: 1). |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Organized Crime and Corruption Reporting Project` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `ORGANIZED_CRIME_CORRUPTION_REPORTING_BASE_URL` | `https://www.occrp.org` | Source site root. |
| `ORGANIZED_CRIME_CORRUPTION_REPORTING_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on the title and the URL slug (hyphens as spaces); matching publisher promotion posts are skipped. `off` = rule off. |

Earlier versions read `ORGANIZED_CRIME_CORRUPTION_REPORTING_POLL_INTERVAL`, `_REQUEST_DELAY`, `_MAX_REPORTS`,
`_CONFIDENCE`, `_REPORT_TYPE`, `_TLP` and `_AUTHOR_NAME`. These are now ignored;
use the kit names above.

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
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
