# Defense One OpenCTI Connector

External-import connector that ingests new articles from
[Defense One](https://www.defenseone.com) (US defense and national security news) into
OpenCTI as Report containers, one per article, each with a PDF of the article
attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the site-specific parts.

- **One source surface.** The RSS feed (`/rss/all/`, about 23 items, newest first, no
  pagination), fetched with a plain HTTP client.
- **Feed repair.** The publisher escapes the CDATA wrapper of `content:encoded`, which
  makes a feed parser drop the article text. The wrapper is removed before parsing,
  so each item yields the full article and the article page is not loaded.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the feed
  article HTML. If a feed item has under 200 characters of text, the renderer loads
  the live article page instead (`POST /render/url`).
- **Skipped.** Sponsor and event sections (by URL), and posts matching
  `DEFENSE_ONE_PROMO_EXCLUDE`.
- **Freshness gate.** Articles older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  articles without a parseable date are skipped. The archive is not backfilled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`, the same id earlier versions of this
  connector wrote. An existing Report is skipped before anything is rendered.
- **Name:** the article title. **Published:** the article's publish date.
- **Description:** `By <author>. <feed summary> [<categories>]`; the opening of the article when the
  feed has no summary. At most 2,000 characters.
- **Author:** the Organization "Defense One". **Marking:** TLP:CLEAR on
  the Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL. **File:** `defense-one-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker that asks the classifier service when `CRUCIBLE_COLLECTOR_URL` is set.
  Jobs are files under `/state/classify-queue` and survive restarts. The
  connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Feed error:** the cycle is skipped; the next poll retries.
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
| `CONNECTOR_REQUEST_DELAY` | `1` (config) | Seconds between items (robots.txt crawl-delay: 1). |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Defense One` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `DEFENSE_ONE_BASE_URL` | `https://www.defenseone.com` | Source site root. |
| `DEFENSE_ONE_RSS_URL` | `https://www.defenseone.com/rss/all/` | RSS feed URL. |
| `DEFENSE_ONE_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on the title and the URL slug (hyphens as spaces); matching publisher promotion posts are skipped. `off` = rule off. |

Earlier versions read `DEFENSE_ONE_POLL_INTERVAL`, `_REQUEST_DELAY`, `_MAX_REPORTS`,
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
