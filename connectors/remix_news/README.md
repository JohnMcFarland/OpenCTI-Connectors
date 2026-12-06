# Remix News OpenCTI Connector

External-import connector that ingests the migration and crime coverage of
[Remix News](https://rmx.news), a Central European English-language news site,
into OpenCTI as Report containers, one per article, each with a PDF of the
article attached.

**Reliability.** Remix News is a partisan outlet with a right-wing editorial line
and low reliability. Its Reports are written with confidence 30 (the kit default
is 50) and the author Organization's description says so. Treat its reporting as
unverified and corroborate it with other sources.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the kit
writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Source: WordPress REST API** (`/wp-json/wp/v2/posts`). Each poll reads every
  post published inside the freshness window (`after=`), oldest first. The
  listing carries the full body (`content.rendered`), so no article page is loaded.
- **Scope (client-side, any one is enough):** a scope category
  (`REMIX_NEWS_CATEGORY_IDS`: crime, migration, migrant crisis, illegal migrants),
  a scope tag (`REMIX_NEWS_TAG_IDS`: migrant crime, migrant crisis, illegal
  migrants and similar) or a title match (`REMIX_NEWS_TITLE_SCOPE`). The title
  rule is needed because the site often puts migrant-crime stories under its
  generic "article" category only. With all three empty, every article is kept.
- **Promotion filter.** Sponsored content, video-only posts and static pages (by
  category), and newsletter, subscription, donation and podcast posts (by a
  title/slug regex, `REMIX_NEWS_PROMO_EXCLUDE`).
- **PDF.** Made by the shared `pdf-renderer` (`POST /render/html`) from the body HTML.

- **Name:** the post title. **Published:** `date_gmt`.
- **Description:** the excerpt (else the SEO description), at most 2,000 characters.
- **Author:** the Organization "Remix News". **Confidence:** 30.
- **File:** `remixnews-<slug>.pdf`.

## Source settings

| Variable | Default | Description |
|---|---|---|
| `REMIX_NEWS_BASE_URL` | `https://rmx.news` | Source site root. |
| `REMIX_NEWS_CATEGORY_IDS` | `1,1751,104989,104279` | Scope categories; empty = rule off. |
| `REMIX_NEWS_TAG_IDS` | see `config.yml` | Scope tags; empty = rule off. |
| `REMIX_NEWS_TITLE_SCOPE` | see `config.yml` | Title regex for migration and crime stories; `off` = rule off. |
| `REMIX_NEWS_PROMO_EXCLUDE` | see `config.yml` | Title/slug regex for promotion posts; `off` = rule off. |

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
