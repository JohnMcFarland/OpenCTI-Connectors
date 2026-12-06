# SANS Institute Blog OpenCTI Connector

External-import connector that ingests new blog posts from
[SANS Institute](https://www.sans.org/blog) into OpenCTI as Report containers,
one per article, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the site-specific parts.

- **Listing.** The blog listing (`{base_url}/blog`, then `/blog?page=N`) is read
  with a plain HTTP client. The site serves it newest first with a date on every
  card, so the walk stops at the first page with no card inside the freshness
  window. Only links under `/blog/` are kept. The blog sitemap is not used: all
  of its entries carry the same `lastmod`, so it cannot tell new posts from old.
- **Article page.** Each card inside the window is loaded once. Title,
  description, publication date and authors come from the page's JSON-LD
  `BlogPosting` block (CSS selector and Open Graph fallbacks). The body is the
  page's rich-text blocks joined in page order (the site splits longer posts
  over several blocks), with navigation, scripts, share and related-post
  blocks removed.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  cleaned body HTML, with the title, authors, date and source URL. If the body has
  under 200 characters of text, the PDF is made from the title and description
  with the note "Article body not available from source".
- **Freshness gate.** Articles older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  articles without a parseable date are skipped.
- **Course updates.** Titles naming a SANS course code (for example `SEC541`)
  together with the word "update" are course announcements and are skipped.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)` with the URL in the form
  `https://www.sans.org/blog/<slug>` (no trailing slash, no query). An existing
  Report is skipped before anything is rendered, so every write is idempotent
  (`update=False`).
- **Name:** the page headline. **Published:** the page `datePublished`.
- **Description:** `By <authors>. ` followed by the page description (at most
  2,000 characters).
- **Author:** the Organization "SANS Institute". **Marking:** TLP:CLEAR on the
  Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `sans-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) with the article body text when `CRUCIBLE_COLLECTOR_URL`
  is set. The poll never waits on the classifier. Jobs are files under
  `/state/classify-queue` and survive restarts; a classifier fallback is retried
  30 minutes later, up to `CLASSIFY_RETRIES` times. On the first run after a
  start, items already present with the default type are queued once. The
  connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Listing error on the first page:** the cycle is skipped; the next poll retries.
  A later page failing keeps the cards already read.
- **Article page error or no content container:** that article is skipped and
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `SANS Institute`, `sans_institute` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (set here; the kit default is 3600). |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between requests. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `SANS Institute` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `SANS_INSTITUTE_BASE_URL` | `https://www.sans.org` | Source site root; the listing is `{base_url}/blog`. |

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
