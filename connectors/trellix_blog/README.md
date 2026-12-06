# Trellix Blog OpenCTI Connector

External-import connector that ingests new posts from the
[Trellix blog](https://www.trellix.com/blogs/) into OpenCTI as Report
containers, one per post, each with a PDF of the article attached. By default
it is scoped to the **Research** and **Platform** categories.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the Trellix-specific parts.

- **One source surface.** The English sitemap declared in `robots.txt`
  (`{base_url}/en.sitemap.xml`). The origin publishes no RSS feed and no
  paginated listing, so the sitemap is the corpus. Post URLs have the form
  `/blogs/<category>/<slug>/`; only the categories in `TRELLIX_CATEGORIES` are
  kept, newest `<lastmod>` first.
- **Page loads.** The origin's edge rejects plain HTTP clients, so pages are
  fetched with `curl_cffi` impersonating a desktop browser. Only posts whose
  `<lastmod>` falls inside the freshness window (plus one day) are loaded: a post
  is never modified before it is published, so an older `<lastmod>` cannot belong
  to a fresh post. A failed load is retried up to `TRELLIX_PAGE_RETRIES` times,
  then the post is skipped for this poll.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  article container (`.stories-category`), with the title, date and source URL.
  If a post has under 200 characters of text, the PDF is made from the title and
  description with the note "Article body not available from source".
- **Freshness gate.** Posts older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  posts without a parseable date are skipped.
- **Forward-only.** Collection starts when the connector is turned on; the daily
  poll covers the window several times over.

## Publication dates

The inherited McAfee Enterprise and FireEye posts carry a `releaseDate` meta tag
overwritten with the 2022 migration date, so `published` is resolved in this order:

1. The first `Month D, YYYY` in the article's own dateline (`p.dateline`, read only
   from inside the article container) that is not labelled `Updated`.
2. `<meta name="releaseDate">`.
3. Neither: the post is skipped as undated.

Dateline formats vary across eras (`February 23, 2021`, `Aug 24, 2021`,
`NOV 08, 2018`, a year running straight into the next sentence) and the parser
covers all of them.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, canonical article URL)` (the page's canonical link
  when it is a blog post URL, else the sitemap URL). An existing Report is skipped
  before anything is rendered, so every write is idempotent (`update=False`).
- **Name:** `og:title` (else the article heading). **Published:** see above.
- **Description:** `<meta name="description">` (else `og:description`; empty when
  the post has neither).
- **Author:** the Organization "Trellix". **Marking:** TLP:CLEAR on the Report and
  on the file. **Confidence:** 50.
- **External Reference:** the canonical article URL.
- **File:** `trellix-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) with the article text when `CRUCIBLE_COLLECTOR_URL` is set.
  The poll never waits on the classifier. Jobs are files under
  `/state/classify-queue` and survive restarts; a classifier fallback is retried
  30 minutes later, up to `CLASSIFY_RETRIES` times. On the first run after a start,
  items already present with the default type are queued once. The connector's
  account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Sitemap error:** the cycle is skipped; the next poll retries.
- **Article page error:** retried, then the post is skipped for this poll and
  tried again on the next one while it is inside the window.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Trellix Blog`, `trellix_blog` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between page loads and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Trellix` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `TRELLIX_BASE_URL` | `https://www.trellix.com` | Source site root. |
| `TRELLIX_SITEMAP_URL` | (empty) | Sitemap URL; empty = `{base_url}/en.sitemap.xml`. |
| `TRELLIX_CATEGORIES` | `research,platform` | Comma-separated category slugs; add `perspectives` for corporate content. |
| `TRELLIX_PAGE_RETRIES` | `3` | Tries per article page load. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the sitemap and pages, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
