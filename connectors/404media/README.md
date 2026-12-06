# 404 Media OpenCTI Connector

External-import connector that ingests new articles from
[404 Media](https://www.404media.co) into OpenCTI as Report containers, one per
article, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the site-specific parts.

- **One source surface.** The site runs on Ghost; its Content API needs a key
  that is not public, so the public front-end listing is walked with a plain HTTP
  client: `{base_url}/`, then `{base_url}/page/N/`. Article links are taken from
  the theme's post cards (`a.post-card__image`, `.post-card__title a`); if a page
  has no cards, every single-segment link on the site host is used, minus known
  non-article paths (`tag`, `author`, `about`, `podcast`, ...). A URL listed on
  more than one page (the featured post) is read once.
- **Walk bounds.** The walk stops at an HTTP 404 (end of pagination), at a page
  with no new article links, or at the first page whose new articles are all
  older than `CONNECTOR_MAX_AGE_DAYS`.
- **Per article.** One GET of the article page gives the title (`og:title`, else
  `<title>`), the description (`og:description`), the published date
  (`article:published_time`, else JSON-LD `datePublished`) and the body: the first
  of `.post__content`, `.gh-content`, `.post-content`, `.post-full-content`,
  `article .kg-canvas`, `article`, with the member call-to-action blocks
  (`.outpost-pub-container`) removed.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from that
  cleaned body HTML, with the title, date and source URL. If the body has under 200
  characters of text, the PDF is made from the title and description with the note
  "Article body not available from source".
- **Freshness gate.** Articles older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  articles without a parseable date are skipped. The publisher's own subscription
  and sale posts are skipped by `FOUR04MEDIA_PROMO_EXCLUDE`. Articles whose page has no title,
  no content container, or could not be loaded are skipped and retried next poll.
- **Forward-only.** Collection starts when the connector is turned on; the archive
  is not backfilled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Earlier versions.** Reports written by earlier versions of this connector had
  ids derived from name and date. An article whose URL is already an External
  Reference, with no Report under the new id, is skipped ("already ingested by an
  earlier version"), so nothing is written twice.
- **Name:** the page title. **Published:** the page's published date.
- **Description:** `og:description` (at most 2,000 characters).
- **Author:** the Organization "404 Media". **Marking:** TLP:CLEAR on the Report and
  on the file. **Confidence:** 50.
- **External Reference:** the article URL (`{base_url}/<slug>/`).
- **File:** `404media-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) with the title, description and article body text when
  `CRUCIBLE_COLLECTOR_URL` is set. The poll never waits on the classifier. Jobs
  are files under `/state/classify-queue` and survive restarts; a classifier
  fallback is retried 30 minutes later, up to `CLASSIFY_RETRIES` times. On the
  first run after a start, items already present with the default type are
  queued once. The connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Listing page 1 error:** the cycle is skipped; the next poll retries. A later
  listing page error ends the walk with the articles already read.
- **Article page error:** that article is skipped; the next poll retries it while
  it is still inside the window.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `404 Media`, `404media` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `21600` (config) | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `3` (config) | Seconds between page loads and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; also bounds the listing walk. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `404 Media` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `FOUR04MEDIA_BASE_URL` | `https://www.404media.co` | Source site root. |
| `FOUR04MEDIA_PROMO_EXCLUDE` | `support (cyber )?journalism\|cyber monday sale\|black friday sale\|subscription sale\|gift (a )?subscription` | Case-insensitive regex on the title and the URL slug (hyphens as spaces); matching publisher promotion posts are skipped. `off` = rule off. |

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
