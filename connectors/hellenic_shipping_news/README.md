# Hellenic Shipping News OpenCTI Connector

External-import connector that ingests articles from
[Hellenic Shipping News](https://www.hellenicshippingnews.com) into OpenCTI as
Report containers, one per post, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the kit
writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the REST, scope and description parts.

- **One source surface.** Everything comes from the site's WordPress REST API
  (`/wp-json/wp/v2/posts`): title, excerpt, dates, link and the full article HTML
  (`content.rendered`), 100 posts per request. The live page is never loaded.
- **Scoped by category.** Only the categories in `HSN_CATEGORIES` are read
  (server-side filter). The default is 14 categories across security, legal and
  insurance; geopolitics, energy and economy; and shipping operations:

  | Id | Category | Id | Category |
  |---|---|---|---|
  | 27 | International Shipping News | 109 | Piracy and Security News |
  | 101 | Commodity News | 112 | Port News |
  | 103 | Oil & Companies News | 113 | Freight News |
  | 105 | Shipbuilding News | 115 | Marine Insurance P&I Club News |
  | 107 | World Economy News | 118 | Shipping Law News |
  | 108 | General Energy News | 122 | Dry Bulk Market |
  | 124 | Shipping: Emission Possible | 125 | IMF/OECD News |

- **Recurring data series dropped by title.** `HSN_TITLE_EXCLUDE` (a
  case-insensitive regex) skips machine-generated series that share categories with
  real articles: Baltic Dry Index tickers, GAC port bulletins, container indices
  and weekly container reports, ENGINE bunker outlooks, vessel auction listings and
  Fujairah inventory reports. Editorial series are kept.
- **Freshness gate.** Posts older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  undated posts are skipped.
- **Window, no cursor.** Each poll reads only the posts published inside the
  freshness window (WordPress `after` = now minus `CONNECTOR_MAX_AGE_DAYS`), oldest
  first, `HSN_PER_PAGE` per request with `HSN_PAGE_DELAY` seconds between requests.
  Older posts could never be written, so no cursor is kept; the Report id check
  makes reading the window again on each poll safe.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent.
- **Name:** the post title. **Published:** the post's `date_gmt` (else
  `modified_gmt`).
- **Description:** "Original source: X." when the article ends with "Source: X"
  (most articles are syndicated), then the post excerpt. URLs are removed; at most
  2,000 characters.
- **Author:** the Organization "Hellenic Shipping News". **Marking:** TLP:CLEAR on
  the Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `hellenic-<slug>.pdf`, made by the shared `pdf-renderer` service
  (`POST /render/html`) from the article HTML, with the title, date and source URL.
  If the article has under 200 characters of text, the PDF is made from the title
  and excerpt with the note "Article body not available from source".
- **Report type:** `open-source-reporting` at write time, then the classifier
  service's type (below).
- **No labels, entities, observables or relationships.**

## Report type (asynchronous classification)

- With `CRUCIBLE_COLLECTOR_URL` set, each new Report is queued in
  `CLASSIFY_QUEUE_DIR` (`/state/classify-queue` on the `./state:/state` volume;
  one JSON file per Report, kept across restarts) by the shared
  `microservices/classify_queue.py`.
- One background worker asks the classifier service (`/classify`) about one job at a
  time, sending the first 4,000 characters of the article text. It waits as long as
  the classifier takes (10 s connect timeout, 2-hour guard), replaces
  `report_types` when a different type comes back, retries after 5 minutes if the
  classifier is unreachable, and tries `CLASSIFY_RETRIES` times (30 minutes
  apart) when the classifier itself falls back.
- On the first run after a start, posts already in OpenCTI that still have the
  default type are queued once.
- The worker needs the account to be able to update Reports (KNOWLEDGE_KNUPDATE);
  without it the worker does not start and jobs stay queued.
- After every run the log reports `classify queue: N pending, M done since start`.

## Failure handling

- **REST error on the first page:** the cycle is skipped; the next poll retries.
  A later page failing keeps the posts already read.
- **pdf-renderer unavailable or busy:** the run ends at that post; the next poll
  retries it while it is inside the window.
- **Renderer refuses the content (HTTP 403/422):** the post is logged and skipped.

## Configuration

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`. The connector-kit settings have the same names in every kit connector.

| Variable | Default | Description |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | (none) | Platform URL and the connector's service-account token. |
| `CONNECTOR_ID` | (none) | Unique connector ID (`uuidgen`). |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Hellenic Shipping News`, `hellenic_shipping_news` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `3600` | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between written Reports. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate, and the REST window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Hellenic Shipping News` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier itself falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `HSN_BASE_URL` | `https://www.hellenicshippingnews.com` | Source site root. |
| `HSN_CATEGORIES` | the 14 ids above | WordPress category ids (server-side OR filter). |
| `HSN_TITLE_EXCLUDE` | the series above | Title regex; empty = off. An invalid regex fails closed. |
| `HSN_PER_PAGE` | `100` | REST page size (capped at 100). |
| `HSN_PAGE_DELAY` | `30` | Seconds between REST page requests. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # posts in the window, writes nothing
```

The dry run reads the posts in the window and prints, for each, whether it would
be written and its word count. It never renders anything and never
contacts OpenCTI.

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`, and mounts
  `microservices/` read-only at `/microservices` and a writable `state/` folder at
  `/state`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.

## Source policy

The site's `robots.txt` asks for `Crawl-Delay: 30` and signals that reference use
is permitted. The connector reads only the REST API, waits `HSN_PAGE_DELAY` (30 s)
between page requests, and uses the content for reference in a private OpenCTI
instance, not for model training. Any redistribution must respect the publisher's
terms.
