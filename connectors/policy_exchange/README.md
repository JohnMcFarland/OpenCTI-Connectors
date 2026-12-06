# Policy Exchange OpenCTI Connector

External-import connector that ingests new [Policy Exchange](https://policyexchange.org.uk/)
(UK) publications on immigration, crime, policing and security into OpenCTI as
Report containers, one per publication, each with a PDF of the publication
page attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Discovery.** The Yoast publications sitemap
  (`/publications-sitemap.xml`), read with a plain HTTP client. The
  publications post type is not exposed by the WordPress REST API, and the RSS
  feed carries only a few legacy posts. More sitemaps (for example
  `opinionpiece-sitemap.xml`) can be added in `POLICY_EXCHANGE_SITEMAP_URLS`.
- **Window.** Only entries whose `lastmod` falls inside the freshness window
  (`CONNECTOR_MAX_AGE_DAYS`) are loaded; a publication cannot be published after
  it was last modified. No cursor is kept; the Report id check makes re-reading
  the window safe.
- **Publication page.** Each entry in the window is loaded once. The title and
  subtitle come from the page headings (Open Graph title as fallback), the date
  from the date shown on the page (JSON-LD `datePublished` as fallback), the
  body from the page's text blocks before the "Related Publications" block, and
  the full-report PDF link from the download button.
- **Scope.** A publication is kept when its title or subtitle matches
  `POLICY_EXCHANGE_SCOPE_REGEX` (immigration, small boats, crime, policing,
  prisons, terrorism, extremism, security and related terms), or its text
  matches it at least `POLICY_EXCHANGE_SCOPE_MIN_BODY_HITS` times (default 3).
  `off` keeps every publication.
- **Promotion filter.** Events, podcasts, vacancies and fundraising notices are
  skipped by a title/URL regex (`POLICY_EXCHANGE_PROMO_EXCLUDE`; `off` turns it
  off).
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  publication summary HTML, with the title, date and source URL. The full report
  stays on the publisher's site and is linked as a second External Reference. If
  the summary has under 200 characters of text, the PDF is made from the title
  and description with the note "Article body not available from source".
- **Freshness gate.** Publications older than `CONNECTOR_MAX_AGE_DAYS` (default 7)
  and publications without a parseable date are skipped.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the page title, with the subtitle after a colon when there is one.
  **Published:** the date shown on the page (JSON-LD `datePublished` as fallback).
- **Description:** the start of the summary text (at most 600 characters).
- **Author:** the Organization "Policy Exchange". **Marking:** TLP:CLEAR on the
  Report and on the file. **Confidence:** 50.
- **External References:** the publication URL, then the full-report PDF when
  the page links one.
- **File:** `policy-exchange-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. Jobs are files under `/state/classify-queue` and
  survive restarts.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Sitemap unreachable:** that sitemap is skipped; when none could be read the
  cycle is skipped. The next poll retries.
- **Publication page error:** that page is skipped and retried on the next poll
  while its `lastmod` is inside the window.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it.
- **Renderer refuses the content (HTTP 403/422):** the item is logged and skipped.

## Configuration

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`; an empty variable falls back to the default. The connector-kit
settings have the same names in every kit connector.

| Variable | Default | Description |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | (none) | Platform URL and the connector's service-account token. |
| `CONNECTOR_ID` | (none) | Unique connector ID (`uuidgen`). |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Policy Exchange`, `policy_exchange` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `43200` | Seconds between polls (set here; the kit default is 3600). |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between requests. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and sitemap window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Policy Exchange` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `POLICY_EXCHANGE_SITEMAP_URLS` | publications sitemap | Comma-separated sitemap URLs. |
| `POLICY_EXCHANGE_SCOPE_REGEX` | immigration/crime/security terms | Scope regex (case-insensitive); `off` keeps every publication. |
| `POLICY_EXCHANGE_SCOPE_MIN_BODY_HITS` | `3` | Body matches that put a publication in scope without a title match. |
| `POLICY_EXCHANGE_PROMO_EXCLUDE` | event/job terms | Promotion regex on title and URL path; `off` = rule off. |
| `POLICY_EXCHANGE_USER_AGENT` | identifying connector UA | HTTP User-Agent. The site drops some browser-like agents; keep an honest client name. |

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
