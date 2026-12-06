# Cato Institute OpenCTI Connector

External-import connector that ingests new immigration pieces from the
[Cato Institute](https://www.cato.org/immigration) into OpenCTI as Report
containers, one per article, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Source.** The site's public RSS feeds, by default the "Cato at Liberty" blog
  feed (`/rss/blog`) and the recent op-eds feed (`/rss/recent-opeds`), read with a
  plain HTTP client. Each item carries the full article HTML (`content:encoded`),
  so article pages are never loaded. The HTML pages, including the `/immigration`
  topic page, sit behind a bot-protection service that refuses automated
  clients; the feeds are served normally. A protection page served in place of
  a feed counts as a failed fetch and is retried on the next poll.
- **Immigration scope.** The feeds carry no topic terms, so the scope is applied
  in the connector: an item is kept when its title or summary matches
  `CATO_INSTITUTE_SCOPE_REGEX`, or when its body text matches it at least
  `CATO_INSTITUTE_SCOPE_MIN_BODY_HITS` times (default 5). A piece about
  immigration names the subject many times; a passing mention does not. `off`
  keeps every item.
- **Promotion filter.** Podcast-episode posts, events, internships, job and
  fundraising notices are skipped by a title/URL regex
  (`CATO_INSTITUTE_PROMO_EXCLUDE`; `off` turns it off).
- **De-duplication.** An item listed in more than one feed is read once; the
  query string is dropped from links.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from the
  feed HTML, with the title, author, date and source URL. If an item has under 200
  characters of text, the PDF is made from the title and summary with the note
  "Article body not available from source".
- **Freshness gate.** Items older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  items without a parseable date are skipped.
- **Forward-only.** The feeds expose about ten days of items, not the archive.
  Collection starts when the connector is turned on; the 6-hour poll keeps the
  window sampled often enough that items do not roll off between polls.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the item title. **Published:** the RSS `pubDate`.
- **Description:** the feed summary (at most 2,000 characters).
- **Author:** the Organization "Cato Institute". **Marking:** TLP:CLEAR on the
  Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `cato-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. Jobs are files under `/state/classify-queue` and
  survive restarts.
- **No labels, entities, observables or relationships.**

## Failure handling

- **A feed unreachable, non-200 or a protection page:** that feed is skipped this
  cycle; when no feed could be read the cycle is skipped. The next poll retries.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Cato Institute`, `cato_institute` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls (set here; the kit default is 3600). |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between requests. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Cato Institute` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `CATO_INSTITUTE_FEED_URLS` | blog + recent op-eds feeds | Comma-separated RSS feed URLs. |
| `CATO_INSTITUTE_SCOPE_REGEX` | immigration terms | Scope regex (case-insensitive); `off` keeps every item. |
| `CATO_INSTITUTE_SCOPE_MIN_BODY_HITS` | `5` | Body matches that put an item in scope without a title/summary match. |
| `CATO_INSTITUTE_PROMO_EXCLUDE` | podcast/event/job terms | Promotion regex on title and URL path; `off` = rule off. |
| `CATO_INSTITUTE_USER_AGENT` | identifying connector UA | HTTP User-Agent for feed requests. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the feeds, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
- The source sits behind bot protection. If the feeds start returning protection
  pages for long periods, the run log says so on every poll; lengthen
  `CONNECTOR_POLL_INTERVAL` rather than retrying faster.
