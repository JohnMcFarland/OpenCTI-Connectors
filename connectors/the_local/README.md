# The Local OpenCTI Connector

External-import connector that ingests new articles from
[The Local](https://www.thelocal.com) (English-language news from European countries) into OpenCTI as Report containers, one per article, limited to crime and immigration coverage, each with a PDF attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Discovery.** The publisher's tag RSS feeds,
  `{feed_base}/{edition}/{tag}` (default `https://feeds.thelocal.com/rss`), for
  every edition in `THE_LOCAL_EDITIONS` (default `se,de,fr,dk,it,es,at,ch,no`) and
  every tag in `THE_LOCAL_TAGS` (default `crime,immigration`). Each feed lists the
  latest 20 items of the tag; an article listed under several tags is read once.
  The tag feeds are the scope rule.
- **Per article.** Only items whose feed date is inside the freshness window,
  and that are not promotion, are loaded (`CONNECTOR_REQUEST_DELAY` apart). One
  GET of the article page gives the title (`og:title`), the dek
  (`og:description`), the published time (`article:published_time`), the author
  and the body (`.article-single__content` without the newsletter form and ad slots).
- **Membership articles.** Pages marked `article:content_tier` "locked" normally
  still carry the full body and are written. One with under 200 characters of
  body text is skipped as "members-only, no usable body" (any other page without
  a usable body: "no usable body") and counted in the cycle log line.
- **Promotion skipped.** Newsletters ("Inside Sweden" and the like),
  word-of-the-day and puzzle posts, podcasts, membership and partner content
  (`THE_LOCAL_PROMO_EXCLUDE` on the title and slug).
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) with the
  title, author, date and source URL. If the body has under 200 characters of
  text, the PDF is made from the title and description with the note
  "Article body not available from source".
- **Freshness gate.** Items older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  items without a parseable date are skipped.
- **Forward-only.** Collection starts when the connector is turned on; the
  archive is not backfilled.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the article title. **Published:** the article's published date (UTC).
- **Description:** `The Local (<edition>). Tags: <tags>. By <author>.` followed by the dek. At most 2,000 characters.
- **Author:** the Organization "The Local". **Marking:** TLP:CLEAR on the Report
  and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `the-local-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. Jobs are files under `/state/classify-queue` and
  survive restarts. The connector's account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Feed error:** that feed is skipped for the poll; when every feed fails the cycle is skipped.
- **Article page error:** that article is skipped; the next poll retries it while it is still in the window.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it.
- **Renderer refuses the content (HTTP 403/422):** the item is logged and skipped.
- **Classifier unreachable or busy:** the Report keeps the default type; the job
  stays queued and is retried.

## Configuration

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`. The connector-kit settings have the same names in every kit connector.

| Variable | Default | Description |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | (none) | Platform URL and the connector's service-account token. |
| `CONNECTOR_ID` | (none) | Unique connector ID (`uuidgen`). |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `The Local`, `the_local` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between requests and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; also bounds each poll. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `The Local` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `THE_LOCAL_FEED_BASE` | `https://feeds.thelocal.com/rss` | Tag feed root. |
| `THE_LOCAL_EDITIONS` | `se,de,fr,dk,it,es,at,ch,no` | Edition codes (thelocal.<code>); empty = default. |
| `THE_LOCAL_TAGS` | `crime,immigration` | Tag feeds read per edition; empty = default. |
| `THE_LOCAL_PROMO_EXCLUDE` | (empty = built-in rule) | Promotion regex on title and slug (hyphens as spaces); `off` = rule off. |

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
