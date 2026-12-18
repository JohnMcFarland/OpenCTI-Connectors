# Pew Research Center OpenCTI Connector

External-import connector that ingests articles from the
[Pew Research Center](https://www.pewresearch.org) into OpenCTI as Report containers, one per
article, each with a PDF of the article attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the source-specific parts.

- **Source.** The WordPress REST API, read with a plain HTTP client, for the
  post types `posts` (reports), `short-read`, `fact-sheet`, `feature` and
  `decoded`. (The topic RSS feed returns an empty body.)
- **Scope.** The Immigration & Migration topic only: the category with slug
  `PEW_RESEARCH_CENTER_TOPIC_SLUG` (default `immigration-migration`) and all of
  its sub-categories, resolved from `/wp-json/wp/v2/categories` on every poll.
  The topic page on the site lists posts that carry only a sub-topic category,
  so the whole sub-tree is matched, client-side.
- **One Report per report.** A multi-chapter report is stored as one top-level
  post plus child posts (chapters, appendix, methodology, acknowledgments).
  Only the top-level post is written; child posts are skipped as
  `report chapter`. The publisher's report PDF, when listed in
  `report_materials`, is added as a second External Reference.
- **Window.** Each poll lists only entries published inside the freshness
  window (`CONNECTOR_MAX_AGE_DAYS`, default 7; REST `after=`), oldest first,
  then re-fetches each in-topic entry for its full content.
- **Promotion filter.** Webinar, livestream, newsletter, podcast, quiz and job
  posts are skipped by a title/slug regex (`PEW_RESEARCH_CENTER_PROMO_EXCLUDE`).
- **Volume.** The topic publishes about once or twice a month, so most polls
  write nothing.
- **PDF.** Made by the shared `pdf-renderer` service (`POST /render/html`) from
  the article HTML, with the title, date and source URL. If an article has
  under 200 characters of text, the PDF is made from the title and description
  with the note "Article body not available from source".

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`. An existing Report is skipped before
  anything is rendered, so every write is idempotent (`update=False`).
- **Name:** the article title. **Published:** `date_gmt` (else `modified_gmt`).
- **Description:** the excerpt (at most 2,000 characters).
- **Author:** the Organization "Pew Research Center". **Marking:** TLP:CLEAR
  on the Report and on the file. **Confidence:** 50.
- **External Reference:** the article URL.
- **File:** `pew-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by a background
  worker (shared `microservices/classify_queue.py`) that asks the classifier
  service (`/classify`) when `CRUCIBLE_COLLECTOR_URL` is set. The poll never
  waits on the classifier. On the first run after a start, items already present
  with the default type are queued once. The connector's account needs the
  right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Throttling:** the CDN sometimes answers a burst with HTTP 403 or 429; such
  a request is retried twice, after 30 and 60 seconds.
- **Category error:** the topic resolved on an earlier poll is reused; with
  none, the cycle is skipped.
- **Listing error:** on the first post type the cycle is skipped; a later
  post type failing keeps the types already read. The next poll retries.
- **Single-entry fetch error:** that entry is skipped this poll and retried
  on the next while it is still in the window.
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Pew Research Center`, `pew_research_center` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (24h). |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between requests and between items. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and listing window. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `REPORT_AUTHOR_NAME` | `Pew Research Center` | Author Organization name. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `PEW_RESEARCH_CENTER_BASE_URL` | `https://www.pewresearch.org` | Source site root. |
| `PEW_RESEARCH_CENTER_TOPIC_SLUG` | `immigration-migration` | Category slug of the topic; the topic and all its sub-topics are kept. |
| `PEW_RESEARCH_CENTER_POST_TYPES` | `posts,short-read,fact-sheet,feature,decoded` | Comma-separated REST post types to read. |
| `PEW_RESEARCH_CENTER_PROMO_EXCLUDE` | see `config.yml` | Title/slug regex for publisher promotion posts; `off` = rule off. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the API, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host, and the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
