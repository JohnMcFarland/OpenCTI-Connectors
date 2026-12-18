# The 404 Media connector

Imports new articles from [404 Media](https://www.404media.co), an independent technology and
science journalism outlet, into OpenCTI. Each article becomes one Report with a PDF of the
article attached.

- Source: the public listing pages of the 404 Media site (`/`, then `/page/N/`), read with a
  plain HTTP client. No account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** investigative reporting on surveillance technology, data brokers, hacking and
  cybercrime, platform policy, privacy, and the misuse of AI and online services.
- **Analyst use:** keeps a searchable, dated record of what 404 Media reported and when. This
  is useful for:
  - background on surveillance vendors, data leaks and online criminal ecosystems;
  - timelines ("when was this first reported?");
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** articles change, move or disappear. The attached PDF is the
  article as it stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is journalism for
  reading, search and citation. Entity extraction, if wanted, is left to enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not interpret the article or add labels, entities or relationships of its own.
- **Read the public site, not the API.** The site runs on Ghost, whose Content API needs a key
  that is not public. The public listing pages are walked instead, with a plain HTTP client and
  no browser.
- **Theme links first, generic links as a fallback.** Article links come from the theme's post
  cards. If a page has no cards (a theme change), every single-segment link on the site host is
  used, minus known non-article paths, so a redesign degrades rather than stops collection.
- **Clean body, rendered elsewhere.** The connector extracts the article body itself, removes
  the member call-to-action blocks, and sends that HTML to the shared `pdf-renderer`. No PDF
  library runs in this container.
- **Recent only.** A freshness gate (7 days) keeps the connector to new reporting and also ends
  the listing walk: once a page holds nothing fresh, older pages are not read. A first run or a
  restart never floods the platform.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI
  is skipped before any PDF is made. An article whose URL is already an External Reference on
  the platform under a different Report id is also skipped, so it is not written twice.
- **Skip the publisher's own promotions.** Subscription and sale posts are dropped by a
  title/slug regex, because they are not reporting.
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only what is
  specific to 404 Media.

## What it does

On every poll the connector:

1. Walks the listing: `{base_url}/`, then `{base_url}/page/2/`, `/page/3/` and so on. It stops
   at an HTTP 404 (end of pagination), at a page with no new article links, at the first page
   whose new articles are all older than `CONNECTOR_MAX_AGE_DAYS`, or after 500 pages.
2. Takes the article links from the post cards (`a.post-card__image`, `.post-card__title a`).
   A URL listed on more than one page (the featured post) is read once.
3. Loads every new article page found, `CONNECTOR_REQUEST_DELAY` seconds apart, and reads:
   - the title (`og:title`, else `<title>`);
   - the description (`og:description`);
   - the published date (`article:published_time`, else JSON-LD `datePublished`);
   - the body: the first of `.post__content`, `.gh-content`, `.post-content`,
     `.post-full-content`, `article .kg-canvas`, `article`, with `.outpost-pub-container`
     blocks removed.
4. Skips the following:
   - articles whose page could not be loaded, or has no title;
   - publisher promotions matching `FOUR04MEDIA_PROMO_EXCLUDE`;
   - articles with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - articles with no content container;
   - articles already in OpenCTI (by Report id, or by an existing External Reference with the
     same URL).
5. For each remaining article, sends the cleaned body HTML to the shared `pdf-renderer`
   service. If the body has under 200 characters of text, the PDF is made from the title and
   description with the note "Article body not available from source".
6. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds
   before the next article.
7. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 6 hours in `config.yml`.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title (the URL slug when the title is empty) |
| Published | The article's publish date from the page |
| Description | The page's `og:description`, at most 2,000 characters |
| Author | Organization "404 Media" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (`{base_url}/<slug>/`) |
| File | `404media-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type from the title, description and body text. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Listing page 1 unreachable or HTTP error | The poll is skipped; the next poll tries again. |
| A later listing page fails | The walk ends there and the articles already read are processed. |
| Listing page 1 has no article links | Logged as a warning (template change?); nothing is written. |
| An article page fails to load | That article is skipped this poll and retried on the next poll while it is fresh. |
| External Reference lookup fails | That article is skipped this poll; it is never written blind. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped; it is tried again on the next poll while it is fresh. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts, and are retried (5 minutes after an error, 30 minutes after a classifier fallback, up to `CLASSIFY_RETRIES` times). |
| Connector account cannot update Reports | The classify worker does not start; jobs stay queued and an error is logged. |
| Invalid `FOUR04MEDIA_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `404 Media`, `404media` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls (set in `config.yml`; the kit default is 3600) |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between listing pages, article loads and Reports |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; also bounds the listing walk |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `404 Media` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `FOUR04MEDIA_BASE_URL` | `https://www.404media.co` | Site root |
| `FOUR04MEDIA_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on the title and on the URL slug (hyphens read as spaces); `off` turns it off |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`; it is required. The `pdf-renderer`
   service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. The compose file mounts `./state` at `/state` for the classify queue.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** the listing walk normally ends within the first few pages, because it stops
  at the first page with nothing fresher than 7 days. Usually only the articles published since
  the previous poll are new.
- **First run:** only articles from the last 7 days.
- **Load on the site:** each poll reads the listing pages of the walk plus one GET for every
  article on them, including articles already imported, `CONNECTOR_REQUEST_DELAY` seconds
  apart. The dedup check comes after the page load, because the date and title live on the
  article page.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > 404 Media.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Site reachable" at start, then per poll a "Fetched N items; listing pages: P,
     articles loaded: A" line and a "Run complete" summary.
   - *Problems:* "Listing page 1 has no article links" or repeated "Failed to fetch listing".

### The data is right

4. **Fresh articles arrive.** Open the newest article on 404media.co that is at least one poll
   interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "404 Media", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, without the member sign-up blocks.
   - A PDF with only the title and description and the note "Article body not available from
     source" means the page body had under 200 characters of text.
7. **Promotions skipped.** Find a subscription or sale post on the site.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within a few minutes of
     import.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for articles already imported.
   - Searching one article title still returns exactly one Report.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Works complete with 0 created while the site has new articles | Listing template changed (no card links and the fallback found none), or the date meta tags moved |
| Many "stale/undated" skips in the summary | Article pages failing to load, missing dates, or promotions: all are counted there; read the log |
| Reports with summary-only PDFs | Little public body text on the page, or the body container selector no longer matches |
| No new works at all | Container stopped, or crashing at start (bad promo regex, missing marking) |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- Every poll loads every article page on the walked listing pages, even ones already imported.
- When a page shows under 200 characters of body text, the PDF holds only the title and
  description.
- The run summary counts page-load failures, missing titles, promotions, missing content and
  articles already held under another id as "stale/undated", so that number is not only stale
  items.
- A renderer refusal (403/422) is not remembered; the article is rendered again on every poll
  while it is fresh.
- Article images depend on the renderer reaching the publisher's image hosts.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live site, writes nothing
```

The tests cover:

- HTML stripping and slugs;
- article links from the post cards, and the generic-link fallback with its filters;
- the listing walk: it stops at a stale page, reads each URL once, ends at a 404, and fails the
  poll only when page 1 fails;
- metadata from Open Graph and JSON-LD;
- the content container and the removal of the member call-to-action;
- article fields and the skip rules;
- skipping publisher promotions;
- one article end to end.
