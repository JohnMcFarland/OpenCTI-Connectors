# Hellenic Shipping News connector

Imports new articles from [Hellenic Shipping News](https://www.hellenicshippingnews.com), a
Greece-based maritime and shipping trade-news publisher, into OpenCTI. Each post becomes one
Report with a PDF of the article attached.

- Source: the site's WordPress REST API (`/wp-json/wp/v2/posts`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** 14 categories chosen for security, legal, economic and operational value:

  | Id | Category | Id | Category |
  |---|---|---|---|
  | 27 | International Shipping News | 109 | Piracy and Security News |
  | 101 | Commodity News | 112 | Port News |
  | 103 | Oil & Companies News | 113 | Freight News |
  | 105 | Shipbuilding News | 115 | Marine Insurance P&I Club News |
  | 107 | World Economy News | 118 | Shipping Law News |
  | 108 | General Energy News | 122 | Dry Bulk Market |
  | 124 | Shipping: Emission Possible | 125 | IMF/OECD News |

  Much of the site is syndicated from other outlets; the description names the original
  publisher when the article does.
- **Analyst use:**
  - maritime security: piracy, attacks on shipping, sanctions and shadow-fleet reporting;
  - trade, energy and commodity flows, port disruption and freight markets;
  - timelines and sourcing, with a citable URL and a preserved copy of the text.
- **Why a PDF:** articles change or disappear. The attached PDF is the article as it stood
  when imported, so a citation can still be checked later.
- **What it is not:** no market data series, no vessel or port entities, no indicators. It
  is open-source reporting for reading, search and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not add labels, entities or relationships.
- **One source surface.** The REST API returns each post's title, excerpt, dates, link and
  full article HTML (`content.rendered`), so the live page is never loaded. That is one
  request per 100 posts instead of one per article.
- **A category allowlist, not the full corpus.** The site holds tens of thousands of posts,
  dominated by routine market-data tickers. The connector reads only the 14 categories above,
  filtered server-side. Not read: the Greek-market categories, the Greek front-page
  catch-all (it mirrors everything), section mirrors, interviews, videos, social media, and
  the daily, weekly and monthly ticker and periodic-report categories. Changing scope is a
  setting (`HSN_CATEGORIES`), not a code change.
- **Some categories are kept even though they carry tickers.** Dry Bulk Market (122) is
  about half Baltic Dry Index ticker posts, but the rest is real market commentary and trade
  flow reporting, so the category stays and the tickers are dropped by title. A
  "Report/Analysis" category was left out because it held only weekly time-charter estimate
  tables.
- **Recurring data series dropped by title.** The ticker posts share their category with
  substantive posts and carry no distinguishing tag, so only the title can separate them.
  `HSN_TITLE_EXCLUDE` is a case-insensitive regex that skips Baltic Dry Index tickers, GAC
  port bulletins, container indices and weekly container reports, ENGINE bunker outlooks,
  vessel auction listings and Fujairah inventory reports. Editorial series are kept. The
  pattern avoids broad terms (for example it anchors `^ENGINE:`) so it does not catch a
  substantive article. An invalid regex stops the connector at start rather than silently
  turning the filter off.
- **Recent only, no cursor.** Each poll asks the API only for posts published inside the
  freshness window (`CONNECTOR_MAX_AGE_DAYS`, 7 days). Older posts could never pass the gate,
  so there is nothing to remember between polls. There is no archive backfill.
- **Idempotent.** The Report id is derived from the article URL. A post already in OpenCTI is
  skipped before any PDF is made, so reading the whole window again each poll is safe.
- **Polite.** The site's robots.txt asks for a 30-second crawl delay, so REST pages are 30
  seconds apart (`HSN_PAGE_DELAY`). A plain browser User-Agent is used because the origin is
  behind a CDN.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only the REST, scope and description parts.

## What it does

On every poll the connector:

1. Reads `/wp-json/wp/v2/posts` for the configured categories, published after now minus
   `CONNECTOR_MAX_AGE_DAYS`, oldest first, `HSN_PER_PAGE` (100) posts per page, waiting
   `HSN_PAGE_DELAY` seconds between pages. HTTP 400 marks the end of the pages.
2. Skips the following:
   - titles matching `HSN_TITLE_EXCLUDE`;
   - posts with no link, no usable date, or older than `CONNECTOR_MAX_AGE_DAYS`;
   - posts already in OpenCTI.
3. For each remaining post, sends the article HTML to the shared `pdf-renderer` service
   (`POST /render/html`). If the article has under 200 characters of text, the PDF is made
   from the title and description with the note "Article body not available from source".
4. Writes the Report with the PDF attached and queues it for classification, then waits
   `CONNECTOR_REQUEST_DELAY` seconds before the next post.
5. Sleeps `CONNECTOR_POLL_INTERVAL` seconds (1 hour by default).

At start it logs the names of the allowlisted categories and the in-scope post total. Both are
informational; a failure there does not stop the connector.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title, HTML removed |
| Published | `date_gmt`, else `modified_gmt` (UTC). A year before 1990 (the CMS's `-0001` placeholder) counts as no date. |
| Description | `Original source: X.` when the article ends with a "Source: X" line, then the post excerpt. URLs are removed. At most 2,000 characters. |
| Author | Organization "Hellenic Shipping News" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `hellenic-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| First REST page fails (network, HTTP error, non-JSON) | The poll is skipped; the next poll tries again. |
| A later REST page fails | The posts already read are used; the rest are read next poll. |
| PDF renderer down or busy | The run stops at that post and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That post is logged and skipped. It is tried again on later polls while it is in the window. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Account cannot update Reports | The classify worker does not start; jobs stay queued. |
| TLP marking not found | The connector refuses to start. |
| Invalid `HSN_TITLE_EXCLUDE` regex | The connector refuses to start and says why. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `3600` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between written Reports |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and the REST window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Hellenic Shipping News` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts when it falls back |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `HSN_BASE_URL` | `https://www.hellenicshippingnews.com` | |
| `HSN_CATEGORIES` | `27,101,103,105,107,108,109,112,113,115,118,122,124,125` | WordPress category ids (server-side OR filter) |
| `HSN_TITLE_EXCLUDE` | see `config.yml` | Case-insensitive title regex; matching posts are skipped; empty = off |
| `HSN_PER_PAGE` | `100` | Posts per REST request (1-100) |
| `HSN_PAGE_DELAY` | `30` | Seconds between REST page requests |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project.
   `docker-compose.yml` mounts it read-only at `/microservices` and mounts `./state` for the
   classify queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Inflow:** when the scope was chosen, the 14 categories held about 17,000 posts a year,
  roughly 45 a day. The title filter removes about 3 of those a day.
- **Each poll:** the whole 7-day window, a few hundred posts in 3 or 4 REST pages, 30 seconds
  apart. Most are already in OpenCTI and are skipped after one Report lookup each; only posts
  new since the last poll are written.
- **First run:** the last 7 days, a few hundred Reports.
- **Load on the site:** a few REST requests per poll and no page loads.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Hellenic Shipping News.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, the category allowlist and "REST endpoint reachable: N in-scope
     posts"; then a run summary per poll.
   - *Problems:* "Failed to fetch page 1", "returned HTTP ...", or renderer errors.

### The data is right

4. **Fresh articles arrive.** Open a post from one of the 14 categories on the site, at least
   one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the post's date, the author is
     "Hellenic Shipping News", the marking is TLP:CLEAR and the external reference is the
     article URL.
   - For a syndicated article, the description starts with "Original source: <publisher>."
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, readable.
   - A summary-only PDF means the REST body was under 200 characters.
7. **Tickers skipped.** Find a recent "Baltic Dry Index" post on the site.
   - *Expect:* no Report for it.
8. **Out-of-scope category.** Find a post that is only in a Greek-market category.
   - *Expect:* no Report for it.
9. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within a few minutes
     of import.

### Nothing is duplicated

10. **Re-run.** Restart the container.
    - *Expect:* the next work writes no Reports for posts already imported.
    - Searching one article title still returns exactly one Report.
11. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for hours | Container stopped or crashing at start (bad title regex, marking not found) |
| Works complete, but no new Reports while the site has new posts | REST API blocked or changed, or the category ids changed |
| Many ticker posts imported | A ticker series changed its title; extend `HSN_TITLE_EXCLUDE` |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: posts older than 7 days at first run are never imported.
- Each poll reads the whole window again and checks each post in OpenCTI, a few hundred
  Report lookups per hour.
- The title filter is a fixed regex. A new machine-generated series gets in until the regex is
  extended, and a substantive article with a matching title is skipped.
- Posts whose only date is the CMS placeholder are skipped as undated.
- The original-publisher line depends on the article ending with "Source: X". Other source
  formats are not detected.
- The folder still holds its own copy of `classify_queue.py` with `test_classify_queue.py`.
  The connector does not use it; it uses `microservices/classify_queue.py`.

## Tests

```
python -m pytest -q test_main.py test_classify_queue.py   # offline; no network
python main.py --dry-run                                  # reads the live API, writes nothing
```

The tests cover:

- URL removal, the description and the original-publisher line;
- the placeholder date;
- reading the window oldest first across pages, a failed first or later page, and the end of
  the pages (HTTP 400);
- one run that writes a new post and skips a ticker and a stale post;
- refusing to start on a bad title regex;
- the local classify queue copy: dedup, applying a type, back-off, retries, restart, order and
  the update-right check.

The one-run test imports `microservices/test_report_connector.py`, which is not in the
published repository, so that test fails until the file is added.
