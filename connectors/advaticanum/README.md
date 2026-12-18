# AdVaticanum connector

Imports new articles from [AdVaticanum](https://advaticanum.com), a Catholic news and analysis
site covering the Vatican and the wider Church, into OpenCTI. Each article becomes one Report
with a PDF of the live article page attached.

- Source: the site's "Latest" category listing (`/category/latest/page/<n>/`), public, no
  account needed. The site has no API, RSS feed or sitemap.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** news and analysis on the Vatican, the Holy See's diplomacy and governance,
  Church affairs worldwide, and the Church's relations with states. The site's sections
  include The Vatican, Outside the Walls, Catechesis, Culture and Laity; the connector reads
  the "Latest" listing, which carries the newest articles.
- **Analyst use:** keeps a searchable, dated record of what the site published and when. This
  is useful for:
  - background on Vatican policy, appointments and diplomacy;
  - religion as a factor in political and social stability assessments;
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** pages change or disappear in redesigns. The attached PDF is the article as it
  stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured data. It is a general news source for
  reading, search and citation. Entity extraction, if wanted, is left to enrichment
  downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not interpret the article or add labels, entities or relationships of its own. The
  connector is purely additive.
- **The listing is the only way in.** There is no API, feed or sitemap, so the connector walks
  the "Latest" listing from page 1 (newest). Each card already carries the link, title,
  excerpt, article text, byline and date, so the connector never loads an article page
  itself.
- **Stop at the edge of the window.** The walk ends at the first page with no article inside
  the freshness window, because every later page is older still. A page that is out of range
  (HTTP 404, a page that is not the "Latest" listing, or a page with no cards) also ends it.
- **The renderer prints the page.** The shared `pdf-renderer` loads the live article with a
  browser User-Agent (the site is behind a CDN) and generic article extraction. The connector
  itself needs no browser.
- **Date from the visible text.** The site has no `article:published_time` meta tag and no
  JSON-LD, so the date is read from the card's visible date ("Sep. 8, 2026") and set to
  midnight UTC. A card without a readable date is skipped, never stamped with the import
  time.
- **The publisher is the author.** Reports are authored by the Organization "AdVaticanum".
  The writer's name goes into the External Reference description and the PDF byline, so it
  is kept without creating a person identity for every byline.
- **TLP:CLEAR.** The site is public and freely accessible.
- **Confidence 50.** A general news site, not an investigative or primary source, so a
  medium value.
- **Recent only.** A freshness gate (7 days) keeps the connector to new reporting. There is
  no archive backfill.
- **Idempotent.** The Report id is derived from the article URL. An article already in
  OpenCTI is skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only what is specific to AdVaticanum.

## What it does

At startup the connector loads listing page 1 once and logs whether it is reachable (a failure
is not fatal). Then, on every poll, it:

1. Reads the "Latest" listing from page 1, `CONNECTOR_REQUEST_DELAY` seconds between pages.
   From each card it reads the article URL (absolute, with a trailing slash), title (a
   trailing "- AdVaticanum" or "| AdVaticanum" removed; the URL slug when there is none),
   excerpt, article text, author byline and date. A URL seen on an earlier page is not
   counted twice, because the listing shifts when new articles appear.
2. Stops after the first page with no article inside the freshness window, at an
   out-of-range page, or after 200 pages.
3. Skips items with no date or older than `CONNECTOR_MAX_AGE_DAYS`, and items already in
   OpenCTI.
4. For each remaining item, sends the article URL to the shared `pdf-renderer`
   (`POST /render/url`, generic extraction, browser User-Agent).
5. Writes the Report, attaches the PDF, queues the report-type job, then waits
   `CONNECTOR_REQUEST_DELAY` seconds before the next item.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 6 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The card title |
| Published | The card date, at midnight UTC |
| Description | The card excerpt (the start of the article text when the card has no separate excerpt). At most 2,000 characters. |
| Author | Organization "AdVaticanum" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL, described as "By <author>. Source article on advaticanum.com" |
| File | `advaticanum-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type from the card's article text. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Listing page 1 unreachable, not HTTP 200, or a bot-challenge page | The poll is skipped; the next poll tries again. |
| A later listing page fails | The walk ends there and the items already read are processed. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped; tried again next poll. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls (6 hours) |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between listing pages and between articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate, which also ends the listing walk (environment only) |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `AdVaticanum` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume) |
| `ADVATICANUM_BASE_URL` | `https://advaticanum.com` | Site root |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Keep the `./state` volume: it holds the classify queue.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** listing pages of about 6 articles each, back to the edge of the 7-day window
  (usually a few pages). New Reports are the articles published since the previous poll.
- **First run:** every article from the last 7 days.
- **Load on the site:** one request per listing page read, plus one page load per new article
  by the renderer.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > AdVaticanum.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "AdVaticanum poll" work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup "Listing reachable at ...: N articles on page 1"; per poll "Fetched N
     items", then "Run complete: ...".
   - *Problems:* "Bot challenge on listing page 1", "Failed to fetch listing page", or
     "unreachable at startup".

### The data is right

4. **Fresh articles arrive.** Open the newest article on the site's "Latest" page that is at
   least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches (without a trailing site name), the published date is the
     card date at midnight UTC, the author is "AdVaticanum", the marking is TLP:CLEAR, and the
     external reference is the article URL, its description naming the writer.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, readable, with the writer on the byline.
7. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within a few minutes
     of import.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next work counts the imported articles as "already present". Searching one
     article title still returns exactly one Report.
9. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists what it would write or skip and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than 6 hours | Container stopped or crashing at start (check the log) |
| Every poll skipped with a bot-challenge warning | The CDN now challenges plain HTTP clients |
| Works complete, but "Fetched 0 items" | The listing template changed (`data-content-id="category-content-list"` no longer found) |
| Many "stale/undated" items on fresh articles | The card date format changed and no longer parses |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- Only the "Latest" listing is read. An article that never appears there is missed.
- The published time is midnight UTC on the card date; the site gives no time of day.
- Writers are kept as text only (External Reference description and PDF byline), not as
  identities.
- The listing depends on the CDN letting a plain HTTP client through. A challenge page skips
  the poll; nothing is worked around.
- The Report is written before the PDF is attached. If the attach call fails, the Report stays
  without a PDF and later polls count it as present, so it is not retried.
- `CONNECTOR_MAX_AGE_DAYS` is read from the environment only. A value of 0 or less means the
  default (7), not "no limit".

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live site, writes nothing
```

The tests cover:

- date and title parsing (trailing site name removed);
- listing parsing: cards, URLs, excerpt and text split, byline and date;
- a card without a separate excerpt;
- listing status handling (404, challenge page, other errors, a page that is not "Latest");
- the walk stopping after the first page with no fresh article, and its failure handling;
- one article end to end through the kit with a fake OpenCTI.

The end-to-end test imports `microservices/test_report_connector.py`, which is not in this
repository, so that one test fails here; the others pass.
