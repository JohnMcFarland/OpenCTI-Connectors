# Middle East Institute connector

Imports new research and commentary from the [Middle East Institute](https://mei.edu) (MEI), a
nonpartisan Middle East policy institute in Washington, D.C., into OpenCTI. Each article
becomes one Report with a PDF of the article attached.

- Source: the public "Research & Commentary" listing on mei.edu, read page by page. No account
  needed. The site has no usable feed or API.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** policy research and commentary on the Middle East and its neighbors: security,
  politics, economics and energy, with authors and topics on every Report. Podcasts, events
  and other non-articles are left out.
- **Analyst use:** keeps a searchable, dated record of what the institute published and when.
  This is useful for:
  - expert background on regional conflicts, governments and armed groups;
  - topics and authors on each Report, to find an expert's view quickly;
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** pages change or disappear in redesigns. The attached PDF is the article as it
  stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source
  reporting for reading, search and citation. Entity extraction, if wanted, is left to
  enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not interpret the article or add labels, entities or relationships of its own.
- **The listing, because there is nothing better.** The site's RSS feed holds one
  placeholder post and there is no API, so the connector walks the listing, newest first,
  and stops at the first page with no new article inside the freshness window.
- **Load a page once.** Only listing cards inside the window (or without a readable date) are
  opened, with one plain request each. A page loaded on the previous poll is reused, not
  loaded again.
- **No browser, no workarounds.** The pages are served to a plain HTTP client with an honest
  User-Agent. If the site answers 403 or 429, or sends a challenge page, the connector stops
  fetching for that poll and logs an error. It does not try to get around a refusal.
- **Clean body, then render.** The body is the sections of the page's `<main>`, without the
  related-content feeds, buttons and the institute's closing notice. The shared renderer
  turns that HTML into the PDF. When the body is too thin, the renderer prints the live page
  instead, and when that is refused too, the PDF holds the title and summary.
- **Articles only.** Events, podcasts, audio, video, exhibitions and staff pages are skipped
  by URL and card label, and the institute's own webinar, gala, fundraising and hiring posts
  by a title/slug rule. A bad rule stops the connector at start instead of silently matching
  nothing.
- **One URL form.** URLs are stored as `https://mei.edu/<path>`, without `www.` and without
  the trailing slash. An article already held under another spelling of its URL is skipped,
  so a change of URL form cannot create duplicates.
- **Recent only.** A freshness gate (7 days) keeps the connector to new reporting and also
  bounds the listing walk. There is no archive backfill.
- **Idempotent.** The Report id is derived from the article URL. An article already in
  OpenCTI is skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only what is specific to MEI.

## What it does

On every poll the connector:

1. Reads each listing in `MEI_LISTING_URLS`: page 1, then `?pg=2`, `?pg=3`, ...
   (`CONNECTOR_REQUEST_DELAY` seconds apart). It stops after the first page with no new
   dated card inside the freshness window, or after 50 pages. From each card it reads the
   link, title, label, date and abstract.
2. Keeps the in-scope cards that are inside the window or undated, and loads each article
   page (one plain GET, `CONNECTOR_REQUEST_DELAY` seconds apart; pages from the previous poll
   are reused). From the page it reads the title (`h1`), the exact publish time (JSON-LD
   `datePublished`, else the date in the page header), authors, topics and the body.
3. Skips the following:
   - URLs or card labels for events, podcasts, audio, video, exhibitions and similar pages;
   - posts whose title or slug matches `MEI_PROMO_EXCLUDE`;
   - pages that could not be loaded this poll;
   - items with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - pages with no article text at all;
   - articles already in OpenCTI, under this URL or another spelling of it.
4. For each remaining article, sends the cleaned body HTML to the shared `pdf-renderer`
   (`POST /render/html`). If the body has under 200 characters of text, the renderer prints
   the live page (`POST /render/url`) instead; if it refuses that page, the PDF is made from
   the title and summary.
5. Writes the Report, attaches the PDF, queues the report-type job, then waits
   `CONNECTOR_REQUEST_DELAY` seconds before the next item.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 6 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page's `h1`, else the card title |
| Published | The page's JSON-LD `datePublished`, else the page or card date |
| Description | `By <authors>. Topics: <topics>. <abstract>`. The abstract is the listing card's, else the page's `og:description`. At most 2,000 characters. |
| Author | Organization "Middle East Institute" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL ("Source article on mei.edu") |
| File | `mei-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type from the article text. |
| Id | `uuid5(NAMESPACE_URL, article URL)`, with the URL in the form `https://mei.edu/<path>` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| No listing gives a single article card (site down or template changed) | Logged as an error; the poll is skipped. |
| A later listing page fails | The walk ends there and the cards already read are used. |
| Site refuses a request (403, 429 or challenge page) | Logged as an error; no more pages are loaded this poll. Articles not loaded are skipped and come back next poll. |
| One article page fails | That article is skipped and retried next poll. |
| The reference lookup for other URL spellings fails | That article is skipped this poll, never written twice. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the cleaned body (HTTP 403/422) | That article is logged and skipped; tried again next poll. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Invalid `MEI_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls (6 hours) |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between page loads and between articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate, which also bounds the listing walk (environment only) |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Middle East Institute` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume) |
| `MEI_BASE_URL` | `https://mei.edu` | |
| `MEI_LISTING_URLS` | `/research-commentary-publications/` | Comma-separated listing paths or URLs |
| `MEI_PROMO_EXCLUDE` | built-in list | Case-insensitive regex on the title and the URL slug (hyphens read as spaces); empty = built-in list, `off` = none |

Older versions read `MEI_POLL_INTERVAL`, `MEI_REQUEST_DELAY`, `MEI_MAX_REPORTS`,
`MEI_CONFIDENCE`, `MEI_REPORT_TYPE`, `MEI_TLP`, `MEI_AUTHOR_NAME`, `MEI_PDF_RENDER_TIMEOUT`,
`MEI_PLAYWRIGHT_NAV_TIMEOUT` and `MEI_RENDER_RETRIES`. These are ignored now; use the kit
names.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Keep the `./state` volume: it holds the classify queue.
4. Run once with `CONNECTOR_DRY_RUN=true` to check that the site answers this host, then with
   `CONNECTOR_MAX_REPORTS=3`. Check the results (see Analyst checks), then set it to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** the listing pages back to the edge of the 7-day window (often one or two),
  plus one page load per article in the window that was not loaded on the previous poll.
  New Reports are the articles published since the previous poll.
- **First run:** every article from the last 7 days.
- **Load on the site:** listing pages and article pages only, `CONNECTOR_REQUEST_DELAY`
  seconds apart, plus a live-page load by the renderer for a thin article.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Middle East Institute.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "Middle East Institute poll" work per poll interval, completed with 0
     errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Fetched N items; listing cards: C, article pages: P", then "Run complete: ...".
   - *Problems:* "Site refused the listing", "Site refused an article page", or "Listing ... has
     no article cards (template changed?)".

### The data is right

4. **Fresh articles arrive.** Open the newest article on mei.edu that is at least one poll
   interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches the page headline, the published date is the article's date,
     the description starts with the authors and topics, the author is "Middle East
     Institute", the marking is TLP:CLEAR and the external reference is
     `https://mei.edu/<path>` with no `www.` and no trailing slash.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, without the related-content feeds or the closing notice about
     the institute.
7. **Skips.** Find a podcast, event or webinar post on the listing.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within a few minutes
     of import.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work counts the imported articles as "already present". Searching one
     article title still returns exactly one Report.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write or skip and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than 6 hours | Container stopped or crashing at start (check the log, e.g. a bad promo regex) |
| Works with "Site refused ..." errors | The site is blocking this host's plain HTTP requests |
| "no article cards" errors | The listing template changed (`article.article-card` no longer matches) |
| Many articles skipped as "already ingested by an earlier version" | Expected once after a change of URL form; check that a Report exists under the other spelling |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- Article pages are loaded before the "already present" check, so every article in the window
  that was not loaded on the previous poll costs one request, even when it is already in
  OpenCTI. After a restart, that is every article in the window.
- A site refusal stops the poll's page loads; nothing is worked around, so a block lasts
  until the site lets this host back in.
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

- the defaults;
- the URL form and the list of other spellings;
- the scope rules (URL segments and card labels);
- date parsing;
- listing parsing (cards only) and body cleaning, including a bad JSON-LD block;
- the listing walk: stopping at a stale page and reusing loaded pages;
- one dead listing not stopping another, a failed fetch, and a site refusal stopping page loads;
- dry-run totals;
- the promotion rule (`off`, a bad regex, and real news titles it must keep);
- article fields;
- the guard against articles held under another URL spelling;
- a full run, and a thin body that is printed from the live page, then from the summary.
