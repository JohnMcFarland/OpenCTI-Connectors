# NewsAPI connector

Imports news articles found through [NewsAPI.org](https://newsapi.org) into OpenCTI. It runs a
set of keyword query profiles, keeps articles from an allow-list of outlets, and writes one Report
per article with a PDF of the article attached. Reports are linked to matched Sectors and
Countries, and to low-confidence `targets` relationships when a known actor is mentioned with a
country.

- Source: NewsAPI `/v2/everything` (needs a NewsAPI API key), then the publisher's own article
  page for the PDF.
- Connector type: `EXTERNAL_IMPORT`. Runs every hour by default.
- Output: Reports, plus Sector objects (created when missing), existing Country objects,
  `targets` relationships with an Assessment Note, and optional labels. No Indicators or
  Observables.
- A single-file connector with its own Playwright/Chromium browser. It uses two shared modules
  from `microservices/`: `make_pdf.py` (the in-process browser render) and `classify_report.py`
  (the optional report-type classifier).

## Expected utility

- **Coverage:** whatever the query profiles ask for. The shipped profiles cover great-power
  diplomacy and military affairs, the Middle East, European security, and energy and trade
  disruption, in English.
- **Outlets:** only the domains in `domains_allowlist.txt` (wires, international, business and
  major national outlets, 44 domains as shipped). An empty file allows every domain.
- **Analyst use:** broad, multi-outlet news coverage on geopolitical themes in one place, with a
  preserved copy of each article, the outlet as author, and a first tagging by sector and
  country for filtering.
- **What it is not:** no verified intelligence. The sector, country and `targets` links are
  keyword and co-mention inferences, marked as such. Confidence is 15 by default.

## Design philosophy

- **Container first, lightly enriched.** Each article is a Report. Sectors and Countries are
  added to it so analysts can filter by them. A `targets` relationship is drawn only from a known
  Intrusion Set or Threat Actor Group to a resolved Country, which the data model allows, and
  each one carries an Assessment Note saying it is an unverified co-mention inference.
- **The outlet is the author.** The author is an Organization named after the publishing outlet,
  never the byline and never the connector account, so sources can be filtered by outlet.
- **Low blanket confidence.** All objects get one low confidence value, because aggregated news
  and keyword inference are unverified.
- **Spend the API quota carefully.** NewsAPI's free tier allows about 100 requests a day. A daily
  request budget (default 90) is stored on disk and saved before each call, so a crash or
  restart cannot overspend it. Each profile keeps its own time cursor.
- **Every Report gets a PDF where possible.** The live publisher page is printed first. Known
  paywalled domains, failed renders and oversized PDFs fall back to a self-contained page built
  from the NewsAPI title and description. For the paywalled domains this keeps a "subscribe to
  continue" wall out of the archive.
- **Dedup by URL.** An article counts as imported when an External Reference with its URL exists.
  A short on-disk cache of article keys (7 days) avoids repeat graph lookups.
- **Bounded browser memory.** The browser is restarted every 50 renders, and the compose file caps
  the container at 2 GB, to protect a co-located Elasticsearch.

## What it does

On every run the connector:

1. Loads its state (`state.json`: per-profile cursors, the day's request count, the article-key
   cache and the outlet author cache) and starts a headless Chromium.
2. For each query profile, while the daily budget lasts and `NEWSAPI_MAX_POSTS` is not reached:
   calls `/v2/everything` with the query, the language, the sort order and `from` = the
   profile's cursor (or `NEWSAPI_LOOKBACK_HOURS` ago on the first run), for up to
   `NEWSAPI_MAX_PAGES_PER_RUN` pages of `NEWSAPI_PAGE_SIZE` articles. Requests are at least
   `NEWSAPI_MIN_SECONDS_BETWEEN_REQUESTS` apart; HTTP 429 is retried with backoff.
3. For each article:
   - skips it when its domain is not on the allow-list;
   - skips it when its key is in the cache, or an External Reference with its URL exists;
   - makes the PDF: the metadata page for paywalled domains, otherwise the live page (up to
     `NEWSAPI_RENDER_RETRIES` attempts with backoff), falling back to the metadata page on
     failure or when the PDF is over `NEWSAPI_PDF_MAX_MB`;
   - writes the Report (see below), adds labels, Sectors, Countries and `targets` links, then
     uploads the PDF;
   - waits `NEWSAPI_REQUEST_DELAY` seconds.
4. Moves the profile's cursor to the newest publication time it imported, and saves the state.
5. Closes the work with a summary (`ingested`, `skipped_dedup`, `skipped_allowlist`, `errors`,
   budget used), then sleeps `NEWSAPI_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Report | Name = the article title (or "News Article (<outlet>)"). Description = the NewsAPI description. Published = NewsAPI `publishedAt` (the run time when it cannot be parsed). Type = `NEWSAPI_REPORT_TYPE`, or the classifier's answer when `CRUCIBLE_COLLECTOR_URL` is set. Confidence = `NEWSAPI_CONFIDENCE`. Marking = the profile's `marking` or `NEWSAPI_MARKING`. Created with `update=True` and a platform-generated id. |
| Author | One Organization per outlet name (NewsAPI `source.name`), looked up by name and created when missing |
| External reference | The article URL, source name = the outlet, description = the NewsAPI description (first 1,000 characters) |
| File | `<title>.pdf` (the title made filesystem-safe), the live page print or the metadata page |
| Labels | `NEWSAPI_CR_LABELS`, or the profile's `cr_labels` |
| Sector | Added to the Report when the title or description contains one of its keywords (built-in map of 8 sectors, or `NEWSAPI_SECTORS_MAP_FILE`). Created when missing. |
| Country | Added to the Report from the profile's `geography` list and the outlet's NewsAPI country code. Only existing Country objects are used; none are created. |
| `targets` relationship | Intrusion Set or Threat Actor Group -> Country, when a known name or alias (4+ characters) appears in the title or description and the Report has a Country. Confidence and marking as the Report; added to the Report. |
| Note | One Assessment Note per `targets` relationship, stating it is an automated, unverified co-mention inference |

The connector also registers `NEWSAPI_REPORT_TYPE` in the report-type vocabulary and
`assessment` in the note-type vocabulary at startup.

## Errors and retries

| Situation | What happens |
|---|---|
| `NEWSAPI_API_KEY` missing | The connector refuses to start. |
| NewsAPI HTTP 429 | Retried up to `NEWSAPI_MAX_RETRIES` times, waiting `Retry-After` or an exponential delay. |
| Other NewsAPI error | Counted as an error; that profile stops for this run; the other profiles go on. |
| Daily budget reached | The run stops querying; it resumes the next UTC day. |
| Live render fails (timeout, Cloudflare challenge page, navigation error) | Retried, then the metadata fallback PDF is used. |
| Fallback render also fails | The article is skipped and counted as an error; it is tried again on a later run while it is returned. |
| An article fails while writing | Counted as an error; the next article goes on. |
| PDF upload fails | Logged; the Report stays without a PDF. |
| Default marking not found | A warning; Reports are written without a marking. |
| Classifier error or timeout | The default report type is used. |
| A run fails as a whole | The state is saved and the work is closed in error. |

## Settings

Environment variables override `config.yml` (section `newsapi`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `NewsAPI`, `report` | |
| `NEWSAPI_API_KEY` | - | NewsAPI key (required) |
| `NEWSAPI_LANGUAGE` | `en` | Article language; empty = all |
| `NEWSAPI_SORT_BY` | `publishedAt` | `publishedAt`, `relevancy` or `popularity` |
| `NEWSAPI_PAGE_SIZE` | `50` | Articles per request (NewsAPI maximum 100) |
| `NEWSAPI_LOOKBACK_HOURS` | `24` | Window when a profile has no cursor |
| `NEWSAPI_MAX_PAGES_PER_RUN` | `1` | Pages per profile per run |
| `NEWSAPI_DAILY_REQUEST_BUDGET` | `90` | NewsAPI requests per UTC day |
| `NEWSAPI_MIN_SECONDS_BETWEEN_REQUESTS` | `2` | Gap between NewsAPI requests |
| `NEWSAPI_MAX_RETRIES` | `5` | Retries on HTTP 429 |
| `NEWSAPI_MAX_POSTS` | `0` | Reports per run; 0 = no limit, 3 for a first test |
| `NEWSAPI_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `NEWSAPI_MARKING` | `TLP:CLEAR` | Default marking (a marking definition name) |
| `NEWSAPI_CONFIDENCE` | `15` | Confidence on Reports, relationships and notes |
| `NEWSAPI_CR_LABELS` | empty | Comma-separated labels for every Report |
| `NEWSAPI_POLL_INTERVAL` | `3600` | Seconds between runs |
| `NEWSAPI_REQUEST_DELAY` | `3` | Seconds between articles; also the first render-retry delay |
| `PLAYWRIGHT_NAV_TIMEOUT` | `60000` | Page navigation timeout, milliseconds |
| `NEWSAPI_RENDER_RETRIES` | `3` | Live render attempts before the fallback |
| `NEWSAPI_PDF_MAX_MB` | `12` | A live PDF over this size uses the fallback |
| `NEWSAPI_STATE_FILE` | `state/state.json` next to `main.py` | State file |
| `NEWSAPI_QUERY_PROFILES_FILE` | `query_profiles.json` next to `main.py` | Query profiles |
| `NEWSAPI_DOMAINS_ALLOWLIST_FILE` | `domains_allowlist.txt` next to `main.py` | Allowed outlet domains |
| `NEWSAPI_PAYWALL_DOMAINS_FILE` | empty | One domain per line; replaces the built-in paywall list |
| `NEWSAPI_SECTORS_MAP_FILE` | empty | JSON `{sector: [keywords]}`; replaces the built-in sector map |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

**Query profiles** (`query_profiles.json`) are a list of `{name, query}` objects in NewsAPI query
syntax. Optional keys per profile: `marking`, `cr_labels`, and `geography` (a list of Country
names, which also enables `targets` relationships for that profile). With no profiles, one
built-in default query is used.

**Allow-list and paywall domains** match exactly or as a parent domain (`www.bbc.com` matches
`bbc.com`). The built-in paywall list holds 13 domains (for example wsj.com, ft.com, nytimes.com,
economist.com, bloomberg.com).

## Deploying

1. Get a NewsAPI key.
2. Put the folder next to the shared `microservices/` folder. `main.py` imports
   `microservices.make_pdf` and `microservices.classify_report` from the folder above itself
   (`/` in the container), so mount it at `/microservices`; the shipped compose file does not
   (see Known limitations).
3. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID`, `NEWSAPI_API_KEY` and, if used, `CRUCIBLE_COLLECTOR_URL`. Set the external
   Docker network name in the compose file to the OpenCTI network.
4. `./state` is mounted for the state file. `query_profiles.json` and `domains_allowlist.txt` are
   mounted read-only, so scope can be changed without a rebuild.
5. Start with `NEWSAPI_MAX_POSTS=3`, `docker compose up -d --build`, and check the results. Then
   set it to `0`.
6. Memory limit: 2 GB (Chromium).

## Expected volume

- **Requests:** one NewsAPI request per profile per run with the defaults. Four profiles x 24
  runs = 96 a day, so the 90-request budget stops the last runs of each UTC day.
- **Articles:** at most `NEWSAPI_PAGE_SIZE` (50) per profile per run before filtering; the
  allow-list and dedup remove most of them after the first runs.
- **First run:** up to 50 articles per profile from the last 24 hours.
- **Load on publishers:** one Chromium page load per new article (none for paywalled domains).
- **Growth:** one Organization per outlet, and Sectors from the keyword map.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > NewsAPI.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the works.
   - *Expect:* one "NewsAPI ingestion (N profiles)" work per run, completed with "Run complete.
     ingested=... errors=... budget=X/90".
3. **Log.** Read the container log.
   - *Expect:* "Entity index built: N name/alias entries" at startup, then one "profile=...
     page=1 total=..." line per profile.
   - *Problems:* "NewsAPI request failed", "Default marking ... did not resolve", or the budget
     reached early in the day.

### The data is right

4. **Spot-check an article.** Open a new Report and its external reference.
   - *Expect:* the title matches the article, the author is the outlet, the published date is
     the article's date, and the marking is the configured one.
5. **PDF.** Open the attached file.
   - *Expect:* the publisher's page; for paywalled domains, a one-page summary with the title,
     outlet, date, profile and URL.
   - A metadata page for a non-paywalled outlet means the live render failed.
6. **Sectors and Countries.** Open a Report about, for example, oil sanctions.
   - *Expect:* the Energy Sector, and Countries from the profile's `geography` or the outlet's
     country.
7. **Targets.** Find a `targets` relationship created by this connector.
   - *Expect:* low confidence, an Assessment Note on it saying it is an unverified co-mention
     inference, and both objects inside the Report.
8. **Allow-list.** Read the log line "Top allowlist-skipped domains".
   - *Expect:* only domains you meant to exclude.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next run counts earlier articles under `skipped_dedup` and writes no new
     Reports for them.
10. **Same article, one Report.** Search one article title.
    - *Expect:* one Report, even when two profiles both return the article.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start with an import error | The shared `microservices/` folder is not mounted at `/microservices` |
| Works fail at once | Missing or revoked API key |
| `budget=90/90` early in the day | Too many profiles or pages for the hourly interval |
| Most PDFs are metadata pages | Chromium failing on the network, or publishers blocking headless browsers |
| Reports without a marking | `NEWSAPI_MARKING` does not match a marking definition name |
| No `targets` links ever | No profile has `geography`, outlets carry no country, or the actor index is empty |

## Known limitations

- The shipped `docker-compose.yml` does not mount `../microservices`, and the Dockerfile copies
  only this folder, but `main.py` imports from `microservices/` at startup. Add
  `../microservices:/microservices:ro` to the volumes.
- The Report description is always the NewsAPI snippet. The article body is not extracted, even
  though `trafilatura` is installed. Older docs said the body was extracted; it is not.
- There is no paywall detection on rendered pages. Only the domain list decides; a paywalled page
  on another domain is printed as it renders.
- Reports have no deterministic id. Dedup relies on the External Reference URL, and any reference
  with that URL counts, including one left by a failed write or created by another connector.
- An article without a URL is deduplicated only by the 7-day key cache.
- The cursor moves to the newest article imported. With one page per run, articles beyond the
  first page since the last run are never fetched.
- When `publishedAt` cannot be parsed, the run time is used as the published date.
- If the default marking is not found, Reports are written without one (fail-open).
- The PDF file is uploaded without its own marking.
- Labels, Sectors, Countries and relationships are added in separate calls after the Report is
  created, and their failures are ignored, so a Report can be partly enriched.
- The PDF is uploaded last. If the upload fails, the Report stays without a PDF and is not retried.
- Sector matching is plain substring matching on the title and description (for example "port"
  inside "report").
- There are no tests.

## Tests

There are no automated tests in this folder. Check a deployment with `NEWSAPI_MAX_POSTS=3` and the
Analyst checks above.
