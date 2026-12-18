# TechCrunch connector

Imports new articles from [TechCrunch](https://techcrunch.com), a technology industry news site,
into OpenCTI. Each article becomes one Report with a PDF of the live article page attached.

- Source: the TechCrunch RSS feed (`/feed/`), the whole site, public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every 15 minutes by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- A single-file connector. It uses two shared modules from `microservices/`: the `pdf-renderer`
  client (`make_pdf.py`, required) and the report-type classifier client (`classify_report.py`,
  optional).

## Expected utility

- **Coverage:** technology industry news: startups and venture funding, large technology
  companies, consumer products, technology policy, and security incidents. The whole site is
  read, not only the security section.
- **Analyst use:** a dated, searchable record of what was reported and when, for background on
  companies and products, breach and incident timelines, and citable sources in finished
  products.
- **Why a PDF:** web pages change, move or disappear. The attached PDF is the live article as it
  stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source reporting
  for reading, search and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article. Feed categories are never applied as labels, because labels are kept
  for collection requirements.
- **Whole site, read the feed.** The connector reads the feed, not the site. The feed holds only
  the latest 20 posts, which can be as little as about 16 hours, so the default poll is 15
  minutes.
- **The right container.** The headline sits outside the article body, so the PDF keeps the
  wrapper that holds both, and hides any following article that the site's endless scroll
  appends.
- **The article's own date.** `published` is the publication date from the source. An item with
  no usable date is skipped, never stamped with the ingestion time.
- **Graph-driven dedup, no state file.** An article counts as imported when an External
  Reference with its URL exists and some Report cites it. So an article another connector
  already imported under the same URL is not duplicated, and a reference left behind by a failed
  create does not block a retry. New Reports also get a deterministic id from the URL.
- **Light on Elasticsearch.** Dedup is at most two batched exact-match queries per poll,
  returning only ids and URLs. A work record is opened only when there is something new, so idle
  polls write nothing. Each new article is one create call with the PDF attached inline and
  `update=False`. Full text lives only in the PDF, never in the indexed description. Author,
  marking and vocabulary are resolved once at startup.
- **Renderer outages never cost an article.** If the `pdf-renderer` service is down, the poll
  stops and everything waits for the next poll. Site-side failures are retried on later polls,
  up to a cap, so one broken page cannot block the feed forever.
- **Safe links only.** Only `https` article links on the site's own hosts are accepted, so a
  malformed or hijacked feed item cannot make the renderer fetch an arbitrary URL. Tracking
  parameters (`utm_*`) and fragments are removed; every other byte of the URL is kept, so it
  still matches references stored earlier.
- **Fail closed on marking.** The connector refuses to start if the TLP marking cannot be
  resolved, rather than write unmarked Reports.

## What it does

On every poll the connector:

1. Fetches the feed (about 20 newest posts) and repairs common XML faults (bare ampersands, HTML
   entities, control characters).
2. Keeps only `https` links on `techcrunch.com`. There are no category, title or age filters.
3. Drops items already imported (graph lookup by URL) and items skipped earlier in this process.
   If nothing is new, the poll ends here and writes nothing.
4. For an item with no title or date, reads them from the article page (at most 50 such pages
   per poll).
5. Sends each new article URL to the shared `pdf-renderer` service, which loads the live page,
   keeps the article container, removes the site's page furniture and adds the title and a
   byline. The byline carries the feed author (`dc:creator`).
6. When `CRUCIBLE_COLLECTOR_URL` is set, asks the classifier service for the report type,
   sending the full article text (the feed's `content:encoded` when present, else the article
   page's text from one plain GET).
7. Creates the Report with the PDF attached, then waits `TECHCRUNCH_REQUEST_DELAY` seconds.
8. Sleeps `TECHCRUNCH_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the URL when it is empty) |
| Published | The article's publication date (UTC) |
| Description | The feed summary with the WordPress "The post ... appeared first on ..." line and any trailing "[...]" removed. When the feed has none, the article page's meta description. At most 2,000 characters, plain text. |
| Author | Organization "TechCrunch" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name "TechCrunch", description "Source article on TechCrunch") |
| File | `techcrunch-rendered-<slug>.pdf`, where the slug is the last non-numeric URL path segment |
| Report type | The classifier's answer when `CRUCIBLE_COLLECTOR_URL` is set, asked once at creation time; otherwise `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, canonical article URL)` |

No labels, entities, observables, relationships or sightings are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Every configured source URL unreachable or unparseable | The poll is skipped and nothing is written. |
| One of several source URLs fails | The others are used. Per-item retry bookkeeping is kept, not pruned. |
| The dedup lookup for External References fails | The whole poll is skipped, to avoid duplicates. |
| The citing-Report lookup fails | Every matching reference counts as imported (never duplicate). |
| `pdf-renderer` down, busy, timing out, 5xx, or a non-PDF answer | Retried `TECHCRUNCH_RENDER_RETRIES` times with a doubling backoff that starts at the request delay (capped at 30 s). Then the poll stops; the remaining items wait for the next poll. This is not counted against the items. The work is marked in error. |
| The site fails for that article (navigation failure, 408/425/429/5xx, bot challenge) | Transient: retried on later polls while the item is still listed, up to 5 polls, then given up. |
| The renderer finds no usable article (HTTP 403/422), or the PDF is over 25 MB | The Report is created without a PDF and a warning is logged. |
| No usable date from the source or the article page | Skipped for the life of the process. |
| Classifier error or timeout | The Report gets `open-source-reporting` and a warning is logged. |
| A poll in which no item was already imported | A warning that posts may have scrolled off between polls (consider a shorter poll interval). |
| TLP marking not found at startup | The connector refuses to start. |
| The report-type vocabulary entry cannot be registered | A warning only. |

## Settings

Environment variables override `config.yml` (section `techcrunch`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `TechCrunch` |  |
| `CONNECTOR_SCOPE` | `techcrunch` |  |
| `CONNECTOR_LOG_LEVEL` | `info` |  |
| `TECHCRUNCH_FEED_URL` | `https://techcrunch.com/feed/` | One or more feed URLs, comma-separated |
| `TECHCRUNCH_POLL_INTERVAL` | `900` | Seconds between polls |
| `TECHCRUNCH_REQUEST_DELAY` | `3` | Seconds between articles; also the first render-retry backoff |
| `TECHCRUNCH_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `TECHCRUNCH_MAX_AGE_DAYS` | `0` | Skip items published longer ago than this; 0 = no limit |
| `TECHCRUNCH_RENDER_RETRIES` | `3` | Render attempts while the renderer is unavailable |
| `TECHCRUNCH_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `TECHCRUNCH_CONFIDENCE` | `50` |  |
| `TECHCRUNCH_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `TECHCRUNCH_TLP` | `TLP:CLEAR` | Marking on the Report and on the file |
| `TECHCRUNCH_AUTHOR_NAME` | `TechCrunch` | Author Organization |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service (read by the shared client) |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

Built-in site rules (allowed hosts, content selectors, hidden blocks, scope filters) are
constants at the top of `main.py`, not settings.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`; it is required. The `pdf-renderer`
   service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Start with `TECHCRUNCH_MAX_REPORTS=3`, run `docker compose up -d --build`, and check the
   results (see Analyst checks). Then set it to `0`.
4. The compose file sets no memory limit. The container only parses feeds and calls the
   renderer, so it is small.

## Expected volume

- **Each poll:** at most the feed's 20 items. Usually only the posts since the previous poll are
  new.
- **Per day:** every post TechCrunch publishes, across all sections.
- **First run:** all 20 items in the feed (there is no age limit by default).
- **Load on the site:** one feed request per poll and one renderer page load per new article,
  plus one plain GET per new article when the classifier is configured and the feed has no full
  text.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > TechCrunch.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Works.** Open the connector's works.
   - *Expect:* a "TechCrunch feed poll" work only for polls with new items, completed with 0
     errors. Idle polls leave no work, by design.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Feed returned N items, M new: ... created" lines and "Created Report for ...
     report_types=[...]".
   - *Problems:* "Failed to fetch feed", "Dedup lookup failed", "pdf-renderer unavailable", or
     the scrolled-off warning on every poll.

### The data is right

4. **Fresh articles arrive.** Open a TechCrunch article published at least one poll interval ago
   and search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "TechCrunch", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the headline, byline and full article text, without the sidebar, share buttons,
     ads, event promos, author cards or a second article.
   - A Report with no file means the renderer refused the page; the log says why.
7. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next poll writes no Reports for articles already imported.
   - Searching one article title still returns exactly one Report.
9. **Shared URL.** If another connector imported the same article URL, search it.
   - *Expect:* one Report, not two.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new Reports for longer than the site's usual gap | Container stopped, feed URL changed, or every item is out of scope |
| Works keep ending in error | `pdf-renderer` unreachable, or the site is blocking requests |
| Reports without a PDF | The page layout changed, so the content selector no longer matches (`CONTENT_SELECTORS`) |
| PDFs with ads, share bars or a second article | New page furniture not in `HIDE_SELECTORS` |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |
| "posts may have scrolled off" on every poll | The poll interval is longer than the time the source keeps an item listed |

## Known limitations

- On a busy news day the 20-item feed can cover less than one poll interval if the interval is
  lengthened; keep it short.
- No archive backfill. Only what the source currently lists can be imported.
- Permanent skips and transient-failure counts are kept in memory only. After a restart, skipped
  items are looked at again (harmless, but it repeats the work).
- An item that fails on 5 polls in a row is given up until the next restart.
- A Report created without a PDF is never retried, because dedup then sees it as imported.
- Classification runs inline. A slow classifier slows the poll by up to
  `CRUCIBLE_CLASSIFY_TIMEOUT` seconds per new article, and there is no later re-try.
- When another connector already imported the same URL, this connector never writes its own
  Report for it.
- The file is a shared single-file template. It also holds sitemap, listing and JSON discovery
  code that this site does not use.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

There is no dry-run mode. Use `TECHCRUNCH_MAX_REPORTS=3` for a bounded first run.

The tests cover:

- feed formats: RSS and Atom entries, Atom XHTML content, date parsing, several feeds merged and
  deduplicated, one failed feed, all feeds failed;
- scope: `utm_*` stripping, other query strings kept byte for byte, XML repair (CDATA links,
  HTML entities, bare ampersands, control characters), category allow, deny and keep rules, URL
  and title exclusions, the age limit, and out-of-scope items never reaching dedup;
- this site's settings: the configured switches, real titles against the scope rules, and the
  saved feed sample in `tests/`;
- the per-site switches: PDF name from a numeric id, author on the byline, "no content" as a
  transient failure;
- helpers: the Report id, RFC 2822 dates, HTML to text, the canonical link, the file slug and
  the allowed hosts;
- dates, titles and discovery: written and relative dates, invalid UTF-8, page date and title
  sources, undated or untitled items read from the article page, the cap on page probes, the
  sitemap, listing and JSON discovery modes, and redirect links;
- dedup by External Reference URL: two batched queries, orphan references retried, references
  cited by another connector, and both query failures;
- rendering: the client call with selectors and byline, retries, refused content and a non-PDF
  answer;
- the description: the WordPress trailer and the meta-description fallback;
- writing one item: one create call with the PDF inline, undated items skipped, renderer down,
  site failures kept transient, a renderer validation error, Reports without a PDF, an oversized
  PDF, an empty title;
- startup: a missing marking is fatal, a vocabulary failure is only a warning;
- classification: the order of text sources, standalone mode, and article text never stored on
  the Report;
- the poll loop: idle polls write nothing, feed failure, the cap, one bad item, the give-up cap
  for transient failures, a renderer outage never giving up on items, the gap warning, a feed
  moving across polls, and no duplicate of an article another connector already imported.
