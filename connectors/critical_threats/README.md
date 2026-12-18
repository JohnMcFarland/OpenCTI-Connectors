# Critical Threats (AEI) connector

Imports new analyses from the [Critical Threats Project](https://www.criticalthreats.org) (CTP)
at the American Enterprise Institute into OpenCTI. Each analysis becomes one Report with a PDF
of the live page attached.

- Source: the `/analysis` listing page on criticalthreats.org (the site has no feed and no
  sitemap), public.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- A single-file connector. It uses two shared modules from `microservices/`: the `pdf-renderer`
  client (`make_pdf.py`, required) and the report-type classifier client (`classify_report.py`,
  optional).

## Expected utility

- **Coverage:** open-source analysis of threats to US national security, mainly CTP's weekly
  Africa File and occasional special reports on conflicts, jihadist groups and state
  adversaries.
- **Analyst use:** background and assessments on conflicts and armed groups, with long, sourced
  analyses that can be cited in finished products.
- **Why a PDF:** web pages change, move or disappear. The attached PDF is the live article as it
  stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured data. The daily Russian Offensive Campaign
  Assessment and Iran Update series are deliberately not imported here.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article. Feed categories are never applied as labels, because labels are kept
  for collection requirements.
- **Read the listing, then the page.** The site is a custom web app with no RSS feed and no
  sitemap. The `/analysis` listing shows the latest 20 analyses with no deeper pages. At about 2
  posts a day that is about 10 days of buffer, so an hourly poll is safe. The listing has no
  dates, so each new item's date comes from its article page.
- **CTP's own work only.** Most listing items are two daily series produced with or by the
  Institute for the Study of War: the Russian Offensive Campaign Assessment and the Iran Update.
  Their titles are skipped, so the connector keeps the content unique to CTP.
- **Recent only.** A 30-day age limit bounds the first run.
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

1. Fetches the listing page and takes every link matching `/analysis/<slug>`, in page order,
   with the anchor text as the title (generic text such as "Read more" is ignored).
2. Keeps only `https` links on `www.criticalthreats.org` and skips titles starting with "Russian
   Offensive Campaign Assessment" or "Iran Update".
3. Drops items already imported (graph lookup by URL) and items skipped earlier in this process.
   If nothing is new, the poll ends here and writes nothing.
4. For each new item, loads the article page once to read its publication date (meta tags,
   JSON-LD, a `<time>` element, then the `.title-date` text) and, if missing, its title. At most
   50 such probes per poll, `CRITICAL_THREATS_REQUEST_DELAY` seconds apart. Items older than 30
   days by that date are skipped.
5. Sends each new article URL to the shared `pdf-renderer` service, which loads the live page,
   keeps the article container, removes the site's page furniture and adds the title and a
   byline. The page's tooltip widgets and the "View Citations" toggle are removed.
6. When `CRUCIBLE_COLLECTOR_URL` is set, asks the classifier service for the report type,
   sending the full article text (the article page's text, from the page already loaded).
7. Creates the Report with the PDF attached, then waits `CRITICAL_THREATS_REQUEST_DELAY`
   seconds.
8. Sleeps `CRITICAL_THREATS_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The listing anchor text, else the page title (og:title, h1, then `<title>`) |
| Published | The article's publication date (UTC) |
| Description | The article page's meta description (the listing has no summary). At most 2,000 characters, plain text. |
| Author | Organization "Critical Threats Project" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name "Critical Threats Project", description "Source article on Critical Threats (AEI)") |
| File | `critical_threats-rendered-<slug>.pdf`, where the slug is the last non-numeric URL path segment |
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
| `pdf-renderer` down, busy, timing out, 5xx, or a non-PDF answer | Retried `CRITICAL_THREATS_RENDER_RETRIES` times with a doubling backoff that starts at the request delay (capped at 30 s). Then the poll stops; the remaining items wait for the next poll. This is not counted against the items. The work is marked in error. |
| The site fails for that article (navigation failure, 408/425/429/5xx, bot challenge) | Transient: retried on later polls while the item is still listed, up to 5 polls, then given up. |
| The renderer finds no usable article (HTTP 403/422), or the PDF is over 25 MB | The Report is created without a PDF and a warning is logged. |
| No usable date from the source or the article page | Skipped for the life of the process. |
| Classifier error or timeout | The Report gets `open-source-reporting` and a warning is logged. |
| A poll in which no item was already imported | A warning that posts may have scrolled off between polls (consider a shorter poll interval). |
| TLP marking not found at startup | The connector refuses to start. |
| The report-type vocabulary entry cannot be registered | A warning only. |

## Settings

Environment variables override `config.yml` (section `critical_threats`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Critical Threats (AEI)` |  |
| `CONNECTOR_SCOPE` | `critical_threats` |  |
| `CONNECTOR_LOG_LEVEL` | `info` |  |
| `CRITICAL_THREATS_FEED_URL` | `https://www.criticalthreats.org/analysis` | The listing page (or several, comma-separated) |
| `CRITICAL_THREATS_POLL_INTERVAL` | `3600` | Seconds between polls |
| `CRITICAL_THREATS_REQUEST_DELAY` | `3` | Seconds between articles and between article-page probes; also the first render-retry backoff |
| `CRITICAL_THREATS_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `CRITICAL_THREATS_MAX_AGE_DAYS` | `30` | Skip items published longer ago than this; 0 = no limit |
| `CRITICAL_THREATS_RENDER_RETRIES` | `3` | Render attempts while the renderer is unavailable |
| `CRITICAL_THREATS_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `CRITICAL_THREATS_CONFIDENCE` | `50` |  |
| `CRITICAL_THREATS_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `CRITICAL_THREATS_TLP` | `TLP:CLEAR` | Marking on the Report and on the file |
| `CRITICAL_THREATS_AUTHOR_NAME` | `Critical Threats Project` | Author Organization |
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
3. Start with `CRITICAL_THREATS_MAX_REPORTS=3`, run `docker compose up -d --build`, and check
   the results (see Analyst checks). Then set it to `0`.
4. The compose file sets no memory limit. The container only parses feeds and calls the
   renderer, so it is small.

## Expected volume

- **Per week:** a few Reports: the weekly Africa File and occasional special reports.
- **First run:** the in-scope listing items from the last 30 days (the listing holds 20 items in
  all).
- **Load on the site:** one listing request per poll, one plain GET per new item for its date,
  and one renderer page load per new item. Long pages (several thousand words) make large PDFs.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Critical Threats (AEI).
   - *Expect:* active, with "last seen" within the poll interval.
2. **Works.** Open the connector's works.
   - *Expect:* a "Critical Threats (AEI) feed poll" work only for polls with new items,
     completed with 0 errors. Idle polls leave no work, by design.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Feed returned N items, M new: ... created" lines and "Created Report for ...
     report_types=[...]".
   - *Problems:* "Failed to fetch feed", "Dedup lookup failed", "pdf-renderer unavailable", or
     the scrolled-off warning on every poll.

### The data is right

4. **Fresh articles arrive.** Open the newest Africa File or special report on
   criticalthreats.org/analysis and search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "Critical Threats Project", the marking is TLP:CLEAR and the external reference is the
     article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the date line, title, byline, the full analysis body and its citations.
   - A Report with no file means the renderer refused the page; the log says why.
7. **Exclusions.** Find today's Iran Update on the listing.
   - *Expect:* no Report for it from this connector.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next poll writes no Reports for articles already imported.
   - Searching one article title still returns exactly one Report.
10. **Shared URL.** If another connector imported the same article URL, search it.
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
| Polls find no items at all | The listing markup or the `/analysis/` link pattern changed |

## Known limitations

- The listing has no dates, so the age limit is applied only after the article page is loaded.
- Items skipped as too old are kept only in memory; after each restart their pages are loaded
  again to find their dates.
- The site-name filter on page titles uses "Critical Threats (AEI)", which may not match the
  site's own title suffix, so a page-derived title can keep a suffix.
- If the listing markup changes so links no longer match `/analysis/<slug>`, the poll finds
  nothing and logs nothing unusual.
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

There is no dry-run mode. Use `CRITICAL_THREATS_MAX_REPORTS=3` for a bounded first run.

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
