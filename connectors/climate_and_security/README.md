# The Center for Climate & Security connector

Imports new publications of [The Center for Climate and
Security](https://councilonstrategicrisks.org) (CCS), an institute of the Council on Strategic
Risks, into OpenCTI. Each post becomes one Report with a PDF of the live page attached.

- Source: the Council on Strategic Risks RSS feed (`/feed/`), filtered to the Center's
  categories, public.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- A single-file connector. It uses two shared modules from `microservices/`: the `pdf-renderer`
  client (`make_pdf.py`, required) and the report-type classifier client (`classify_report.py`,
  optional).

## Expected utility

- **Coverage:** the security risks of climate change: climate and military readiness, conflict
  and fragility, resource competition, and national security policy on climate.
- **Analyst use:** background and policy analysis on climate-security links, with citable
  sources for finished products.
- **Why a PDF:** web pages change, move or disappear. The attached PDF is the live article as it
  stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured data. It is policy analysis for reading,
  search and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article. Feed categories are never applied as labels, because labels are kept
  for collection requirements.
- **One institute out of a shared feed.** The Center now publishes on the Council on Strategic
  Risks site; its older site is no longer updated. The Council's feed covers all of its
  institutes, so only items in the Center's categories are kept, and events, news round-ups,
  fellowship and job posts are dropped.
- **Slow and polite.** The host rate-limits plain clients (HTTP 429), so articles are 15 seconds
  apart.
- **No feed author on the byline.** The author switch is off for this site, so the PDF byline
  shows only the publisher and date.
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

1. Fetches the feed and repairs common XML faults.
2. Keeps only `https` links on `councilonstrategicrisks.org`, then applies the scope rules: the
   item must carry the category "Center for Climate and Security" or "The Center for Climate and
   Security"; it must not carry "CSR Events", "CSR News", "Fellowship News" or "Job
   Opportunity"; its title must not start with "Event", "Watch" or "Event Recap"; and it must be
   no older than `CLIMATE_AND_SECURITY_MAX_AGE_DAYS`.
3. Drops items already imported (graph lookup by URL) and items skipped earlier in this process.
   If nothing is new, the poll ends here and writes nothing.
4. Sends each new article URL to the shared `pdf-renderer` service, which loads the live page,
   keeps the article container, removes the site's page furniture and adds the title and a
   byline. The body container is the WordPress `.entry-content`.
5. When `CRUCIBLE_COLLECTOR_URL` is set, asks the classifier service for the report type,
   sending the full article text (the feed's `content:encoded` when present, else the article
   page's text from one plain GET).
6. Creates the Report with the PDF attached, then waits `CLIMATE_AND_SECURITY_REQUEST_DELAY`
   seconds.
7. Sleeps `CLIMATE_AND_SECURITY_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the URL when it is empty) |
| Published | The article's publication date (UTC) |
| Description | The feed summary as plain text, with the WordPress trailer line and any trailing "[...]" removed; when empty, the page's meta description. At most 2,000 characters, plain text. |
| Author | Organization "The Center for Climate and Security" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name "The Center for Climate and Security", description "Source article on The Center for Climate & Security") |
| File | `climate_and_security-rendered-<slug>.pdf`, where the slug is the last non-numeric URL path segment |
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
| `pdf-renderer` down, busy, timing out, 5xx, or a non-PDF answer | Retried `CLIMATE_AND_SECURITY_RENDER_RETRIES` times with a doubling backoff that starts at the request delay (capped at 30 s). Then the poll stops; the remaining items wait for the next poll. This is not counted against the items. The work is marked in error. |
| The site fails for that article (navigation failure, 408/425/429/5xx, bot challenge) | Transient: retried on later polls while the item is still listed, up to 5 polls, then given up. |
| The renderer finds no usable article (HTTP 403/422), or the PDF is over 25 MB | The Report is created without a PDF and a warning is logged. |
| No usable date from the source or the article page | Skipped for the life of the process. |
| Classifier error or timeout | The Report gets `open-source-reporting` and a warning is logged. |
| A poll in which no item was already imported | A warning that posts may have scrolled off between polls (consider a shorter poll interval). |
| TLP marking not found at startup | The connector refuses to start. |
| The report-type vocabulary entry cannot be registered | A warning only. |

## Settings

Environment variables override `config.yml` (section `climate_and_security`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `The Center for Climate & Security` |  |
| `CONNECTOR_SCOPE` | `climate_and_security` |  |
| `CONNECTOR_LOG_LEVEL` | `info` |  |
| `CLIMATE_AND_SECURITY_FEED_URL` | `https://councilonstrategicrisks.org/feed/` | One or more feed URLs, comma-separated |
| `CLIMATE_AND_SECURITY_POLL_INTERVAL` | `3600` | Seconds between polls |
| `CLIMATE_AND_SECURITY_REQUEST_DELAY` | `15` | Seconds between articles; also the first render-retry backoff (capped at 30 s) |
| `CLIMATE_AND_SECURITY_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `CLIMATE_AND_SECURITY_MAX_AGE_DAYS` | `30` | Skip items published longer ago than this; 0 = no limit |
| `CLIMATE_AND_SECURITY_RENDER_RETRIES` | `3` | Render attempts while the renderer is unavailable |
| `CLIMATE_AND_SECURITY_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `CLIMATE_AND_SECURITY_CONFIDENCE` | `50` |  |
| `CLIMATE_AND_SECURITY_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `CLIMATE_AND_SECURITY_TLP` | `TLP:CLEAR` | Marking on the Report and on the file |
| `CLIMATE_AND_SECURITY_AUTHOR_NAME` | `The Center for Climate and Security` | Author Organization |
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
3. Start with `CLIMATE_AND_SECURITY_MAX_REPORTS=3`, run `docker compose up -d --build`, and
   check the results (see Analyst checks). Then set it to `0`.
4. The compose file sets no memory limit. The container only parses feeds and calls the
   renderer, so it is small.

## Expected volume

- **Per week:** a few posts, only the Center's share of the Council's feed.
- **First run:** the Center's posts from the last 30 days that are still in the feed.
- **Load on the site:** one feed request per hour and one renderer page load per new post, 15
  seconds apart.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > The Center for Climate & Security.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Works.** Open the connector's works.
   - *Expect:* a "The Center for Climate & Security feed poll" work only for polls with new
     items, completed with 0 errors. Idle polls leave no work, by design.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Feed returned N items, M new: ... created" lines and "Created Report for ...
     report_types=[...]".
   - *Problems:* "Failed to fetch feed", "Dedup lookup failed", "pdf-renderer unavailable", or
     the scrolled-off warning on every poll.

### The data is right

4. **Fresh articles arrive.** Open the newest Center for Climate and Security post on
   councilonstrategicrisks.org and search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is "The
     Center for Climate and Security", the marking is TLP:CLEAR and the external reference is
     the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the post body.
   - A Report with no file means the renderer refused the page; the log says why.
7. **Scope.** Find a recent post from another Council institute, or a CSR event post.
   - *Expect:* no Report for it.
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
| HTTP 429 in the log | The host is rate-limiting; raise `CLIMATE_AND_SECURITY_REQUEST_DELAY` |

## Known limitations

- Scope depends on the Council tagging posts with the Center's category. An untagged Center post
  is missed.
- An item carrying both an allowed and an excluded category is skipped.
- The feed is shared by all Council institutes, so on a busy week the Center's posts can drop
  out of it sooner than the feed size suggests.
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

There is no dry-run mode. Use `CLIMATE_AND_SECURITY_MAX_REPORTS=3` for a bounded first run.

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
