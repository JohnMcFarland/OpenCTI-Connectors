# Pew Research Center: Religion connector

Imports new religion research from the [Pew Research Center](https://www.pewresearch.org) into
OpenCTI. Each article becomes one Report with a PDF of the live article page attached.

- Source: the Pew Research Center site-wide RSS feed (`/feed/`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- Uses the shared `microservices/` package for the PDF client and the report-type classifier
  client, but not the connector kit base class.

## Expected utility

- **Coverage:** Pew's religion research: U.S. and global religious life, religious
  demographics, religious freedom and restrictions, and religion in politics and public life.
  It covers Religion-team reports (each chapter of a multi-page report is its own item) and
  short reads tagged with religion topics.
- **Analyst use:**
  - survey-based background on religious groups and attitudes in a country or region;
  - context for reporting on religious tension, extremism or state restrictions;
  - sourcing finished products with a citable URL and a preserved copy.
- **Why a PDF:** web pages change, move or disappear. The attached PDF is the page as it stood
  when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured data. Survey charts render as text in the
  PDF, not as data tables. Entity extraction, if wanted, is left to enrichment.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  add labels, entities or relationships of its own. Feed categories are not turned into labels,
  so labels stay free for the platform's own collection tagging.
- **One feed, filtered by topic.** Pew publishes one site-wide feed; every topic feed URL
  redirects to it. Religion scope is a category allow-list: the whole Religion category tree of
  the site (46 names). A generic "Knowledge & Education" category is left out because it is not
  religion-specific.
- **Keep the substance, drop the furniture.** Report chapters are kept, but Acknowledgments,
  Methodology, Appendix, Detailed tables, Topline and "Additional charts" pages are dropped by
  title, and newsletters and quizzes by URL.
- **Real bylines.** The feed names real authors (`dc:creator`), so the author is printed on the
  PDF byline.
- **Scope before cost.** The scope rules run before the dedup lookup, so out-of-scope items
  cost no graph query and no render.
- **Dedup by the article URL in the graph.** An article counts as imported when an External
  Reference with its URL exists and some Report cites it. This needs no state file, and an
  article already imported by any connector under the same URL is not imported again. A
  reference left behind by a failed Report create does not block a retry. New Reports also get
  a deterministic id from the URL and are created with `update=False`.
- **Light on Elasticsearch.** Dedup is at most two exact-match batched queries per poll that
  return only ids and URLs. An idle poll writes nothing, not even a work record. Each new
  article is one create call with the PDF attached inline. The full text lives only in the PDF;
  the Report description is capped at 2,000 characters.
- **Never stamp a date.** An item with no usable publication date is skipped, not given the
  import time, so the Report timeline stays true to the source.
- **Renderer trouble is not the article's fault.** A renderer outage stops the poll without
  counting against any item, so no article is given up because the service was down.
- **Allow-listed hosts only.** Only https links on the source's own host
  (`www.pewresearch.org`) are accepted, so a malformed or hijacked item cannot make the
  renderer fetch an arbitrary URL.

## What it does

On every poll the connector:

1. Fetches the feed (RSS 2.0). The feed carries excerpts only, not full text.
2. Drops out-of-scope items (see the scope rules below) and items published more than
   `PEW_RELIGION_MAX_AGE_DAYS` days ago (30 by default).
3. Looks up which of the remaining links are already imported (dedup by External Reference
   URL). If that lookup fails, the whole poll is skipped.
4. For an item with no date or title, fetches the article page once and reads them from its
   metadata (publication meta tags, JSON-LD `datePublished`, the first `<time>`). At most 50
   pages are probed this way per poll; the rest wait for the next poll.
5. Opens a work record (only when there is something new) and, for each new item, sends the
   article URL to the shared `pdf-renderer` service, which loads the live page, keeps the
   article container (`article`), strips site chrome and adds the title and a byline.
6. Writes the Report with the PDF attached and waits `PEW_RELIGION_REQUEST_DELAY` seconds (3 by
   default) before the next item.
7. Stops early at `PEW_RELIGION_MAX_REPORTS` new Reports, if set, or when the renderer is down.
8. Closes the work record with a summary and sleeps `PEW_RELIGION_POLL_INTERVAL` seconds.

Scope rules for this source:

- Kept only when an item carries at least one of the 46 Religion categories (for example
  `Religion`, `Islam`, `Religious Freedom & Restrictions`, `U.S. Religious Demographics`).
- Dropped titles: `^(Acknowledge?ments|Methodology|Additional charts|Appendix\b.*|Detailed
  tables|Topline.*)$`.
- Dropped links: `/newsletter/` and `/quiz/`.

If no item in a poll was already imported, the connector logs a warning that posts may have
dropped off the feed between polls (unless the feed reaches back past the age limit).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title |
| Published | The feed `pubDate` (UTC) |
| Description | The feed excerpt as plain text, with the WordPress "The post ... appeared first on ..." line removed. The page's meta description is used when the feed has none. At most 2,000 characters. |
| Author | Organization "Pew Research Center" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name "Pew Research Center") |
| File | `pew_religion-rendered-<slug>.pdf`, where the slug is the last non-numeric part of the URL path |
| Report type | From a report-type classifier service when `CRUCIBLE_COLLECTOR_URL` is set, sent the title, summary, URL and full article text (the feed's full text, else the article page's text from one plain GET). `open-source-reporting` when the service is not set or fails. |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

The article text sent to the classifier is not stored on the Report. No labels, entities,
observables, relationships or sightings are created.

## Errors and retries

| Situation | What happens |
|---|---|
| One feed fails (when several are set) | The others are used. Per-link bookkeeping is not pruned, so the failed feed's items keep their retry counts. |
| Every feed fails, or the XML cannot be parsed even after repair | The poll is skipped; nothing is written; the next poll tries again. |
| Dedup lookup fails | The poll is skipped, so nothing can be duplicated. |
| The second dedup query (citing Reports) fails | Every matching reference counts as imported: the safe side is to skip, never to duplicate. |
| No usable date, even from the article page | The item is skipped for as long as it stays in the feed and the process runs. |
| Article page fetch fails while looking for a date or title | Transient: retried next poll. |
| Renderer down, busy, timed out, 5xx, or a non-PDF answer | Retried `PEW_RELIGION_RENDER_RETRIES` times (3) with doubling backoff, starting at the request delay and capped at 30 seconds. Then the poll stops; the remaining items wait for the next poll and nothing is counted against them. |
| The renderer reports a site failure (navigation failed, HTTP 408/425/429/5xx from the site, a bot challenge) | Transient for that item: retried on later polls, up to 5 polls in a row, then given up. |
| No usable article on the page (renderer 403/422), or a PDF over 25 MB | The Report is created without a PDF and a warning is logged. |
| Classifier service down or slow (`CRUCIBLE_CLASSIFY_TIMEOUT`, 30 s) | The Report gets `open-source-reporting`; a warning names the source, title and error. It is not retried later. |
| TLP marking not found at startup | The connector refuses to start. |
| Report-type vocabulary cannot be registered | Warning only. |

A work record ends "in error" when any item failed transiently or the renderer was down.

## Settings

Environment variables override `config.yml`. An empty variable falls back to the default.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Pew Research Center: Religion`, `pew_religion` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `PEW_RELIGION_FEED_URL` | `https://www.pewresearch.org/feed/` | Feed URL; several may be given, comma-separated |
| `PEW_RELIGION_POLL_INTERVAL` | `3600` | Seconds between polls |
| `PEW_RELIGION_REQUEST_DELAY` | `3` | Seconds between articles and page probes; also the first render-retry wait |
| `PEW_RELIGION_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `PEW_RELIGION_MAX_AGE_DAYS` | `30` | Skip items published longer ago than this; 0 = no limit |
| `PEW_RELIGION_RENDER_RETRIES` | `3` | Render attempts per item while the renderer is unavailable |
| `PEW_RELIGION_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `PEW_RELIGION_CONFIDENCE` | `50` | |
| `PEW_RELIGION_REPORT_TYPE` | `open-source-reporting` | Type used when there is no classifier answer |
| `PEW_RELIGION_TLP` | `TLP:CLEAR` | |
| `PEW_RELIGION_AUTHOR_NAME` | `Pew Research Center` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only, and no page fetch for classification |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

The kit names (`CONNECTOR_POLL_INTERVAL`, `REPORT_TLP` and so on) are not read by this
connector.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`; it is required. The `pdf-renderer`
   service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start it with `PEW_RELIGION_MAX_REPORTS=3`. Check the results (see Analyst
   checks), then set it to `0`.

## Expected volume

- **Feed size:** when the connector was built, the feed held about 100 items over about 34 days
  (about 3 a day, all topics). The religion scope kept about 6 of them in that window, so most
  polls write nothing.
- **First run:** at most the in-scope items from the last 30 days.
- **Load on the site:** one request per feed per poll, one render per new article, and at most
  one plain page GET per new article (only when the feed has no summary or date, or when the
  classifier needs text the feed lacks).

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Pew Research Center: Religion.
   - *Expect:* active, with "last seen" recent.
2. **Works.** Open the connector's works.
   - *Expect:* a work only for polls that found something new, completed. Idle polls make no
     work.
   - A work "in error" means an item failed transiently or the renderer was down; read the log.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, a line saying whether report types come from the classifier or the
     connector runs standalone. After a poll with new items: "Feed returned N items, M new: ...
     created, ... skipped permanently, ... failed".

### The data is right

4. **Fresh articles arrive.** Open the newest religion piece on pewresearch.org that is at
   least an hour old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is "Pew
     Research Center", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the article text with the headline, subtitle and byline; no share bar, table of
     contents box, chapter pagination or author bio cards. Charts appear as text.
   - A Report with no PDF means the renderer found no usable article; the log says why.
7. **Scope.** Find a non-religion Pew article from the same day, and a religion report's
   Methodology page.
   - *Expect:* no Report for either.
8. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Restart.** Restart the container and wait one poll.
   - *Expect:* no new Reports for articles already imported, and no work if nothing is new.
10. **One URL, one Report.** Search one article URL under the external references.
    - *Expect:* one Report cites it, even if another connector imported the same URL first.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container restarts at once | `microservices/` not mounted, or the TLP marking is missing |
| No works for days while the site has new articles | Feed unreachable or changed, or every new item is out of scope (check the scope rules against the site) |
| "Dedup lookup failed" in the log | OpenCTI unreachable or the token lacks rights |
| Works in error, "pdf-renderer unavailable" | Renderer down or busy |
| Reports without a PDF | The page layout changed and the content selector no longer matches, or the site blocks the renderer |
| Warning that none of the feed items were already imported | Posts dropped off the feed between polls; shorten the poll interval |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |

## Known limitations

- Only items that carry a Religion category are kept. A religion-related piece filed only under
  another topic is missed.
- The category list is fixed in the code. New Religion categories on the site are not picked up
  until the list is updated.
- No backfill: articles older than the age limit, or that left the feed before the first poll,
  are never imported.
- The skip and retry bookkeeping is in memory. A restart forgets it, so items skipped for no
  date are probed again once.
- A classifier failure is not retried later; that Report keeps the default type.
- There is no dry-run mode.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

Run it from the connector folder, with the shared `microservices/` folder next to it (the
module imports the shared PDF client from there). The tests use a saved copy of the source
feed (`tests/feed_sample.xml`) and a fake OpenCTI client. They cover:

- feed formats: RSS and Atom (including inline XHTML content), date parsing, several feeds
  merged and de-duplicated, one failed feed not blocking the others, and all feeds failing
  writing nothing;
- link and XML clean-up: `utm_*` parameters removed while other query strings stay byte for
  byte, fragments dropped, http upgraded to https, and feeds with bare ampersands, HTML
  entities, control characters or bad UTF-8 still parsed;
- the generic scope rules (category keep, allow and deny lists, URL and title exclusions, the
  age limit) and that out-of-scope items never reach the dedup lookup;
- this source's own scope rules, checked against real titles and the saved feed;
- the per-site switches (PDF name from a numeric id, author on the byline, empty page as a
  transient failure);
- undated or untitled items: date and title read from the article page, a failed page fetch
  counted as transient, and the per-poll cap on page probes;
- the other discovery modes in the shared code (sitemap, HTML listing, JSON) and redirect
  resolution;
- dedup by External Reference URL: two batched queries, an orphan reference retried, a
  reference cited by another connector's Report counted, and the failure paths;
- rendering: selectors and byline sent to the renderer, retries with capped backoff, no retry
  on "no usable article", a non-PDF answer treated as a renderer problem;
- the description: WordPress trailer removed, the page's meta description used when the feed
  has none, and the page fetched only when needed;
- ingestion: one create call with the PDF inline, undated items skipped (never stamped with
  the import time), nothing written while the renderer is down, site failures retried,
  Reports without a PDF for refused or oversized content, the URL used when the title is
  empty;
- startup: author and marking resolved, a missing marking is fatal, a vocabulary error is
  only a warning;
- classification: the full text preferred, the default never `threat-report`, standalone mode
  without the shared helper, and the article text never stored on the Report.
