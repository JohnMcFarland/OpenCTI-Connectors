# Recorded Future Insikt Group connector

Imports new threat research from [Recorded Future](https://www.recordedfuture.com), including
its Insikt Group research library, into OpenCTI. Each article becomes one Report with a PDF of
the live article page attached.

- Source: the Recorded Future site-wide RSS feed (`/feed`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- Uses the shared `microservices/` package for the PDF client and the report-type classifier
  client, but not the connector kit base class.

## Expected utility

- **Coverage:** Insikt Group threat research (state-sponsored and criminal groups, influence
  operations, malware, vulnerabilities) and research-style posts from the company blog.
  Research pages are long and often end with indicator appendices and further reading.
- **Analyst use:**
  - reading vendor threat research on named groups and campaigns;
  - pivoting from a group or campaign name to the original write-up;
  - sourcing finished products with a citable URL and a preserved copy.
- **Why a PDF:** web pages change, move or disappear. The attached PDF is the page as it stood
  when imported, so a citation can still be checked later.
- **What it is not:** no indicators are extracted. Indicators in a report's appendix stay in
  the PDF (defanged, as published). Extraction, if wanted, is left to enrichment.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  add labels, entities or relationships of its own. Feed categories are not turned into labels,
  so labels stay free for the platform's own collection tagging.
- **Research always, blog filtered.** Items in the `Research (Insikt)` category are always
  kept. Blog items are kept too, because many carry research, but product launches, careers
  posts, "What is ..." explainers, listicles and opinion posts are dropped by title.
- **No byline.** The feed has no author element, so the PDF byline shows only the publisher and
  the date.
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
  (`www.recordedfuture.com`) are accepted, so a malformed or hijacked item cannot make the
  renderer fetch an arbitrary URL.

## What it does

On every poll the connector:

1. Fetches the feed (RSS 2.0). Most items carry the full article text, which is used for
   classification.
2. Drops out-of-scope items (see the scope rules below) and items published more than
   `RECORDED_FUTURE_INSIKT_MAX_AGE_DAYS` days ago (30 by default).
3. Looks up which of the remaining links are already imported (dedup by External Reference
   URL). If that lookup fails, the whole poll is skipped.
4. For an item with no date or title, fetches the article page once and reads them from its
   metadata (publication meta tags, JSON-LD `datePublished`, the first `<time>`). At most 50
   pages are probed this way per poll; the rest wait for the next poll.
5. Opens a work record (only when there is something new) and, for each new item, sends the
   article URL to the shared `pdf-renderer` service, which loads the live page, keeps the
   article container (`main`), strips site chrome and adds the title and a byline.
6. Writes the Report with the PDF attached and waits `RECORDED_FUTURE_INSIKT_REQUEST_DELAY`
   seconds (3 by default) before the next item.
7. Stops early at `RECORDED_FUTURE_INSIKT_MAX_REPORTS` new Reports, if set, or when the
   renderer is down.
8. Closes the work record with a summary and sleeps `RECORDED_FUTURE_INSIKT_POLL_INTERVAL`
   seconds.

Scope rules for this source:

- Always kept: items in the `Research (Insikt)` category (the title rule does not apply to
  them).
- Dropped titles for other items: `^Recorded Future (Launches|Introduces|Debuts|Announces)\b`,
  `^Working in `, `^Our View on `, `\| Recorded Future$`, `^What is `, `^Using Threat
  Intelligence to `, `^\d+ Ways `.

If no item in a poll was already imported, the connector logs a warning that posts may have
dropped off the feed between polls (unless the feed reaches back past the age limit).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title |
| Published | The feed `pubDate` (UTC) |
| Description | The feed description as plain text; the page's meta description when there is none. At most 2,000 characters. |
| Author | Organization "Recorded Future" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name "Recorded Future") |
| File | `recorded_future_insikt-rendered-<slug>.pdf`, where the slug is the last non-numeric part of the URL path |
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
| Renderer down, busy, timed out, 5xx, or a non-PDF answer | Retried `RECORDED_FUTURE_INSIKT_RENDER_RETRIES` times (3) with doubling backoff, starting at the request delay and capped at 30 seconds. Then the poll stops; the remaining items wait for the next poll and nothing is counted against them. |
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
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Recorded Future Insikt Group`, `recorded_future_insikt` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `RECORDED_FUTURE_INSIKT_FEED_URL` | `https://www.recordedfuture.com/feed` | Feed URL; several may be given, comma-separated |
| `RECORDED_FUTURE_INSIKT_POLL_INTERVAL` | `3600` | Seconds between polls |
| `RECORDED_FUTURE_INSIKT_REQUEST_DELAY` | `3` | Seconds between articles and page probes; also the first render-retry wait |
| `RECORDED_FUTURE_INSIKT_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `RECORDED_FUTURE_INSIKT_MAX_AGE_DAYS` | `30` | Skip items published longer ago than this; 0 = no limit |
| `RECORDED_FUTURE_INSIKT_RENDER_RETRIES` | `3` | Render attempts per item while the renderer is unavailable |
| `RECORDED_FUTURE_INSIKT_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `RECORDED_FUTURE_INSIKT_CONFIDENCE` | `50` | |
| `RECORDED_FUTURE_INSIKT_REPORT_TYPE` | `open-source-reporting` | Type used when there is no classifier answer |
| `RECORDED_FUTURE_INSIKT_TLP` | `TLP:CLEAR` | |
| `RECORDED_FUTURE_INSIKT_AUTHOR_NAME` | `Recorded Future` | |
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
3. Build and start it with `RECORDED_FUTURE_INSIKT_MAX_REPORTS=3`. Check the results (see
   Analyst checks), then set it to `0`.

## Expected volume

- **Feed size:** when the connector was built, the feed held 50 items over about 111 days
  (about 0.45 a day), of which about a quarter were Insikt research. Expect a few Reports a
  week.
- **First run:** at most the in-scope items from the last 30 days.
- **Load on the site:** one request per feed per poll, one render per new article, and at most
  one plain page GET per new article (only when the feed has no summary or date, or when the
  classifier needs text the feed lacks).

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Recorded Future Insikt Group.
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

4. **Fresh articles arrive.** Open the newest item in the research library on
   recordedfuture.com that is at least an hour old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "Recorded Future", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full research text; no Related Resources section or product call-to-action
     boxes.
   - A Report with no PDF means the renderer found no usable article; the log says why.
7. **Scope.** Find a product announcement ("Recorded Future Launches ...") in the feed.
   - *Expect:* no Report for it.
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

- Marketing blog posts are filtered by title patterns only. A promotional post with an unusual
  title gets through, and a research blog post whose title matches a pattern is dropped.
- There is no author on the PDF byline: the feed carries none.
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
