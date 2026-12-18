# Global Initiative Against Transnational Organized Crime connector

Imports new analysis from the [Global Initiative Against Transnational Organized Crime](https://globalinitiative.net) (GI-TOC), a research network on organized crime, into OpenCTI. Each item becomes one Report with a PDF of the live page attached.

- Source: the site's analysis feed (`https://globalinitiative.net/analysis/feed/`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- A standalone connector. It uses the shared `microservices/` package for the PDF renderer client and the optional report-type classifier, but not the connector kit.

## Expected utility

- **Coverage:** Organized crime worldwide: research reports, analysis articles, periodic monitors (regional risk bulletins) and event pages, on trafficking, illicit markets, extortion, corruption and criminal governance.
- **Analyst use:** keeps a searchable, dated record of what the source published and when. This is useful for:
  - background on criminal groups, illicit markets and trafficking routes;
  - regional context for organized crime and its links to conflict and politics;
  - sourcing a finished product with a citable URL and a preserved copy of the page.
- **Why a PDF:** pages change or disappear. The attached PDF is the page as it stood when imported, so a citation can still be checked later.
- **What it is not:** No structured data. For a research report, the page and its PDF hold the landing page summary; the full report is a separate PDF download that is not attached.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not interpret the article or add labels, entities or relationships. Feed categories are never turned into labels.
- **The feed finds, the renderer copies.** The feed lists new items; the shared `pdf-renderer` service loads the live page and prints the article container to PDF. The connector itself never scrapes the article layout.
- **Own hosts only.** Only links on `globalinitiative.net` are accepted from the feed (http is upgraded to https). A malformed or hijacked item cannot make the renderer fetch another site.
- **Real dates only.** `published` is the item's own date. An item with no usable date is skipped, never stamped with the import time.
- **Dedup from the graph, not a state file.** An article counts as imported when an External Reference with its URL exists and some Report cites it. This also catches an article imported under the same URL by another connector, and a reference left behind by a failed write does not block a retry. The Report id is also derived from the URL.
- **Light on Elasticsearch.** Dedup is two batched exact-match queries per poll. A work record is opened only when there is something new, so idle polls write nothing. Each new article is one create call with the PDF attached inline. Full text lives only in the PDF, never in the indexed description.
- **A down renderer is not the article's fault.** A renderer outage stops the poll and the item is retried next poll, without counting against it. A site problem counts, and the item is given up after 5 failed polls.
- **Summary from the page.** The feed's description is only the WordPress 'The post ... appeared first on ...' line, which the connector removes. The Report description therefore comes from the page's meta description.
- **No byline author.** The feed has no usable author; the page's own author line is inside the rendered container.
- **One template.** This connector shares its code with other standalone feed connectors; only the constants at the top of `main.py` (hosts, containers, hidden blocks, scope rules) and the setting names differ. The template also contains sitemap, listing and JSON discovery modes, which this connector does not use.

## What it does

On every poll the connector:

1. Fetches the feed (or each feed, if several are configured) and parses it as RSS 2.0 or Atom. Broken XML (bare `&`, HTML entities, control characters, bad UTF-8) is repaired before parsing. Links are canonicalized: https, no fragment, no `utm_*` parameters.
2. Drops out-of-scope items before any lookup: items published more than 30 days ago (`GLOBAL_INITIATIVE_MAX_AGE_DAYS`).
3. Looks up which items are already imported (the two batched queries above) and drops them. If nothing is new, the poll ends here and writes nothing.
4. For an item with no usable date or title, loads the article page and reads them from it (meta tags, JSON-LD, `<time>`, `h1`), then re-applies the scope rules. At most 50 such page probes are made per poll.
5. Sends the article URL to the `pdf-renderer` service (`POST /render/url`). The service loads the live page, keeps `section.post-content` (fallbacks: `#translationsGroup`, `.custom-content`), hides share icons and download buttons, defangs links and prints the feed title and a byline (the publisher and the date).
6. Writes the Report with the PDF attached. When a classifier is configured, the report type is asked for first (see the Report type row below). Then it waits `GLOBAL_INITIATIVE_REQUEST_DELAY` seconds before the next item.
7. Closes the work record with a summary (created, skipped for good, failed and will retry), then sleeps `GLOBAL_INITIATIVE_POLL_INTERVAL` seconds.

The feed carries no real summary, no full text and no categories.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title, verbatim; the page title when the feed has none; the URL as a last resort |
| Published | The item's date in UTC: the feed date, else the date on the page |
| Description | The feed summary as plain text, with the WordPress 'The post ... appeared first on ...' line and 'read more' markers removed. When the feed has no summary, the page's meta description. At most 2,000 characters. |
| Author | Organization "Global Initiative Against Transnational Organized Crime" (created once at start) |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The canonical article URL, source name "Global Initiative Against Transnational Organized Crime" |
| File | `global_initiative-rendered-<slug>.pdf`, where the slug is the last descriptive URL segment |
| Report type | `open-source-reporting`, or the classifier's answer when one is configured (`CRUCIBLE_COLLECTOR_URL`). The classifier gets the title, summary, URL and the full article text: the feed's full text when it has one, else the text of the page's article container (one plain page request, made only when the classifier is configured). The article text is never stored on the Report. |
| Id | `uuid5(NAMESPACE_URL, canonical URL)`, created with `update=False` |

No labels, entities, observables, relationships or sightings are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Every feed unreachable or unparseable | The poll is skipped; the next poll tries again. |
| One of several feeds fails | The others are used. The in-memory skip and failure lists are left as they are this poll. |
| The External Reference lookup fails | The whole poll is skipped, so nothing can be duplicated. |
| The citing-Report lookup fails | Every matching reference counts as imported (no duplicates; an orphaned reference waits a poll). |
| Renderer down, busy, timed out, 5xx, or a non-PDF answer | Retried `GLOBAL_INITIATIVE_RENDER_RETRIES` times with doubling backoff (starting at the request delay, at most 30 seconds). Then the poll stops; the remaining items are retried next poll and nothing is counted against them. |
| The site fails for that page (navigation failure, HTTP 408/425/429/5xx from the site, a bot challenge) | Transient: retried on later polls while the item is in the feed, up to 5 polls, then given up. |
| Renderer finds no usable article (HTTP 403/422), or the PDF is over 25 MB | The Report is created without a PDF and a warning is logged. |
| No usable date, even on the page | Skipped for good (for the life of the process). |
| Page probe for a date or title fails | Transient (counted towards the 5 polls). |
| Any other error on one item | Logged; counted as transient; the poll goes on. |
| Classifier down, slow or wrong answer | The Report gets `open-source-reporting` and a warning is logged. The type is not retried later. |
| The TLP marking cannot be found | The connector refuses to start. |
| None of the feed items was already imported | A warning: posts may have dropped off the feed between polls. |

A work record that had any failure, or a renderer outage, is closed in error.

## Settings

Environment variables override `config.yml` (keys under `global_initiative:`, same names in lower case without the prefix).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Global Initiative Against Transnational Organized Crime` | |
| `CONNECTOR_SCOPE` | `global_initiative` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `GLOBAL_INITIATIVE_FEED_URL` | `https://globalinitiative.net/analysis/feed/` | Feed URL; several may be given, comma-separated |
| `GLOBAL_INITIATIVE_POLL_INTERVAL` | `3600` | Seconds between polls |
| `GLOBAL_INITIATIVE_REQUEST_DELAY` | `3` | Seconds after each new Report and each page probe; also the first renderer-retry wait |
| `GLOBAL_INITIATIVE_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `GLOBAL_INITIATIVE_MAX_AGE_DAYS` | `30` | Skip items older than this many days; 0 = no limit |
| `GLOBAL_INITIATIVE_RENDER_RETRIES` | `3` | Render attempts per item while the renderer is unavailable |
| `GLOBAL_INITIATIVE_PDF_RENDER_TIMEOUT` | `120` | Seconds per render, enforced by the renderer |
| `GLOBAL_INITIATIVE_CONFIDENCE` | `50` | |
| `GLOBAL_INITIATIVE_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `GLOBAL_INITIATIVE_TLP` | `TLP:CLEAR` | |
| `GLOBAL_INITIATIVE_AUTHOR_NAME` | `Global Initiative Against Transnational Organized Crime` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

A setting left empty falls back to its default.

## Deploying

1. Put the folder next to the shared `microservices/` folder. The compose file mounts it read-only at `/microservices`; the connector does not start without it. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose up -d --build`. Start with `GLOBAL_INITIATIVE_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it to `0`.

## Expected volume

- **Each poll:** the feed's 12 items (about one every two days when the connector was built).
- **First run:** the items from the last 30 days.
- **Load on the site:** one feed request per poll, plus one page request per new item (summary and classifier text) and the renderer's page load.
- **Idle polls:** write nothing to OpenCTI, not even a work record.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Global Initiative Against Transnational Organized Crime.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "Global Initiative Against Transnational Organized Crime feed poll" work for each poll that found something new, completed. No work on a quiet poll is normal.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, the author and marking lines and the report-type source (classifier URL or standalone). After a poll with new items: `Feed returned N items, M new: X created, Y skipped permanently, Z failed (will retry)`.
   - *Problems:* repeated `Failed to fetch feed`, `Dedup lookup failed` or `pdf-renderer unavailable`.

### The data is right

4. **Fresh articles arrive.** Take the newest item on the site that is at least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the item's date, the author is "Global Initiative Against Transnational Organized Crime", the marking is TLP:CLEAR and the external reference is the article URL without tracking parameters.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, readable, with the title and byline on top and without the hidden page blocks.
   - A Report without a PDF means the renderer found no usable article; check the log for `No PDF for <url>`.
7. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next poll creates nothing for articles already imported. Searching one article title still returns exactly one Report.
9. **One reference per URL.** Search the article URL under Analyses > External references.
   - *Expect:* one reference, cited by one Report.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new Reports for days while the site publishes | Container stopped, feed URL changed, or the feed format changed (check the log) |
| Works closed in error every poll | pdf-renderer unreachable, or the site is blocking the renderer |
| Reports without a PDF | The article container selector no longer matches the page layout |
| The scroll-off warning on most polls | Poll interval too long for the feed size |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |
| Reports with an empty description | The page has no meta description, or the page request failed |

## Known limitations

- No backfill: items older than 30 days at the first run are never imported.
- Only the feed is read. Items that never appear in it are missed, and items can drop off a short feed between polls during an outage.
- Skip and failure memory is held in memory. A restart forgets it, so items given up on are tried again.
- A Report created without a PDF is never re-rendered: dedup skips it from then on.
- The report type is asked for once, at write time. If the classifier is down, the Report keeps the default type for good.
- Written dates without a time zone are read as UTC.
- There is no dry-run mode.
- Event pages are in the same feed and are imported like articles.
- Report landing pages render only their summary (a few hundred words); the full report PDF is not fetched.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

The tests use a saved copy of the feed (and, for some sites, of an article page) in `tests/`. They cover:

- feed formats: RSS and Atom, several feeds merged, one failed feed, all feeds failed;
- scope: tracking parameters, XML repair, categories, URL and title exclusions, the age limit;
- the site's own scope switches and its saved feed sample;
- helpers: Report ids, dates, text clean-up, link canonicalization, file names;
- dates, titles and discovery: written and relative dates, page dates and titles, the page-probe cap, and the unused sitemap, listing and JSON modes;
- dedup by External Reference URL, including orphaned references and failed lookups;
- rendering: the call to the renderer, retries, refusals and non-PDF answers;
- the description and the page meta description fallback;
- item outcomes: inline PDF, undated items, renderer down, site failures, Reports without a PDF;
- start-up references (author, marking, vocabulary);
- classification: which text is sent, standalone mode, text never stored;
- the poll loop: idle polls, the cap, giving up after 5 polls, renderer outages, the scroll-off warning, a moving feed.
