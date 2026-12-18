# Secure World Foundation connector

Imports new publications from the [Secure World Foundation](https://www.swfound.org), a foundation working on the secure and sustainable use of outer space, into OpenCTI. Each publication becomes one Report with a PDF of the live page attached.

- Source: the Webflow RSS feed of the Publications & Reports collection (`https://www.swfound.org/publications-and-reports/rss.xml`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- A standalone connector. It uses the shared `microservices/` package for the PDF renderer client and the optional report-type classifier, but not the connector kit.

## Expected utility

- **Coverage:** Space security and space policy: insights, fact sheets, reports, comments and filings to regulators, statements, newsletters and translations.
- **Analyst use:** keeps a searchable, dated record of what the source published and when. This is useful for:
  - background on space governance, counterspace capabilities, debris and space traffic;
  - tracking the foundation's statements and filings;
  - sourcing a finished product with a citable URL and a preserved copy of the page.
- **Why a PDF:** pages change or disappear. The attached PDF is the page as it stood when imported, so a citation can still be checked later.
- **What it is not:** No structured data. For a report, the page and its PDF hold the on-page summary; the full report is a separate PDF download that is not attached.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not interpret the article or add labels, entities or relationships. Feed categories are never turned into labels.
- **The feed finds, the renderer copies.** The feed lists new items; the shared `pdf-renderer` service loads the live page and prints the article container to PDF. The connector itself never scrapes the article layout.
- **Own hosts only.** Only links on `www.swfound.org` are accepted from the feed (http is upgraded to https). A malformed or hijacked item cannot make the renderer fetch another site.
- **Real dates only.** `published` is the item's own date. An item with no usable date is skipped, never stamped with the import time.
- **Dedup from the graph, not a state file.** An article counts as imported when an External Reference with its URL exists and some Report cites it. This also catches an article imported under the same URL by another connector, and a reference left behind by a failed write does not block a retry. The Report id is also derived from the URL.
- **Light on Elasticsearch.** Dedup is two batched exact-match queries per poll. A work record is opened only when there is something new, so idle polls write nothing. Each new article is one create call with the PDF attached inline. Full text lives only in the PDF, never in the indexed description.
- **A down renderer is not the article's fault.** A renderer outage stops the poll and the item is retried next poll, without counting against it. A site problem counts, and the item is given up after 5 failed polls.
- **Publications only.** The site's News section has no feed and is mostly event announcements, so it is out of scope. Fact sheets are in the publications collection.
- **Title and summary from the page.** The feed items carry no title and no summary, so the connector reads them from the page (its `og:title`, `h1` or `<title>`, and its meta description). Page probes are capped at 50 per poll.
- **No byline author.** The feed has no author field worth printing, so the PDF byline shows the publisher and date only.
- **One template.** This connector shares its code with other standalone feed connectors; only the constants at the top of `main.py` (hosts, containers, hidden blocks, scope rules) and the setting names differ. The template also contains sitemap, listing and JSON discovery modes, which this connector does not use.

## What it does

On every poll the connector:

1. Fetches the feed (or each feed, if several are configured) and parses it as RSS 2.0 or Atom. Broken XML (bare `&`, HTML entities, control characters, bad UTF-8) is repaired before parsing. Links are canonicalized: https, no fragment, no `utm_*` parameters.
2. Drops out-of-scope items before any lookup: items published more than 30 days ago (`SECURE_WORLD_FOUNDATION_MAX_AGE_DAYS`).
3. Looks up which items are already imported (the two batched queries above) and drops them. If nothing is new, the poll ends here and writes nothing.
4. For an item with no usable date or title, loads the article page and reads them from it (meta tags, JSON-LD, `<time>`, `h1`), then re-applies the scope rules. At most 50 such page probes are made per poll.
5. Sends the article URL to the `pdf-renderer` service (`POST /render/url`). The service loads the live page, keeps `.section-publication-content` (fallbacks: `.container-sticky`), hides the share link, the topic tag list, alert stubs and Webflow's conditionally hidden blocks, defangs links and prints the feed title and a byline (the publisher and the date).
6. Writes the Report with the PDF attached. When a classifier is configured, the report type is asked for first (see the Report type row below). Then it waits `SECURE_WORLD_FOUNDATION_REQUEST_DELAY` seconds before the next item.
7. Closes the work record with a summary (created, skipped for good, failed and will retry), then sleeps `SECURE_WORLD_FOUNDATION_POLL_INTERVAL` seconds.

The feed lists the 100 most recently updated items. Its items have no title and no summary, and its date is the item's last-updated time in the site's CMS.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title, verbatim; the page title when the feed has none; the URL as a last resort |
| Published | The item's date in UTC: the feed date, else the date on the page |
| Description | The feed summary as plain text, with the WordPress 'The post ... appeared first on ...' line and 'read more' markers removed. When the feed has no summary, the page's meta description. At most 2,000 characters. |
| Author | Organization "Secure World Foundation" (created once at start) |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The canonical article URL, source name "Secure World Foundation" |
| File | `secure_world_foundation-rendered-<slug>.pdf`, where the slug is the last descriptive URL segment |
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
| Renderer down, busy, timed out, 5xx, or a non-PDF answer | Retried `SECURE_WORLD_FOUNDATION_RENDER_RETRIES` times with doubling backoff (starting at the request delay, at most 30 seconds). Then the poll stops; the remaining items are retried next poll and nothing is counted against them. |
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

Environment variables override `config.yml` (keys under `secure_world_foundation:`, same names in lower case without the prefix).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Secure World Foundation` | |
| `CONNECTOR_SCOPE` | `secure_world_foundation` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `SECURE_WORLD_FOUNDATION_FEED_URL` | `https://www.swfound.org/publications-and-reports/rss.xml` | Feed URL; several may be given, comma-separated |
| `SECURE_WORLD_FOUNDATION_POLL_INTERVAL` | `3600` | Seconds between polls |
| `SECURE_WORLD_FOUNDATION_REQUEST_DELAY` | `3` | Seconds after each new Report and each page probe; also the first renderer-retry wait |
| `SECURE_WORLD_FOUNDATION_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `SECURE_WORLD_FOUNDATION_MAX_AGE_DAYS` | `30` | Skip items older than this many days; 0 = no limit |
| `SECURE_WORLD_FOUNDATION_RENDER_RETRIES` | `3` | Render attempts per item while the renderer is unavailable |
| `SECURE_WORLD_FOUNDATION_PDF_RENDER_TIMEOUT` | `120` | Seconds per render, enforced by the renderer |
| `SECURE_WORLD_FOUNDATION_CONFIDENCE` | `50` | |
| `SECURE_WORLD_FOUNDATION_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `SECURE_WORLD_FOUNDATION_TLP` | `TLP:CLEAR` | |
| `SECURE_WORLD_FOUNDATION_AUTHOR_NAME` | `Secure World Foundation` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

A setting left empty falls back to its default.

## Deploying

1. Put the folder next to the shared `microservices/` folder. The compose file mounts it read-only at `/microservices`; the connector does not start without it. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose up -d --build`. Start with `SECURE_WORLD_FOUNDATION_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it to `0`.

## Expected volume

- **Each poll:** 100 feed items, of which only those dated in the last 30 days are considered.
- **First run:** items whose feed date falls in the last 30 days. Each needs a page probe for its title, at most 50 per poll; the rest wait for the next poll.
- **Load on the site:** one feed request per poll, plus one page request per new item (title and summary) and the renderer's page load.
- **Idle polls:** write nothing to OpenCTI, not even a work record.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Secure World Foundation.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "Secure World Foundation feed poll" work for each poll that found something new, completed. No work on a quiet poll is normal.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, the author and marking lines and the report-type source (classifier URL or standalone). After a poll with new items: `Feed returned N items, M new: X created, Y skipped permanently, Z failed (will retry)`.
   - *Problems:* repeated `Failed to fetch feed`, `Dedup lookup failed` or `pdf-renderer unavailable`.

### The data is right

4. **Fresh articles arrive.** Take the newest item on the site that is at least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the item's date, the author is "Secure World Foundation", the marking is TLP:CLEAR and the external reference is the article URL without tracking parameters.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, readable, with the title and byline on top and without the hidden page blocks.
   - A Report without a PDF means the renderer found no usable article; check the log for `No PDF for <url>`.
7. **Published date.** Compare a Report's published date with the date in the page header.
   - *Expect:* often the same day; a different date means the feed carried an update time (see Known limitations).
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next poll creates nothing for articles already imported. Searching one article title still returns exactly one Report.
10. **One reference per URL.** Search the article URL under Analyses > External references.
   - *Expect:* one reference, cited by one Report.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new Reports for days while the site publishes | Container stopped, feed URL changed, or the feed format changed (check the log) |
| Works closed in error every poll | pdf-renderer unreachable, or the site is blocking the renderer |
| Reports without a PDF | The article container selector no longer matches the page layout |
| The scroll-off warning on most polls | Poll interval too long for the feed size |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |
| Reports named after their URL | Page probe failed to find a title (layout change) |

## Known limitations

- No backfill: items older than 30 days at the first run are never imported.
- Only the feed is read. Items that never appear in it are missed, and items can drop off a short feed between polls during an outage.
- Skip and failure memory is held in memory. A restart forgets it, so items given up on are tried again.
- A Report created without a PDF is never re-rendered: dedup skips it from then on.
- The report type is asked for once, at write time. If the classifier is down, the Report keeps the default type for good.
- Written dates without a time zone are read as UTC.
- There is no dry-run mode.
- The feed date is the CMS last-updated time, not the publication date. The page header shows the real date, but the connector uses the feed date when it parses. So `published` can be wrong, and when the site republishes old items in bulk they look new and are imported with the republish date.
- Report pages render only their summary; the full report PDF is not fetched.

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
