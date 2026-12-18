# The Hacker News connector

Imports articles from [The Hacker News](https://thehackernews.com), a cybersecurity news site, into OpenCTI. Each article becomes one Report with a PDF of the live article page attached.

- Source: the site's official FeedBurner feed (`https://feeds.feedburner.com/TheHackersNews`), public, no account needed. The site has no feed of its own; the FeedBurner items link straight to thehackernews.com.
- Connector type: `EXTERNAL_IMPORT`. Runs every 30 minutes by default.
- Output: Report containers only (no entities, observables or relationships).
- Standalone: one `main.py`, not built on the shared connector kit. It uses two shared helpers from `microservices/`: the PDF renderer client (required) and the report-type classifier client (optional).

## Expected utility

- **Coverage:** daily cybersecurity news: breaches, vulnerabilities and patches, malware and threat actor activity, and vendor research write-ups.
- **Analyst use:** keeps a searchable, dated record of what the source published and when. This is useful for:
  - awareness of what the security press is reporting today;
  - timelines ("when was this first reported?");
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** pages change or disappear. The attached PDF is the page as it stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is news reporting for reading, search and citation.

## Design philosophy

- **One item, one Report.** The Report is a container for the source document. It does not interpret the item or add labels, entities or relationships of its own. Source categories are not collection requirements, so they are never written as labels.
- **Render the live page.** The PDF is made from the live page by the shared `pdf-renderer` service, using site-specific content selectors and a list of page chrome to hide. This gives the article as a reader saw it, not a feed excerpt.
- **The graph is the memory.** There is no state file. An item counts as imported when an External Reference with its URL exists and some Report cites it. This also stops duplicates when another connector already imported the same URL, and a reference left behind by a failed create does not block a retry. New Reports also get a deterministic id from the URL.
- **Cheap on the platform.** Dedup is at most two batched exact-match queries per poll. A work record is opened only when a poll has new items, so idle polls write nothing. Each new item is one create call with the PDF attached inline (`update=False`). Full text lives only in the PDF, never in the indexed Report.
- **Never stamp ingestion time.** An item without a usable publication date is skipped, not dated with the time of import.
- **Separate renderer trouble from item trouble.** A renderer outage stops the poll and is never counted against an item. A site failure is retried on later polls, up to a limit. A page with no usable article still gets its Report, without a PDF.
- **Only follow links to the source.** Feed links must be https (http is upgraded) on the allowed host (`thehackernews.com`), so a malformed item cannot make the renderer fetch an arbitrary URL. `utm_*` tracking parameters and fragments are removed from the URL.
- **Recent only, through the feed.** There is no age limit by default because the feed itself holds only recent items. There is no archive backfill.

## What it does

On every poll the connector:

1. Fetches the feed (about 50 items covering about 6 days when the connector was built). Malformed feed XML (bare ampersands, HTML entities, control characters, invalid UTF-8) is repaired before parsing.
2. Applies the scope rules, cheapest first:
   - Items already in OpenCTI (by External Reference URL) are skipped.
   - Items given up earlier in the life of the process (no date, or too many failed polls) are skipped.
3. For an item with no date or title, loads the article page once and reads them from the page metadata (at most 50 such page loads per poll).
4. Sends the article URL to the shared `pdf-renderer` (`/render/url`), with the content selectors `div.main-box` and the hidden elements (the right sidebar, share bars, the tag list and the latest-stories widgets). The PDF byline carries the publisher and the date and the feed author.
5. When a classifier is configured, asks it for the report type, sending the text of the article page (one plain page request).
6. Creates the Report with the PDF attached, then waits `THE_HACKER_NEWS_REQUEST_DELAY` seconds (3 by default) before the next item.
7. Closes the work record with the counts and sleeps `THE_HACKER_NEWS_POLL_INTERVAL` seconds (1800 by default).

The headline sits above the article body, so the content container is the whole main box with the sidebar hidden.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The item title from the feed (the URL when there is none) |
| Published | The item's own publication date (UTC) |
| Description | Plain text from the feed summary; the page's meta description when that is empty. At most 2,000 characters. |
| Author | Organization "The Hacker News" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `the_hacker_news-rendered-<slug>.pdf` (none when the page had no usable article or the PDF was over 25 MB) |
| Report type | `open-source-reporting`, or the type returned by the classifier service when `CRUCIBLE_COLLECTOR_URL` is set. The classifier is called once, at create time. |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable or unparseable | The poll is skipped; the next poll tries again. With several feed URLs, one failing feed does not stop the others. |
| Dedup lookup fails | The whole poll is skipped, so nothing can be duplicated. If only the second (citing Report) query fails, every matching reference counts as imported. |
| PDF renderer down, busy, timing out or answering 5xx | Retried `THE_HACKER_NEWS_RENDER_RETRIES` times (3) with doubling backoff. If it persists, the poll stops; remaining items wait for the next poll. Never counted against the item. |
| Site failure (navigation failed, HTTP 408/425/429/5xx from the site, bot challenge) | Transient: nothing is written, the item is retried on later polls, and given up after 5 failed polls. |
| Renderer finds no usable article (HTTP 403/422) | The Report is created without a PDF and a warning is logged. |
| Rendered PDF over 25 MB | The Report is created without a PDF and a warning is logged. |
| No usable publication date | The item is skipped for the life of the process, never stamped with the import time. |
| Classifier unreachable or timing out | The Report gets `open-source-reporting` and a warning is logged. |
| No item in the poll was already imported | A warning says posts may have scrolled off the feed between polls and suggests a shorter poll interval. |
| TLP marking not found at start | The connector refuses to start. |

Skip and retry bookkeeping is kept in memory only. A restart forgets which items were given up, so they are tried again while still in the feed.

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `The Hacker News`, `the_hacker_news` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `THE_HACKER_NEWS_FEED_URL` | see `config.yml` | Source URL; several may be given, comma-separated |
| `THE_HACKER_NEWS_POLL_INTERVAL` | `1800` | Seconds between polls |
| `THE_HACKER_NEWS_REQUEST_DELAY` | `3` | Seconds between items; also the start of the render backoff (capped at 30) |
| `THE_HACKER_NEWS_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `THE_HACKER_NEWS_MAX_AGE_DAYS` | `0` | Skip items older than this; 0 = no limit |
| `THE_HACKER_NEWS_RENDER_RETRIES` | `3` | Render attempts while the renderer is unavailable |
| `THE_HACKER_NEWS_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `THE_HACKER_NEWS_CONFIDENCE` | `50` | |
| `THE_HACKER_NEWS_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `THE_HACKER_NEWS_TLP` | `TLP:CLEAR` | |
| `THE_HACKER_NEWS_AUTHOR_NAME` | `The Hacker News` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The compose file mounts it read-only at `/microservices`; the connector does not start without it. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Start with `THE_HACKER_NEWS_MAX_REPORTS=3`, check the Reports and PDFs (see Analyst checks), then set it to `0`.

## Expected volume

- **Each poll:** at most the feed's ~50 items. The site publishes several articles a day, so a typical poll writes a few Reports.
- **First run:** every item in the feed (no age limit), about 6 days of articles.
- **Load on the site:** one feed request per poll, one render per new item, and a plain page request only when needed (no summary, no date or title, or the classifier needs page text).

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > The Hacker News.
   - *Expect:* active, with "last seen" recent.
2. **Runs complete.** Open the connector's works.
   - *Expect:* a work only for polls that found new items (idle polls open none), completed without errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Feed returned N items, M new: ..." for polls with new items, and "Created Report for ..." lines.
   - *Problems:* repeated "Failed to fetch feed", "pdf-renderer unavailable" or "Transient failure" lines.

### The data is right

4. **Fresh items arrive.** Open the newest article on thehackernews.com that is at least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the item's date, the author is "The Hacker News", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article, readable, without the right sidebar, share bars, the tag list and the latest-stories widgets.
   - A Report with no file means the renderer found no usable article; the log says why.
7. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next poll writes no Reports for items already imported; one title still returns exactly one Report.
9. **Same URL from another connector.** If another connector imported the same article URL first:
   - *Expect:* this connector writes no second Report for it.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No works for a long time while the source has new items | Container stopped, or crashing at start (missing `microservices/` mount, missing marking) |
| "Failed to parse feed" every poll | The source changed its feed or API format |
| Reports without a PDF | The page layout changed (content selectors no longer match), or the page was blocked |
| "posts may have scrolled off the feed" warnings | Poll interval too long for the feed size, or the connector was down |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |

## Known limitations

- No archive backfill. Items that leave the feed while the connector is down are never imported.
- Given-up items and failure counts are in memory only, so a restart retries them.
- If the site changes its layout, the content selectors stop matching and PDFs come out empty or missing until the selectors are updated in `main.py`.
- There is no dry-run mode.
- The classifier is called synchronously at create time; a slow classifier slows the poll (up to `CRUCIBLE_CLASSIFY_TIMEOUT` per item).
- There is no age limit by default (`THE_HACKER_NEWS_MAX_AGE_DAYS=0`). The first run imports the whole feed.
- Sponsored and partner posts in the feed are not filtered.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

The tests run against a saved copy of the real feed (`tests/feed_sample.xml`) and fakes for OpenCTI and the renderer. They cover:

- feed formats: RSS, Atom, several feeds merged, one or all feeds failing;
- the scope rules: tracking parameters, feed XML repair, category rules, URL and title exclusions, the age limit, and that out-of-scope items never reach dedup;
- this site's own settings and titles, against the saved sample;
- the per-site switches (file name from an id, feed author on the byline, no-content as transient);
- the helpers: report ids, dates in many written forms, text cleaning, canonical links, file names;
- page metadata: dates and titles read from the page, and the per-poll cap on page loads;
- the other discovery modes (sitemap, listing, JSON) and redirect links;
- dedup by External Reference URL, including an orphan reference and a reference cited by another connector;
- rendering: the selectors and byline sent, retries, no-content and non-PDF answers;
- the description sources;
- one item end to end: one create call with the PDF inline, undated items skipped, renderer down, site failure, no PDF, oversized PDF;
- startup: marking and author resolution, a missing marking is fatal;
- the classifier text choice, and that article text is never stored on the Report;
- the poll loop: idle polls, the cap, giving up after 5 failed polls, a renderer outage, the scroll-off warning, a moving feed over several polls.
