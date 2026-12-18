# Bellingcat connector

Imports new articles from [Bellingcat](https://www.bellingcat.com), the Netherlands-based
investigative journalism and open-source investigation collective, into OpenCTI. Each article
becomes one Report with a PDF of the live article attached.

- Source: the site's public archive pages (category and tag listings), public, no account
  needed. The site's WordPress REST content routes are disabled, so there is no API to read.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** open-source investigations (the News category), Bellingcat's guides and tool
  write-ups on investigation methods (Resources), and the short "Open Source in Short" pieces.
  Subjects range over armed conflict, civilian harm, disinformation, extremism and state abuses.
- **Analyst use:** keeps a searchable, dated record of what Bellingcat published and when. This
  is useful for:
  - evidence-led background on an incident (geolocation, imagery and open-source sourcing);
  - method references for analysts doing their own open-source work;
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** articles change, and embedded media and links can disappear. The attached PDF
  is the article as it stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source reporting
  for reading, search and citation. Entity extraction, if wanted, is left to enrichment
  downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships of its own. The archive an
  article was listed in is not recorded.
- **Archives, not a feed.** The connector walks the configured archives page by page
  (`/<archive>/`, then `/<archive>/page/N/`). Article links are recognized by their dated
  permalink shape `/<segment>/YYYY/MM/DD/<slug>/`. The first segment is not fixed, so articles
  filed under any section are kept. A URL listed in more than one archive is read once.
- **The permalink date bounds the walk.** An archive stops at the first listing page that has no
  permalink inside the freshness window. A normal poll therefore reads only one or two pages per
  archive, and articles outside the window are never loaded.
- **Generous window edge.** The permalink date is compared against the window as the end of the
  following day, so a time-zone offset between the site and UTC never drops an article early.
  The exact check then uses the page's own timestamp.
- **Recent only.** The freshness gate (7 days) keeps the connector to new reporting. There is no
  archive backfill, so a first run or a restart never floods the platform.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI
  is skipped before any PDF is made. Reports written by earlier versions of this connector (with
  random ids) are recognized by their External Reference URL and also skipped.
- **Live page, rendered elsewhere.** The shared `pdf-renderer` service loads and prints the live
  article with the site's content selectors and removes related-post cards. This container runs
  no browser.
- **Polite.** Requests are spaced by `CONNECTOR_REQUEST_DELAY` seconds (pages, archives and
  written Reports).
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only what is
  specific to Bellingcat.

## What it does

On every poll the connector:

1. Walks each archive in `BELLINGCAT_ARCHIVES` (by default `/category/news/`,
   `/category/resources/` and `/tag/open-source-in-short/`). A walk stops at a 404 (end of
   pagination), a page with no article links, a page with no permalink inside the window, or
   after 50 pages.
2. Merges the article URLs. For each one whose permalink date is inside the window, it loads the
   article page once and reads:
   - `og:title` (a trailing "- bellingcat" is removed);
   - `og:description`;
   - `article:published_time`, with JSON-LD `datePublished` as a fallback;
   - the `author` meta tag, for the PDF byline;
   - the body text (`.singular__content__text__content`, then `.singular__content`, then
     `main`), for the classifier.
3. Skips the following:
   - articles whose page could not be loaded;
   - articles with no published timestamp or older than `CONNECTOR_MAX_AGE_DAYS`;
   - articles already in OpenCTI, by Report id or (for earlier versions) by External Reference
     URL.
4. For each remaining article, asks `pdf-renderer` to load and print the live page, writes the
   Report with the PDF attached and queues it for report-type classification. It then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
5. Closes the work item with a summary, then sleeps `CONNECTOR_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title (`og:title`, else `<title>`, without the site suffix); the URL slug when empty |
| Published | The page's `article:published_time` (or JSON-LD `datePublished`) |
| Description | The page's `og:description`, at most 2,000 characters |
| Author | Organization "Bellingcat" (never the article's writer) |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 60 |
| External reference | The article URL |
| File | `bellingcat-<slug>.pdf` |
| PDF byline | Publisher, date and, when the page has one, the `author` meta value |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| One archive unreachable, HTTP error or 404 on page 1 | That archive is skipped this poll; the others are still read. |
| A later archive page fails | The walk of that archive stops; the URLs already found are kept. |
| No archive readable | The poll is skipped; the next poll tries again. |
| Article page unreachable | The article is skipped this poll and retried on the next one while it is inside the window. |
| Lookup of an earlier-version Report fails | The article is skipped this poll (never duplicated) and retried next poll. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped; it is tried again on later polls while it is in the window. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts, and are retried (5 minutes after an error, 30 minutes after a classifier fallback, up to `CLASSIFY_RETRIES` fallbacks). |
| Account cannot update Reports | The classify worker is not started; jobs stay queued and an error is logged. |
| TLP marking not found at startup | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Bellingcat`, `bellingcat` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls (from `config.yml`; the kit default is 3600) |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between archive pages, article pages and written Reports |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and archive window (environment only; 0 or invalid means 7) |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service (environment only) |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `60` | From `config.yml`; the kit default is 50 |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Bellingcat` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts when it falls back |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `BELLINGCAT_BASE_URL` | `https://www.bellingcat.com` | Site root; the permalink matcher is built from its host |
| `BELLINGCAT_ARCHIVES` | `/category/news/,/category/resources/,/tag/open-source-in-short/` | Archive paths, comma-separated, each starting and ending with `/` |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. The compose file mounts `./state` at `/state` for the classify queue.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** one or two listing pages per archive (three archives by default), plus one page
  load for every article whose permalink is inside the window. Already-imported articles in the
  window are loaded again on every poll, because the metadata is read before the duplicate
  check.
- **New Reports:** only the articles published since the previous poll, usually a few per day.
- **First run:** only articles from the last 7 days.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Bellingcat.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "Bellingcat poll" work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup, "Archive ...: HTTP 200" for each archive; on each poll, "Fetched N
     items; N unique URLs from 3 archives, N article pages loaded" and a "Run complete" line.
   - *Problems:* "page 1 has no article links (listing template changed?)", "No archive
     readable" or renderer errors.

### The data is right

4. **Fresh articles arrive.** Open the newest article on bellingcat.com that is at least one poll
   interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches (without "- bellingcat"), the published date is the article's
     date, the author is "Bellingcat", the marking is TLP:CLEAR and the external reference is the
     article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text and images, without related-post cards or site navigation.
7. **Other sections.** Find a recent article listed in one of the archives but filed under a
   different first path segment.
   - *Expect:* it is imported too.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for articles already imported; it counts them as
     already present.
10. **Earlier versions.** For an article imported by an earlier version of this connector:
    - *Expect:* no second Report; the log counts it as skipped.
11. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works | Container stopped, or crashing at start (`microservices/` not mounted, TLP marking missing) |
| Works complete, but no new Reports while the site has new articles | Listing markup or permalink shape changed; or the page metadata lost `article:published_time` (articles become undated) |
| Many articles skipped as "article page unavailable" | The site is blocking or rate-limiting the client |
| Reports without a PDF, or renderer refusals | The article layout changed (`CONTENT_SELECTORS`), or the renderer cannot reach the site |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- Only the configured archives are walked. An article that appears in none of them is missed.
- Every article in the window is fetched again on every poll, even when it is already imported.
  With a 6-hour poll and a 7-day window this is a few dozen extra page loads per poll.
- The earlier-version check costs one extra lookup per new article.
- The connector depends on the site's server-rendered listing HTML and its Open Graph tags. A
  redesign that changes either stops collection until the code is updated.
- Bellingcat publishes under a Creative Commons license. Check its exact terms before sharing
  the attached PDFs outside the platform.

## Tests

```
python -m pytest -q test_main.py      # offline; no network, no OpenCTI
python main.py --dry-run              # reads the live archives, writes nothing
```

The tests cover:

- title clean-up, permalink dates and page metadata (Open Graph and JSON-LD fallback);
- body text extraction without related-post blocks;
- article link extraction for any first segment, on the configured host only;
- the archive walk stopping at a stale page, and URLs merged across archives;
- a fetch that fails only when no archive is readable;
- the article fields;
- one item end to end.
