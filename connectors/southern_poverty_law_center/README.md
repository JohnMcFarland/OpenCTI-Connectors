# Southern Poverty Law Center connector

Imports new articles from the [Southern Poverty Law Center](https://www.splcenter.org) (SPLC),
a US civil rights organization that tracks hate and extremist groups, into OpenCTI. Each
article becomes one Report with a PDF of the article attached.

- Source: the site's Yoast SEO sitemaps (`/sitemap_index.xml`) and the article pages, public,
  no account needed. The site's REST API returns nothing and its RSS feed answers 403, so the
  sitemaps are the only usable index.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** these SPLC post types: Hatewatch, stories, reports, press releases, extremist
  profiles, case docket entries, Hopewatch, guides and policies. English pages only.
- **Analyst use:** keeps a searchable, dated record of SPLC reporting on extremist groups,
  movements and individuals. This is useful for:
  - background on domestic extremist groups and their activity;
  - timelines ("when was this group first reported on?");
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** pages change or are taken down. The attached PDF is the page as it stood
  when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured data on groups or people. It is
  open-source reporting for reading, search and citation. SPLC is an advocacy organization;
  its designations are its own assessments.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships of its own.
- **Use the sitemaps because nothing else works.** The REST API is empty and the feed is
  refused. The Yoast sitemap index lists one sub-sitemap per post type with a `<lastmod>`, which
  is enough to find new pages.
- **Read only the window.** A sub-sitemap is read only when its `<lastmod>` in the index is
  inside the freshness window, and inside it only URLs whose own `<lastmod>` is inside the
  window are kept. An article is never published after its last change, so nothing that could
  pass the freshness gate is missed. No cursor is kept; the Report id check makes re-reading
  the window safe.
- **Bounded crawl.** At most 300 article pages are loaded per poll, newest `<lastmod>` first,
  so a site-wide bulk edit (which moves thousands of `<lastmod>` values at once) cannot turn one
  poll into a multi-day crawl.
- **Polite.** Requests are `CONNECTOR_REQUEST_DELAY` seconds apart, 10 by default, because the
  site's robots.txt asks for 10.
- **English article pages only.** Only `/resources/<type>/<slug>/` and `/presscenter/<slug>/`
  are kept. Language variants (`/es/`, `/zh/` and so on) and listing pages with no slug are
  dropped.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI
  is skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only what is specific to SPLC.

## What it does

On every poll the connector:

1. Fetches the sitemap index and keeps the sub-sitemaps of the allowed post types whose
   `<lastmod>` is inside the window (default 7 days). A missing `<lastmod>` counts as inside.
2. Reads each of those sub-sitemaps and keeps the English article URLs whose own `<lastmod>`
   is inside the window. A URL listed twice is kept once. A failed sub-sitemap is logged and
   skipped.
3. Sorts the URLs newest first and loads at most 300 article pages with one plain HTTP request
   each. From each page it reads:
   - the metadata: Yoast JSON-LD `WebPage` first, then Open Graph, then the `<title>`;
   - the author, from the page header when shown;
   - the body: the `.entry-content` container (fallbacks `.wp-block-post-content`,
     `article .content`, `article`), with navigation, related-content, newsletter and alert
     blocks, scripts and iframes removed.
4. Skips the following:
   - pages that failed to load (retried on the next poll while inside the window);
   - pages with no body container;
   - items with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - items already in OpenCTI.
5. For each remaining article, sends the cleaned HTML to the shared `pdf-renderer` service for
   a PDF, with the page author in the byline. If the body has under 200 characters of text,
   the PDF is made from the description with the note "Article body not available from
   source."
6. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds before
   the next item.
7. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours by default.

At startup it probes the sitemap index once and logs how many sub-sitemaps it found (non-fatal).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title (the URL when there is none) |
| Published | JSON-LD `datePublished`, else `article:published_time`, else `article:modified_time`, else the sitemap `<lastmod>`. UTC. A year before 2000 counts as no date. |
| Description | `[<post type>] <page description>`, for example `[Hatewatch] ...`. At most 2,000 characters. |
| Author | Organization "Southern Poverty Law Center" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `splc-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Sitemap index unreachable or unparseable | The poll is skipped; the next poll tries again. |
| A sub-sitemap fails | It is logged and skipped for this poll; the others are still read. |
| An article page fails to load | That article is skipped this poll and retried on the next while inside the window. |
| More than 300 URLs in the window | The newest 300 are loaded; a warning is logged. The rest wait for later polls while inside the window. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts, and are retried (5 minutes after an error, 30 after a classifier fallback, up to `CLASSIFY_RETRIES`). |
| Account cannot update Reports | The classify worker is not started; jobs stay queued and an error is logged. |
| TLP marking not found at start | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector. Defaults below are those in this connector's `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Southern Poverty Law Center`, `southern_poverty_law_center` | |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `10` | Seconds between requests and between items (robots.txt asks for 10) |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and sitemap window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Southern Poverty Law Center` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts when it falls back |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `SPLC_BASE_URL` | `https://www.splcenter.org` | Site root; the index is `<base>/sitemap_index.xml` |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices` and mounts `./state` for the classify
   queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** one index request, one request per sub-sitemap in the window, and one page
  request per article URL in the window (at most 300), each 10 seconds apart. A poll with 300
  pages therefore takes close to an hour before anything is written.
- **Writes:** only articles not yet in OpenCTI, so after the first run a daily poll writes
  roughly one day of new pages.
- **First run:** pages changed in the last 7 days and published (by their page date) in the
  last 7 days.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Southern Poverty Law Center.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "Southern Poverty Law Center poll" work per poll interval, completed
     with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, "Sitemap index reachable: N sub-sitemaps"; per poll, "Fetched N items;
     X/Y sub-sitemaps in window read, Z article pages loaded" and a "Run complete" line.
   - *Problems:* "Failed to fetch sitemap index", many "article page unavailable" skips, the
     MAX_PAGE_LOADS warning on every poll.

### The data is right

4. **Fresh articles arrive.** Open the newest Hatewatch post on splcenter.org that is at least
   one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the page's date, the description
     starts with the post type in brackets, the author is "Southern Poverty Law Center", the
     marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, with the page author in the byline, without navigation,
     newsletter or related-content blocks.
7. **Language variants skipped.** Find a Spanish (`/es/`) page from the last week.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within minutes of import.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for articles already imported ("already
     present" in the run message).
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a day | Container stopped or crashing at start (missing `microservices/` mount, missing marking) |
| "Failed to fetch sitemap index" every poll | The site moved or blocked the sitemap, or refuses the client |
| Many "no article content container" skips | The page layout changed (content selectors no longer match) |
| Summary-only PDFs | The body container is found but holds under 200 characters |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: pages older than the window at first run are never imported.
- Every page in the window is loaded on every poll, even when it is already in OpenCTI,
  because the dedup check runs after the page load.
- When a page has no `datePublished` or `article:published_time`, the modified time or the
  sitemap `<lastmod>` is used as the published date. An old page edited this week can then be
  imported with the edit date.
- The post type list is fixed in the code (`ALLOWED_POST_TYPES`). A new SPLC post type is not
  read until it is added.
- Only English pages are imported.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the sitemaps and pages, writes nothing
```

The tests cover:

- post type and article URL rules;
- the date and description rules;
- sitemap index and sub-sitemap parsing;
- article page parsing (metadata, author, cleaned body);
- fetching only the window;
- a failed index skipping the poll;
- stale pages and pages without a body being skipped;
- one item end to end through the kit.

The end-to-end test imports a `FakeHelper` from `microservices/test_report_connector.py`,
which is not in the published `microservices/` folder, so that one test fails until the kit's
test module is published.
