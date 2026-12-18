# Institute for the Study of War connector

Imports new research from the [Institute for the Study of War](https://understandingwar.org)
(ISW), a US research organization that publishes daily campaign assessments, into OpenCTI. Each
article becomes one Report with a PDF of the live article page attached.

- Source: the ISW XML sitemaps (`https://understandingwar.org/sitemap_index.xml`), public, no
  account needed. The site has no working RSS feed.
- Connector type: `EXTERNAL_IMPORT`. Polls every 30 minutes by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- A standalone connector, not built on the shared connector kit. It uses the shared
  `microservices/` package for the PDF renderer client and the report-type classifier client.

## Expected utility

- **Coverage:** the daily Russian Offensive Campaign Assessment, the Iran Update, China-Taiwan
  and Korean Peninsula updates, Russian occupation updates and stand-alone reports. About 3 to
  5 posts a day.
- **Analyst use:** keeps a searchable, dated record of what the source published and when. This
  is useful for:
  - a dated, day-by-day record of the Russia-Ukraine war and Middle East conflicts;
  - timelines of front-line changes, strikes and political moves;
  - context for state-actor activity, including information operations;
  - sourcing finished products with a citable URL and a preserved copy of the text (the pages
    end with numbered source notes).
- **Why a PDF:** pages change, move or disappear. The attached PDF is the page as it stood when
  imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source reporting
  for reading, search and citation. Entity extraction, if wanted, is left to enrichment
  downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships. Feed categories are not
  collection requirements, so they are never turned into labels.
- **Sitemaps, because there is no feed.** Every RSS and Atom URL on the site redirects to the
  home page, so discovery reads the post sitemaps: the newest two `post-sitemap*.xml` files
  from the sitemap index.
- **Title and date from the article page.** Sitemaps carry only URLs and a last-modified date.
  The connector loads each new article page once to read its title and publication date from
  the page metadata, and reuses that page for the description.
- **Hub pages out.** The `...-present/` pages repeat every daily update in one page of tens of
  thousands of words, so they are dropped by URL.
- **New posts only.** There is no archive backfill, and items older than 30 days are skipped,
  so a first run or a restart never floods the platform.
- **Deduplication in the graph, not in a state file.** An article counts as imported when an
  External Reference with its URL exists and a Report cites it. This needs no volume, survives
  restarts, never duplicates an article that another connector already imported under the same
  URL, and still retries an article whose reference was left behind by a failed write. The
  Report id is also derived from the URL.
- **Light on Elasticsearch.** Deduplication takes at most two batched exact-match queries per
  poll. A work item is opened only when there is something new, so idle polls write nothing.
  Each article is one create call with the PDF attached inline. The description is capped; the
  full text lives only in the PDF.
- **An outage is not the article's fault.** If the PDF renderer is down, the poll stops and
  every article is retried later without counting against it. If the site fails for one
  article, it is retried on later polls (up to 5). A page with no usable article still gets a
  Report, without a PDF, so it is not lost.
- **Never invent a date.** An item without a usable publication date is skipped, never stamped
  with the import time.
- **Safe links only.** Only links on `understandingwar.org` are accepted (http is upgraded to
  https), so a malformed or hijacked item cannot make the renderer fetch an arbitrary URL.
- **Polite.** It waits `ISW_REQUEST_DELAY` seconds (3 by default) after each article written
  and after each page loaded only to learn a date or title.

## What it does

On every poll the connector:

1. Fetches the sitemap index and the newest two `post-sitemap*.xml` files, keeps the research
   URLs on `understandingwar.org` and sorts them newest first by last-modified date (at most
   200).
2. Drops out-of-scope items before any lookup:
   - hub pages whose URL ends in `-present/` (they collect every daily update in one very long
     page);
   - anything outside `https://understandingwar.org/research/`;
   - items published more than 30 days ago (`ISW_MAX_AGE_DAYS`);
3. Asks OpenCTI, in two batched queries, which of the remaining links are already imported, and
   keeps only the new ones. If this lookup fails, the whole poll is skipped and nothing is
   written.
4. For each new item, loads the article page once (a plain request) and reads its title and
   date from the page metadata (publication meta tags, JSON-LD, the first `<time>` element).
   The scope rules are applied again with that date. At most 50 such page loads per poll; the
   rest wait for the next poll.
5. Sends each new article URL to the shared `pdf-renderer` service (`POST /render/url`). The
   renderer loads the live page, keeps the article container (`#printable-area`, then `article
   .dynamic-entry-content`, then `main#main article`), strips site chrome and adds a byline.
   The byline names the publisher and the date.
6. Creates the Report with the PDF attached in the same call, then waits `ISW_REQUEST_DELAY`
   seconds.
7. Closes the work item with the counts, then sleeps `ISW_POLL_INTERVAL` seconds (1800, that is
   30 minutes).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The article page's title; the URL when there is none |
| Published | The article's publication date (UTC) |
| Description | The article page's meta description, as plain text. At most 2,000 characters. |
| Author | Organization "Institute for the Study of War", created once at startup |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | Source "Institute for the Study of War", the article URL, "Source article on Institute for the Study of War" |
| File | `isw-rendered-<slug>.pdf`, where the slug is the last part of the URL. Not attached when over 25 MB. |
| Report type | `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), it is called once when the Report is created, with the title, summary and the article page's text (from the page already loaded for the date); its answer becomes the type. The text is sent only to the classifier, never stored on the Report. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Sitemap unreachable, HTTP error or unparseable | The poll is skipped; the next poll tries again. With several URLs, one failing does not stop the others. |
| Deduplication lookup fails | The whole poll is skipped, so nothing can be duplicated. |
| PDF renderer down, busy, timing out or 5xx | Retried `ISW_RENDER_RETRIES` times with growing waits; then the poll stops and the remaining articles wait for the next poll. Not counted against the articles. |
| The site fails for one article (navigation error, HTTP 429/5xx, bot challenge) | Nothing is written; the article is retried on later polls while it is still in the source, up to 5 polls, then given up. |
| Renderer finds no usable article, or the PDF is over 25 MB | The Report is created without a PDF and a warning is logged. |
| Article page fails while looking for a date or title | Counted as a failure for that article and retried next poll (same 5-poll limit). |
| No usable publication date | The article is skipped for the life of the process. |
| Classifier down or timing out | The Report keeps `open-source-reporting`; a warning is logged. |
| TLP marking not found at startup | The connector refuses to start (exits after 10 seconds; Docker restarts it). |
| Report type not registered in the vocabulary | A warning only; add it under Settings > Taxonomies if missing. |
| Any other error in a poll | Logged; the next poll runs as normal. |

## Settings

Environment variables override `config.yml`. The `ISW_` values in `config.yml` are the
effective defaults.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Institute for the Study of War` |  |
| `CONNECTOR_SCOPE` | `isw` |  |
| `CONNECTOR_LOG_LEVEL` | `info` |  |
| `ISW_FEED_URL` | `https://understandingwar.org/sitemap_index.xml` | Sitemap index URL; several may be given, comma-separated |
| `ISW_POLL_INTERVAL` | `1800` | Seconds between polls |
| `ISW_REQUEST_DELAY` | `3` | Seconds after each article and each page probe; also the first retry wait for the renderer (capped at 30) |
| `ISW_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `ISW_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `ISW_RENDER_RETRIES` | `3` | Renderer attempts per article |
| `ISW_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `ISW_CONFIDENCE` | `50` |  |
| `ISW_REPORT_TYPE` | `open-source-reporting` | Type used when no classifier answers |
| `ISW_TLP` | `TLP:CLEAR` | Must exist on the platform |
| `ISW_AUTHOR_NAME` | `Institute for the Study of War` | Author Organization name |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder. The compose file mounts it
   read-only at `/microservices`; it is required, because it holds the PDF renderer client. The
   `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start it: `docker compose -f isw/docker-compose.yml up -d --build`.
4. Start with `ISW_MAX_REPORTS=3`, check the Reports and PDFs (see Analyst checks), then set it
   to `0`.
5. The image has no browser (the renderer does the rendering), so it is small. The compose file
   sets no memory limit.

## Expected volume

- **Each poll:** about 3 to 5 posts a day (per the source notes in the code). Each sitemap read
  is capped at the 200 newest URLs, and at most 50 article pages are loaded per poll just to
  learn a title or date. The rest wait for the next poll.
- **First run:** every research post whose sitemap last-modified date is in the last 30 days,
  at most 50 page loads per poll, so a first run spreads over a few polls.
- **Load on the site:** three sitemap requests per poll (index and two sitemaps), plus one page
  load per new article for the renderer, plus one page load per new article for its date.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Institute for the Study of War.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Works.** Open the connector's works. A work named "Institute for the Study of War feed
   poll" is opened only when a poll finds something new.
   - *Expect:* completed works with 0 errors. Long gaps between works are normal for a quiet
     source.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup, the resolved author and marking and the report-type source; after
     each poll with new items, a line "Feed returned N items, M new: X created, ...".
   - *Problems:* repeated "Failed to fetch", "Dedup lookup failed" or "pdf-renderer
     unavailable".

### The data is right

4. **Fresh articles arrive.** Open the newest item on the site that is at least one poll
   interval old and in scope. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "Institute for the Study of War", the marking is TLP:CLEAR and the external reference is
     the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, readable, without navigation, share bars or related-story
     blocks.
   - A Report without a PDF means the renderer found no usable article (see the log).
7. **Scope.** Find an item the rules above drop.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Restart.** Restart the container.
   - *Expect:* the next poll writes no Report for articles already imported; searching one
     title still returns exactly one Report.
10. **Same URL, one Report.** If another connector (for example a feed aggregator) imported the
    same article URL, search that URL under External references.
   - *Expect:* one Report citing it, not two.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No works for days while the site has new articles | Container stopped or crashing at start (marking missing), or every item is filtered out (check the log) |
| Log warns that none of the items were already imported | Items may have scrolled off the source between polls: lower `ISW_POLL_INTERVAL` |
| Reports without a PDF | The site layout changed and the content selectors no longer match |
| Works in error, "pdf-renderer unavailable" | The renderer is down or not on the same network |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable, or the `microservices/` folder is not mounted |

## Known limitations

- The age filter first uses the sitemap's last-modified date. An old post that was edited
  recently passes that filter, costs one page load, and is then skipped by its real publication
  date. That skip is kept in memory only, so it repeats after each restart.
- Sitemap items have no author field, so the PDF byline never names the author, even though the
  byline author switch is on.
- Only the newest two post sitemaps are read. If the site splits its posts differently,
  `DISCOVERY_CONFIG` in `main.py` needs updating.
- Skips and failure counts are kept in memory only. After a restart, items skipped for having
  no date are looked at again, and the 5-poll failure count starts over.
- No archive backfill: items older than 30 days at first run are never imported.
- The classifier is called while the Report is created, so a slow classifier slows the poll (up
  to `CRUCIBLE_CLASSIFY_TIMEOUT` seconds per article).
- There is no dry-run mode. Use `ISW_MAX_REPORTS=3` for a bounded first run.

## Tests

```
cd isw
python -m pytest -q test_main.py      # offline; needs ../microservices next to the folder
```

The tests use a fake OpenCTI and a fake renderer, and a saved sample of the site's source
(`tests/feed_sample.xml`). They cover:

- RSS and Atom parsing, several feeds merged, and one failed feed not stopping the others;
- XML repair (bare ampersands, HTML entities, control characters, bad UTF-8);
- the scope rules, checked against real titles and URLs from this site, and the age limit;
- link clean-up (allowed hosts, https, `utm_` parameters, fragments) and file slugs;
- date parsing (RFC 822, ISO 8601, written and relative dates) and title and date discovery
  from the article page;
- sitemap, listing and JSON discovery and redirect resolution;
- deduplication by External Reference URL, including orphaned references and a failed lookup;
- the renderer call, its retries, and the split between renderer, site and content failures;
- the description, and the single create call with the PDF inline;
- startup (a missing marking is fatal, a vocabulary failure is not);
- classification (feed text first, page text, summary fallback, no classifier);
- the poll loop: idle polls, the report cap, the 5-poll failure limit, renderer outages and the
  scroll-off warning.
