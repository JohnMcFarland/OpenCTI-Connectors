# Telecoms.com connector

Imports new articles from [Telecoms.com](https://www.telecoms.com), a telecoms industry news
and analysis site, into OpenCTI. Each article becomes one Report with a PDF of the live article
page attached.

- Source: the Telecoms.com RSS feed (`https://www.telecoms.com/rss.xml`), public, no account
  needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every 30 minutes by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- A standalone connector, not built on the shared connector kit. It uses the shared
  `microservices/` package for the PDF renderer client and the report-type classifier client.

## Expected utility

- **Coverage:** telecom operators and their results, networks, 5G and 6G, fiber, satellite,
  telecom security (for example SIM-farm takedowns) and AI in telecoms. News, guest commentary
  and unsigned features are all kept.
- **Analyst use:** keeps a searchable, dated record of what the source published and when. This
  is useful for:
  - background on operators, vendors and network programs;
  - timelines ("when was this first reported?");
  - context for telecom-sector threats, outages and regulation;
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** pages change, move or disappear. The attached PDF is the page as it stood when
  imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source reporting
  for reading, search and citation. Entity extraction, if wanted, is left to enrichment
  downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships. Feed categories are not
  collection requirements, so they are never turned into labels.
- **Summary feed, rendered page.** The feed carries only a summary, so the PDF is made from the
  live article page by the shared renderer. The connector itself never needs a browser.
- **Podcasts out.** Podcast episodes are a few lines of show notes, so they are dropped by
  title before any lookup.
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
- **Safe links only.** Only links on `www.telecoms.com` are accepted (http is upgraded to
  https), so a malformed or hijacked item cannot make the renderer fetch an arbitrary URL.
- **Polite.** It waits `TELECOMS_COM_REQUEST_DELAY` seconds (3 by default) after each article
  written and after each page loaded only to learn a date or title.

## What it does

On every poll the connector:

1. Fetches the feed (RSS 2.0 or Atom; several URLs may be given, comma-separated). Bad XML such
   as a bare `&`, an HTML entity or a control character is repaired and parsed again. Links not
   on `www.telecoms.com` are dropped, and `utm_` tracking parameters are removed.
2. Drops out-of-scope items before any lookup:
   - titles starting with "The Telecoms.com Podcast" (show notes, not articles);
   - items published more than 30 days ago (`TELECOMS_COM_MAX_AGE_DAYS`);
3. Asks OpenCTI, in two batched queries, which of the remaining links are already imported, and
   keeps only the new ones. If this lookup fails, the whole poll is skipped and nothing is
   written.
4. For a new item with no date or title (rare in this feed), loads the article page once and
   reads them from its metadata (publication meta tags, JSON-LD, the first `<time>` element).
   At most 50 such page loads per poll.
5. Sends each new article URL to the shared `pdf-renderer` service (`POST /render/url`). The
   renderer loads the live page, keeps the article container (`.ArticleBase`, then
   `.ArticleBase-BodyContent`, then `main`), strips site chrome and adds a byline. The byline
   names the publisher, the date and, when the feed gives one, the author.
6. Creates the Report with the PDF attached in the same call, then waits
   `TELECOMS_COM_REQUEST_DELAY` seconds.
7. Closes the work item with the counts, then sleeps `TELECOMS_COM_POLL_INTERVAL` seconds
   (1800, that is 30 minutes).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title; the URL when there is none |
| Published | The article's publication date (UTC) |
| Description | The feed summary as plain text (a WordPress "The post ... appeared first on ..." line is removed). When the feed has none, the page's meta description. At most 2,000 characters. |
| Author | Organization "Telecoms.com", created once at startup |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | Source "Telecoms.com", the article URL, "Source article on Telecoms.com" |
| File | `telecoms_com-rendered-<slug>.pdf`, where the slug is the last part of the URL. Not attached when over 25 MB. |
| Report type | `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), it is called once when the Report is created, with the title, summary and the article page's text, from one plain request made only when a classifier is set, else the summary; its answer becomes the type. The text is sent only to the classifier, never stored on the Report. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable, HTTP error or unparseable | The poll is skipped; the next poll tries again. With several URLs, one failing does not stop the others. |
| Deduplication lookup fails | The whole poll is skipped, so nothing can be duplicated. |
| PDF renderer down, busy, timing out or 5xx | Retried `TELECOMS_COM_RENDER_RETRIES` times with growing waits; then the poll stops and the remaining articles wait for the next poll. Not counted against the articles. |
| The site fails for one article (navigation error, HTTP 429/5xx, bot challenge) | Nothing is written; the article is retried on later polls while it is still in the source, up to 5 polls, then given up. |
| Renderer finds no usable article, or the PDF is over 25 MB | The Report is created without a PDF and a warning is logged. |
| Article page fails while looking for a date or title | Counted as a failure for that article and retried next poll (same 5-poll limit). |
| No usable publication date | The article is skipped for the life of the process. |
| Classifier down or timing out | The Report keeps `open-source-reporting`; a warning is logged. |
| TLP marking not found at startup | The connector refuses to start (exits after 10 seconds; Docker restarts it). |
| Report type not registered in the vocabulary | A warning only; add it under Settings > Taxonomies if missing. |
| Any other error in a poll | Logged; the next poll runs as normal. |

## Settings

Environment variables override `config.yml`. The `TELECOMS_COM_` values in `config.yml` are the
effective defaults.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Telecoms.com` |  |
| `CONNECTOR_SCOPE` | `telecoms_com` |  |
| `CONNECTOR_LOG_LEVEL` | `info` |  |
| `TELECOMS_COM_FEED_URL` | `https://www.telecoms.com/rss.xml` | Source URL; several may be given, comma-separated |
| `TELECOMS_COM_POLL_INTERVAL` | `1800` | Seconds between polls |
| `TELECOMS_COM_REQUEST_DELAY` | `3` | Seconds after each article and each page probe; also the first retry wait for the renderer (capped at 30) |
| `TELECOMS_COM_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `TELECOMS_COM_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `TELECOMS_COM_RENDER_RETRIES` | `3` | Renderer attempts per article |
| `TELECOMS_COM_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `TELECOMS_COM_CONFIDENCE` | `50` |  |
| `TELECOMS_COM_REPORT_TYPE` | `open-source-reporting` | Type used when no classifier answers |
| `TELECOMS_COM_TLP` | `TLP:CLEAR` | Must exist on the platform |
| `TELECOMS_COM_AUTHOR_NAME` | `Telecoms.com` | Author Organization name |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder. The compose file mounts it
   read-only at `/microservices`; it is required, because it holds the PDF renderer client. The
   `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start it: `docker compose -f telecoms_com/docker-compose.yml up -d --build`.
4. Start with `TELECOMS_COM_MAX_REPORTS=3`, check the Reports and PDFs (see Analyst checks),
   then set it to `0`.
5. The image has no browser (the renderer does the rendering), so it is small. The compose file
   sets no memory limit.

## Expected volume

- **Each poll:** the feed holds about 50 items covering roughly 9 days (about 5 to 6 new
  articles a day, per the source notes in the code). A typical poll writes zero to a few
  Reports.
- **First run:** every in-scope article from the last 30 days that is still in the feed (up to
  about 50).
- **Load on the site:** one feed request per poll, plus one page load per new article for the
  renderer, plus one plain page request per new article when a classifier is configured.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Telecoms.com.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Works.** Open the connector's works. A work named "Telecoms.com feed poll" is opened only
   when a poll finds something new.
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
     "Telecoms.com", the marking is TLP:CLEAR and the external reference is the article URL.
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
| Log warns that none of the items were already imported | Items may have scrolled off the source between polls: lower `TELECOMS_COM_POLL_INTERVAL` |
| Reports without a PDF | The site layout changed and the content selectors no longer match |
| Works in error, "pdf-renderer unavailable" | The renderer is down or not on the same network |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable, or the `microservices/` folder is not mounted |

## Known limitations

- The code notes that article pages refuse plain HTTP requests (they are behind a bot check).
  The connector makes such a request only to get text for the classifier or a missing summary,
  so with a classifier configured that fetch can fail and the classifier then gets only the
  feed summary. The PDF is not affected: the renderer loads the page.
- Topic labels shown on the site are not in the feed, so Reports carry no topic.
- Skips and failure counts are kept in memory only. After a restart, items skipped for having
  no date are looked at again, and the 5-poll failure count starts over.
- No archive backfill: items older than 30 days at first run are never imported.
- The classifier is called while the Report is created, so a slow classifier slows the poll (up
  to `CRUCIBLE_CLASSIFY_TIMEOUT` seconds per article).
- There is no dry-run mode. Use `TELECOMS_COM_MAX_REPORTS=3` for a bounded first run.

## Tests

```
cd telecoms_com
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
