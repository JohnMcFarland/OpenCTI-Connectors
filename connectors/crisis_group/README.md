# International Crisis Group connector

Imports new publications from the [International Crisis Group](https://www.crisisgroup.org), an
independent conflict-prevention organization, into OpenCTI. Each article becomes one Report
with a PDF of the live article page attached.

- Source: the Crisis Group global RSS feed (`https://www.crisisgroup.org/rss`), public, no
  account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every 30 minutes by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- A standalone connector, not built on the shared connector kit. It uses the shared
  `microservices/` package for the PDF renderer client and the report-type classifier client.

## Expected utility

- **Coverage:** field-based conflict reporting: reports, briefings, analyst's notebooks,
  op-eds, Q&As, special coverage and the monthly CrisisWatch tracker, worldwide. English only;
  translations and podcasts are skipped.
- **Analyst use:** keeps a searchable, dated record of what the source published and when. This
  is useful for:
  - early warning and background on armed conflicts, political crises and peace processes;
  - CrisisWatch entries as a monthly, dated record of where conflict risk rose or fell;
  - country and regional context for travel, supply-chain and security assessments;
  - sourcing finished products with a citable URL and a preserved copy of the text.
- **Why a PDF:** pages change, move or disappear. The attached PDF is the page as it stood when
  imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source reporting
  for reading, search and citation. Entity extraction, if wanted, is left to enrichment
  downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships. Feed categories are not
  collection requirements, so they are never turned into labels.
- **No author on the byline.** The feed's author field is a site login, not the writer, so it
  is left off the PDF byline.
- **Translations dropped by URL.** Each language version is a separate feed item with a
  language prefix in the URL. Dropping them keeps one Report per publication.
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
- **Safe links only.** Only links on `www.crisisgroup.org` are accepted (http is upgraded to
  https), so a malformed or hijacked item cannot make the renderer fetch an arbitrary URL.
- **Polite.** It waits `CRISIS_GROUP_REQUEST_DELAY` seconds (3 by default) after each article
  written and after each page loaded only to learn a date or title.

## What it does

On every poll the connector:

1. Fetches the feed (RSS 2.0 or Atom; several URLs may be given, comma-separated). Bad XML such
   as a bare `&`, an HTML entity or a control character is repaired and parsed again. Links not
   on `www.crisisgroup.org` are dropped, and `utm_` tracking parameters are removed.
2. Drops out-of-scope items before any lookup:
   - translations (URLs under `/fr/`, `/es/`, `/ar/`, `/ru/`, `/zh/`, `/pt/` or `/tr/`), so
     each publication is imported once, in English;
   - podcast episodes (`/pod/` URLs), which hold only a blurb and a guest list;
   - items published more than 30 days ago (`CRISIS_GROUP_MAX_AGE_DAYS`);
3. Asks OpenCTI, in two batched queries, which of the remaining links are already imported, and
   keeps only the new ones. If this lookup fails, the whole poll is skipped and nothing is
   written.
4. For a new item with no date or title (rare in this feed), loads the article page once and
   reads them from its metadata (publication meta tags, JSON-LD, the first `<time>` element).
   At most 50 such page loads per poll.
5. Sends each new article URL to the shared `pdf-renderer` service (`POST /render/url`). The
   renderer loads the live page, keeps the article container (`article.s-article`, then
   `.s-article__main`), strips site chrome and adds a byline. The byline names the publisher
   and the date.
6. Creates the Report with the PDF attached in the same call, then waits
   `CRISIS_GROUP_REQUEST_DELAY` seconds.
7. Closes the work item with the counts, then sleeps `CRISIS_GROUP_POLL_INTERVAL` seconds
   (1800, that is 30 minutes).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title; the URL when there is none |
| Published | The article's publication date (UTC) |
| Description | The feed summary as plain text (a WordPress "The post ... appeared first on ..." line is removed). When the feed has none, the page's meta description. At most 2,000 characters. |
| Author | Organization "International Crisis Group", created once at startup |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | Source "International Crisis Group", the article URL, "Source article on International Crisis Group" |
| File | `crisis_group-rendered-<slug>.pdf`, where the slug is the last part of the URL. Not attached when over 25 MB. |
| Report type | `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), it is called once when the Report is created, with the title, summary and the article page's text, from one plain request made only when a classifier is set, else the summary; its answer becomes the type. The text is sent only to the classifier, never stored on the Report. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable, HTTP error or unparseable | The poll is skipped; the next poll tries again. With several URLs, one failing does not stop the others. |
| Deduplication lookup fails | The whole poll is skipped, so nothing can be duplicated. |
| PDF renderer down, busy, timing out or 5xx | Retried `CRISIS_GROUP_RENDER_RETRIES` times with growing waits; then the poll stops and the remaining articles wait for the next poll. Not counted against the articles. |
| The site fails for one article (navigation error, HTTP 429/5xx, bot challenge) | Nothing is written; the article is retried on later polls while it is still in the source, up to 5 polls, then given up. |
| Renderer finds no usable article, or the PDF is over 25 MB | The Report is created without a PDF and a warning is logged. |
| Article page fails while looking for a date or title | Counted as a failure for that article and retried next poll (same 5-poll limit). |
| No usable publication date | The article is skipped for the life of the process. |
| Classifier down or timing out | The Report keeps `open-source-reporting`; a warning is logged. |
| TLP marking not found at startup | The connector refuses to start (exits after 10 seconds; Docker restarts it). |
| Report type not registered in the vocabulary | A warning only; add it under Settings > Taxonomies if missing. |
| Any other error in a poll | Logged; the next poll runs as normal. |

## Settings

Environment variables override `config.yml`. The `CRISIS_GROUP_` values in `config.yml` are the
effective defaults.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `International Crisis Group` |  |
| `CONNECTOR_SCOPE` | `crisis_group` |  |
| `CONNECTOR_LOG_LEVEL` | `info` |  |
| `CRISIS_GROUP_FEED_URL` | `https://www.crisisgroup.org/rss` | Source URL; several may be given, comma-separated |
| `CRISIS_GROUP_POLL_INTERVAL` | `1800` | Seconds between polls |
| `CRISIS_GROUP_REQUEST_DELAY` | `3` | Seconds after each article and each page probe; also the first retry wait for the renderer (capped at 30) |
| `CRISIS_GROUP_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `CRISIS_GROUP_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `CRISIS_GROUP_RENDER_RETRIES` | `3` | Renderer attempts per article |
| `CRISIS_GROUP_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `CRISIS_GROUP_CONFIDENCE` | `50` |  |
| `CRISIS_GROUP_REPORT_TYPE` | `open-source-reporting` | Type used when no classifier answers |
| `CRISIS_GROUP_TLP` | `TLP:CLEAR` | Must exist on the platform |
| `CRISIS_GROUP_AUTHOR_NAME` | `International Crisis Group` | Author Organization name |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder. The compose file mounts it
   read-only at `/microservices`; it is required, because it holds the PDF renderer client. The
   `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start it: `docker compose -f crisis_group/docker-compose.yml up -d --build`.
4. Start with `CRISIS_GROUP_MAX_REPORTS=3`, check the Reports and PDFs (see Analyst checks),
   then set it to `0`.
5. The image has no browser (the renderer does the rendering), so it is small. The compose file
   sets no memory limit.

## Expected volume

- **Each poll:** the feed holds about 10 items, roughly 1 to 2 new publications a day (per the
  source notes in the code). Most polls write nothing.
- **First run:** every in-scope publication from the last 30 days that is still in the feed (up
  to about 10).
- **Load on the site:** one feed request per poll, plus one page load per new article for the
  renderer, plus one plain page request per new article when a classifier is configured.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > International Crisis Group.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Works.** Open the connector's works. A work named "International Crisis Group feed poll"
   is opened only when a poll finds something new.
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
     "International Crisis Group", the marking is TLP:CLEAR and the external reference is the
     article URL.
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
| Log warns that none of the items were already imported | Items may have scrolled off the source between polls: lower `CRISIS_GROUP_POLL_INTERVAL` |
| Reports without a PDF | The site layout changed and the content selectors no longer match |
| Works in error, "pdf-renderer unavailable" | The renderer is down or not on the same network |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable, or the `microservices/` folder is not mounted |

## Known limitations

- Report pages on the site show the executive summary and recommendations; the full report is a
  separate PDF on the site, which is not downloaded. The attached PDF holds what the page
  shows.
- Op-eds are often excerpts that end with a link to the outlet that ran them. The Report holds
  only the excerpt.
- The feed is short (about 10 items). The poll is every 30 minutes, so items should not scroll
  off between polls; the gap warning flags it if they do.
- Skips and failure counts are kept in memory only. After a restart, items skipped for having
  no date are looked at again, and the 5-poll failure count starts over.
- No archive backfill: items older than 30 days at first run are never imported.
- The classifier is called while the Report is created, so a slow classifier slows the poll (up
  to `CRUCIBLE_CLASSIFY_TIMEOUT` seconds per article).
- There is no dry-run mode. Use `CRISIS_GROUP_MAX_REPORTS=3` for a bounded first run.

## Tests

```
cd crisis_group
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
