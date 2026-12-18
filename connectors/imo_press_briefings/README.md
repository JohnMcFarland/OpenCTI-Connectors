# IMO Press Briefings connector

Imports new press briefings from the [International Maritime Organization](https://www.imo.org)
(IMO), the UN agency for shipping safety, security and environmental rules, into OpenCTI. Each
article becomes one Report with a PDF of the live article page attached.

- Source: the IMO Press Briefings listing page
  (`https://www.imo.org/en/MediaCentre/PressBriefings/Pages/default.aspx`), public, no account
  needed. The site has no RSS feed or reachable sitemap.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- A standalone connector, not built on the shared connector kit. It uses the shared
  `microservices/` package for the PDF renderer client and the report-type classifier client.

## Expected utility

- **Coverage:** IMO press briefings: statements by the Secretary-General, Council and committee
  decisions, adopted regulations and frameworks, seafarer safety, and maritime security events
  such as attacks on shipping or strait closures. Press briefings only.
- **Analyst use:** keeps a searchable, dated record of what the source published and when. This
  is useful for:
  - the official IMO position on maritime security incidents, dated to the day it was issued;
  - tracking new shipping regulations and their dates;
  - context for shipping-disruption and supply-chain assessments;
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
- **Listing page, because there is no feed.** The site's RSS page is a placeholder and its
  sitemap URLs loop, so discovery reads the Press Briefings listing and takes the links that
  match `/MediaCentre/PressBriefings/pages/<name>.aspx`.
- **Title from the listing, date from the page.** The link text gives the title. The date is
  read from the article page's metadata, or from its `.heading-subtitle` text when the page has
  no machine-readable date.
- **Two names.** The connector is registered as "IMO Press Briefings", while Reports are
  authored by the Organization "International Maritime Organization", the actual publisher.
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
- **Safe links only.** Only links on `www.imo.org` are accepted (http is upgraded to https), so
  a malformed or hijacked item cannot make the renderer fetch an arbitrary URL.
- **Polite.** It waits `IMO_PRESS_BRIEFINGS_REQUEST_DELAY` seconds (3 by default) after each
  article written and after each page loaded only to learn a date or title.

## What it does

On every poll the connector:

1. Fetches the listing page and takes the links that match the briefing URL pattern on
   `www.imo.org`, with the link text as the title (at most 200).
2. Drops out-of-scope items before any lookup:
   - items published more than 30 days ago (`IMO_PRESS_BRIEFINGS_MAX_AGE_DAYS`);
3. Asks OpenCTI, in two batched queries, which of the remaining links are already imported, and
   keeps only the new ones. If this lookup fails, the whole poll is skipped and nothing is
   written.
4. For each new item, loads the article page once (a plain request) and reads its date from the
   page metadata (publication meta tags, JSON-LD, the first `<time>` element or the
   `.heading-subtitle` text). The scope rules are applied again with that date. At most 50 such
   page loads per poll; the rest wait for the next poll.
5. Sends each new article URL to the shared `pdf-renderer` service (`POST /render/url`). The
   renderer loads the live page, keeps the article container (`article.article div.content`,
   then `article.article`, then `div.main-content`), strips site chrome and adds a byline. The
   byline names the publisher and the date.
6. Creates the Report with the PDF attached in the same call, then waits
   `IMO_PRESS_BRIEFINGS_REQUEST_DELAY` seconds.
7. Closes the work item with the counts, then sleeps `IMO_PRESS_BRIEFINGS_POLL_INTERVAL`
   seconds (3600, that is 1 hour).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The listing link text; the URL when there is none |
| Published | The article's publication date (UTC) |
| Description | The article page's meta description, as plain text. At most 2,000 characters. |
| Author | Organization "International Maritime Organization", created once at startup |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | Source "International Maritime Organization", the article URL, "Source article on IMO Press Briefings" |
| File | `imo_press_briefings-rendered-<slug>.pdf`, where the slug is the last part of the URL. Not attached when over 25 MB. |
| Report type | `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), it is called once when the Report is created, with the title, summary and the article page's text (from the page already loaded for the date); its answer becomes the type. The text is sent only to the classifier, never stored on the Report. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Listing page unreachable, HTTP error or unparseable | The poll is skipped; the next poll tries again. With several URLs, one failing does not stop the others. |
| Deduplication lookup fails | The whole poll is skipped, so nothing can be duplicated. |
| PDF renderer down, busy, timing out or 5xx | Retried `IMO_PRESS_BRIEFINGS_RENDER_RETRIES` times with growing waits; then the poll stops and the remaining articles wait for the next poll. Not counted against the articles. |
| The site fails for one article (navigation error, HTTP 429/5xx, bot challenge) | Nothing is written; the article is retried on later polls while it is still in the source, up to 5 polls, then given up. |
| Renderer finds no usable article, or the PDF is over 25 MB | The Report is created without a PDF and a warning is logged. |
| Article page fails while looking for a date or title | Counted as a failure for that article and retried next poll (same 5-poll limit). |
| No usable publication date | The article is skipped for the life of the process. |
| Classifier down or timing out | The Report keeps `open-source-reporting`; a warning is logged. |
| TLP marking not found at startup | The connector refuses to start (exits after 10 seconds; Docker restarts it). |
| Report type not registered in the vocabulary | A warning only; add it under Settings > Taxonomies if missing. |
| Any other error in a poll | Logged; the next poll runs as normal. |

## Settings

Environment variables override `config.yml`. The `IMO_PRESS_BRIEFINGS_` values in `config.yml`
are the effective defaults.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `IMO Press Briefings` |  |
| `CONNECTOR_SCOPE` | `imo_press_briefings` |  |
| `CONNECTOR_LOG_LEVEL` | `info` |  |
| `IMO_PRESS_BRIEFINGS_FEED_URL` | `https://www.imo.org/en/MediaCentre/PressBriefings/Pages/default.aspx` | Listing page URL; several may be given, comma-separated |
| `IMO_PRESS_BRIEFINGS_POLL_INTERVAL` | `3600` | Seconds between polls |
| `IMO_PRESS_BRIEFINGS_REQUEST_DELAY` | `3` | Seconds after each article and each page probe; also the first retry wait for the renderer (capped at 30) |
| `IMO_PRESS_BRIEFINGS_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `IMO_PRESS_BRIEFINGS_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `IMO_PRESS_BRIEFINGS_RENDER_RETRIES` | `3` | Renderer attempts per article |
| `IMO_PRESS_BRIEFINGS_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `IMO_PRESS_BRIEFINGS_CONFIDENCE` | `50` |  |
| `IMO_PRESS_BRIEFINGS_REPORT_TYPE` | `open-source-reporting` | Type used when no classifier answers |
| `IMO_PRESS_BRIEFINGS_TLP` | `TLP:CLEAR` | Must exist on the platform |
| `IMO_PRESS_BRIEFINGS_AUTHOR_NAME` | `International Maritime Organization` | Author Organization name |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder. The compose file mounts it
   read-only at `/microservices`; it is required, because it holds the PDF renderer client. The
   `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start it: `docker compose -f imo_press_briefings/docker-compose.yml up -d
   --build`.
4. Start with `IMO_PRESS_BRIEFINGS_MAX_REPORTS=3`, check the Reports and PDFs (see Analyst
   checks), then set it to `0`.
5. The image has no browser (the renderer does the rendering), so it is small. The compose file
   sets no memory limit.

## Expected volume

- **Each poll:** the listing shows 8 briefings; the source notes in the code saw 8 over about 7
  weeks (well under one a day). Most polls write nothing. Each new briefing costs one page load
  for its date.
- **First run:** every briefing on the listing's first page that is less than 30 days old.
- **Load on the site:** one listing request per poll, plus one page load per new article for
  the renderer, plus one page load per new article for its date.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > IMO Press Briefings.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Works.** Open the connector's works. A work named "IMO Press Briefings feed poll" is
   opened only when a poll finds something new.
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
     "International Maritime Organization", the marking is TLP:CLEAR and the external reference
     is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, readable, without navigation, share bars or related-story
     blocks.
   - A Report without a PDF means the renderer found no usable article (see the log).
7. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Restart.** Restart the container.
   - *Expect:* the next poll writes no Report for articles already imported; searching one
     title still returns exactly one Report.
9. **Same URL, one Report.** If another connector (for example a feed aggregator) imported the
   same article URL, search that URL under External references.
   - *Expect:* one Report citing it, not two.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No works for days while the site has new articles | Container stopped or crashing at start (marking missing), or every item is filtered out (check the log) |
| Log warns that none of the items were already imported | Items may have scrolled off the source between polls: lower `IMO_PRESS_BRIEFINGS_POLL_INTERVAL` |
| Reports without a PDF | The site layout changed and the content selectors no longer match |
| Works in error, "pdf-renderer unavailable" | The renderer is down or not on the same network |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable, or the `microservices/` folder is not mounted |

## Known limitations

- Only the first listing page is read. If more than 8 briefings appear between two polls, the
  oldest are missed; with an hourly poll this is unlikely.
- No site-specific chrome is stripped (the hide list is empty); the renderer's default list and
  the content selectors do the cleaning.
- Skips and failure counts are kept in memory only. After a restart, items skipped for having
  no date are looked at again, and the 5-poll failure count starts over.
- No archive backfill: items older than 30 days at first run are never imported.
- The classifier is called while the Report is created, so a slow classifier slows the poll (up
  to `CRUCIBLE_CLASSIFY_TIMEOUT` seconds per article).
- There is no dry-run mode. Use `IMO_PRESS_BRIEFINGS_MAX_REPORTS=3` for a bounded first run.

## Tests

```
cd imo_press_briefings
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
