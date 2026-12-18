# CNAS connector

Imports new commentary, reports and podcasts from [CNAS](https://www.cnas.org), the Center for a New American Security, a Washington think tank on US national security and defense policy, into OpenCTI.
Each publication becomes one Report with a PDF of the live article page attached.

- Source: two public XML sitemaps of the site's publication sections (`articlesMultimedia` and `reports`, first page of each). The site has no RSS or Atom feed. No account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- A standalone connector. It uses two helpers from the shared `microservices/` folder: the
  `pdf-renderer` client (`make_pdf.py`, required) and the report-type classifier client
  (`classify_report.py`, optional). It is not built on the connector kit.

## Expected utility

- **Coverage:** US defense strategy, the Indo-Pacific, technology and national security, energy and economic security, the transatlantic alliance and the Middle East. Commentary items, testimony, podcast show notes and research reports.
- **Analyst use:** keeps a searchable, dated record of what CNAS published and when.
  This is useful for:
  - background on the actors, places and issues the source covers;
  - timelines ("when was this first reported?");
  - sourcing finished products with a citable article URL and a preserved copy of the page.
- **Why a PDF:** pages change or disappear. The attached PDF is the article as it stood
  when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source
  reporting for reading, search and citation. Entity extraction, if wanted, is left to
  enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not interpret the article or add labels, entities or relationships of its own. Feed
  categories are not applied as labels, because labels are kept for collection requirements.
- **The published date is the source's date.** An item with no usable date is skipped. It is
  never stamped with the import time, which would corrupt timelines.
- **New posts only.** The connector reads the sitemap and never walks the archive, so a first run or a restart never floods the platform.
- **The graph is the state.** There is no state file. An article counts as imported when a
  Report cites an External Reference with its URL. This makes re-runs safe, avoids
  duplicating an article that another connector already imported under the same URL, and
  lets a reference left behind by a failed write be retried.
- **Low load on OpenCTI.** At most two batched, exact-match queries per poll for dedup, no
  full-text searches, no work item for an idle poll, and one create call per new article
  (the PDF is attached inline, `update=False`). The full article text lives only in the
  PDF; the indexed Report description is capped at 2,000 characters.
- **Render the live page, not the feed.** The sitemaps carry no text at all. The renderer extracts the article
  with a site-specific selector and hides page chrome, so the PDF is the article, not the
  site around it.
- **Renderer outages are not the article's fault.** If the renderer is down, the poll stops
  and every remaining item waits for the next poll, without counting against it. A failing
  site is retried for a few polls; a page with no usable article still gets a Report,
  without a PDF.
- **Safe link handling.** Only `https` links on the site's own hosts are accepted, so a
  malformed or hijacked feed item cannot make the renderer fetch an arbitrary URL.
- **Sitemaps, because there is no feed.** The site publishes no RSS or Atom feed. Its section sitemaps carry a last-modified date, which bounds the age of each page without loading it.
- **Videos are left out.** Video pages are short media clips with no article text.

## What it does

On every poll the connector:

1. Fetches each sitemap in `CNAS_FEED_URL`, keeps URLs under `https://www.cnas.org/publications/`, sorts them newest first by `lastmod` and keeps at most 200 per sitemap. Sitemap entries carry only a URL and a last-modified date.
   - Only `https` links on the allowed hosts (`www.cnas.org`) are accepted. `http` links are
     upgraded, fragments and `utm_*` parameters are dropped, and every other part of the URL
     is kept as published.
   - Common feed defects are repaired before parsing: bare ampersands, HTML named entities
     and invalid UTF-8.
2. Applies the scope rules before any lookup, so out-of-scope items cost nothing:
   - video pages (`/publications/video/`) and links to `amazonaws.com` are skipped;
   - items whose `lastmod`, or page date, is more than `CNAS_MAX_AGE_DAYS` (30) days old are skipped (a page cannot be published after it was last modified).
3. Checks which items are already in OpenCTI with two batched exact-match queries: External
   References whose URL is one of the item links, then the Reports that cite them. An item
   counts as imported only when a Report cites a reference with its URL.
4. Stops here if nothing is new. An idle poll opens no work item and writes nothing.
5. Opens one work item, `CNAS feed poll`, and for each new item:
   - reads the title and date from the article page, which is always needed here because
     sitemap entries have neither (one plain page request each, at most 50 per poll; the
     rest wait for the next poll), then applies the age rule again with the page date;
   - asks the shared `pdf-renderer` service to render the live article page
     (`POST /render/url`), with the site's content selector, a list of page parts to hide,
     and a byline (publisher, date; the sitemap has no author, so none is printed);
   - creates the External Reference and the Report, with the PDF attached in the same call;
   - waits `CNAS_REQUEST_DELAY` seconds before the next item.
6. Closes the work item with the counts (created, skipped, failed), then sleeps
   `CNAS_POLL_INTERVAL` seconds (hour by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title (from the article page) (the URL when there is none) |
| Published | The article's own date (UTC) |
| Description | The article page's meta description (the sitemap has no summary). Plain text, at most 2,000 characters. |
| Author | Organization "Center for a New American Security" (created once at startup) |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name = the author name, description "Source article on CNAS") |
| File | `cnas-rendered-<slug>.pdf` |
| Report type | `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), the type it returns is written instead, at create time. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| One sitemap unreachable or unparseable | Logged; the other sitemaps are still used. |
| Every sitemap unreachable | The poll is skipped; nothing is written. |
| Dedup lookup fails | The whole poll is skipped, rather than risk duplicates. If only the second query (citing Reports) fails, every matching reference counts as imported. |
| PDF renderer down, busy, timed out or 5xx | Retried `CNAS_RENDER_RETRIES` times with backoff (starting at the request delay, capped at 30 seconds, doubling). Then the poll stops; remaining items are retried next poll and are never given up because of the renderer. |
| Site failure (navigation failed, HTTP 429/5xx from the site, bot challenge) | Transient: retried on later polls while the item is in the sitemap, up to 5 polls, then skipped for the life of the process. |
| Page reached but no usable article (renderer HTTP 403/422), or PDF over 25 MB | The Report is created without a PDF and a warning is logged. |
| Item with no usable date | Skipped for the life of the process. |
| Page fetch for a missing date or title fails | Transient for that item; retried next poll. |
| Classifier error or timeout | The Report gets `open-source-reporting`; a warning names the article and the error. |
| TLP marking not found at startup | The connector refuses to start. |
| Report type vocabulary cannot be registered | Warning only; add the value under Settings > Taxonomies if missing. |
| None of the sitemap items were already imported | A warning says posts may have scrolled off between polls (not shown when the sitemap reaches back past the age limit). |

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `CNAS` | |
| `CONNECTOR_SCOPE` | `cnas` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CNAS_FEED_URL` | `https://www.cnas.org/sitemaps-1-section-articlesMultimedia-1-sitemap-p1.xml,https://www.cnas.org/sitemaps-1-section-reports-1-sitemap-p1.xml` | Sitemap URLs, comma-separated (the setting keeps the template's name) |
| `CNAS_POLL_INTERVAL` | `3600` | Seconds between polls |
| `CNAS_REQUEST_DELAY` | `2` | Seconds between articles and page probes; also the first render backoff |
| `CNAS_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `CNAS_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `CNAS_RENDER_RETRIES` | `3` | Render attempts while the renderer is unavailable |
| `CNAS_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `CNAS_CONFIDENCE` | `50` | |
| `CNAS_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `CNAS_TLP` | `TLP:CLEAR` | |
| `CNAS_AUTHOR_NAME` | `Center for a New American Security` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only, no call made |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

The scope rules (categories, URL and title patterns), the content selector and the list of
page parts to hide are constants in `main.py`, not settings.

## Deploying

1. Put the folder next to the shared `microservices/` folder. `docker-compose.yml` mounts it
   read-only at `/microservices`; the connector does not start without it. The
   `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose -f cnas/docker-compose.yml up -d --build`.
4. Start with `CNAS_MAX_REPORTS=3` and check the results (see Analyst checks). Then set
   it to `0`.
5. Memory: no limit is set in `docker-compose.yml`; the container is a small Python process.

## Expected volume

- **Each poll:** two sitemap requests. Only entries modified in the last 30 days are considered, and only new ones cost a page request (capped at 50 per poll) and a render.
- **Rate:** about one publication a day across both sections, per the notes in the code.
- **First run:** every publication modified in the last 30 days, which can take more than one poll because of the 50-page cap.
- **Load on the site:** two sitemap requests per poll, one page request and one render per new publication, `CNAS_REQUEST_DELAY` seconds apart.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > CNAS.
   - *Expect:* active, with "last seen" recent.
2. **Runs complete.** Open the connector's works.
   - *Expect:* a `CNAS feed poll` work only for polls that found something new,
     completed without errors. Long gaps between works are normal when the source is quiet.
3. **Log.** Read `docker logs opencti-connector-cnas`.
   - *Expect:* at startup, the resolved author and marking and the report-type mode; per
     poll with new items, a line "Feed returned N items, M new: ... created ...".
   - *Problems:* repeated "Failed to fetch feed", "Dedup lookup failed" or "pdf-renderer
     unavailable".

### The data is right

4. **Fresh articles arrive.** Pick the newest article on cnas.org that is at least one
   poll interval old (not a video). Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "Center for a New American Security", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, readable, without share icons or chart pop-up shells.
   - A Report without a PDF means the renderer found no usable article (see the log
     warning "No PDF for ...").
7. **Videos skipped.** Find a recent `/publications/video/` page.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next poll creates no Reports for articles already imported.
   - Searching one article title still returns exactly one Report.
10. **Imported elsewhere.** If another connector already imported an article under the same URL:
    - *Expect:* this connector skips it.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container restarts in a loop | `microservices/` not mounted, a broken `config.yml`, or the TLP marking not found |
| No new works for a long time while the site publishes | A sitemap URL changed or is now blocked; check the log for fetch or parse errors |
| Works end in error with "pdf-renderer unavailable" | Renderer down or overloaded; items are retried next poll |
| Reports without PDFs | The site layout changed (content selector no longer matches) or the page is behind a challenge |
| PDFs full of menus or related links | The hide list no longer matches the site's markup |
| Every Report stays `open-source-reporting` | Classifier URL empty, unreachable or timing out (check the warnings) |
| "posts may have scrolled off" warnings | More posts per poll interval than the sitemap holds; shorten the poll interval |

## Known limitations

- Many commentary items are short teasers of op-eds published elsewhere. The PDF holds only the teaser, not the full op-ed.
- Reports render the executive summary and body shown on the page, not the downloadable PDF.
- A page that is updated later gets a newer `lastmod` but is not re-imported; the first import stands.
- Only the first page of each sitemap is read. If more than one page of entries changes between polls, the oldest are missed.
- The byline-author switch is on, but sitemap items carry no author, so the PDF byline never names one.
- In-memory bookkeeping (permanent skips, transient failure counts) is lost on restart, so a
  skipped item that is still in the sitemap is tried again after a restart.
- Report type is decided once, at create time. A classifier outage leaves the default type
  for good; there is no background retry queue in this connector.
- Article images depend on the renderer reaching the publisher's image hosts.
- There is no dry-run mode.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

The tests (about 150) cover:

- feed parsing: RSS and Atom, several feeds merged and deduplicated, one or all feeds
  failing;
- link handling: tracking parameters, query strings, `http` upgrade, fragments, allowed hosts;
- feed repair: CDATA links, HTML entities, bare ampersands, invalid UTF-8, really broken XML;
- dates: RFC 2822, ISO 8601, written and relative dates, and dates and titles read from the
  article page;
- the scope rules, including this site's own rules checked against real titles and the saved
  sitemap sample;
- the other discovery modes of the template (sitemaps, listing pages, JSON, redirect links);
- dedup: the two batched queries, orphan references, references cited by other connectors,
  and query failures;
- rendering: the renderer call, retries, refusals, site failures, non-PDF and oversized
  output;
- Report creation: one create call with the PDF inline, the description sources, undated
  items never stamped with the import time;
- classification: full text preferred, standalone mode, the article text never stored on the
  Report;
- the poll loop: idle polls, feed failures, the cap, one bad item not stopping the poll,
  the transient retry cap, renderer outages, the scrolled-off warning, a moving feed across
  several polls.
