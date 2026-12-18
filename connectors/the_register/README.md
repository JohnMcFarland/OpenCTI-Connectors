# The Register connector

Imports new technology news articles from [The Register](https://www.theregister.com), a UK-based technology news site, into OpenCTI.
Each article becomes one Report with a PDF of the live article page attached.

- Source: the public headlines feed (`/headlines.atom`, served as RSS 2.0 despite the name). No account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every 30 minutes by default.
- Output: Report containers only (no entities, observables or relationships).
- A standalone connector. It uses two helpers from the shared `microservices/` folder: the
  `pdf-renderer` client (`make_pdf.py`, required) and the report-type classifier client
  (`classify_report.py`, optional). It is not built on the connector kit.

## Expected utility

- **Coverage:** the whole site: enterprise IT, security breaches and vulnerabilities, cloud and data centers, software, government technology policy and the technology industry.
- **Analyst use:** keeps a searchable, dated record of what The Register published and when.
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
- **New posts only.** The connector reads the feed and never walks the archive; the feed itself bounds a first run.
- **The graph is the state.** There is no state file. An article counts as imported when a
  Report cites an External Reference with its URL. This makes re-runs safe, avoids
  duplicating an article that another connector already imported under the same URL, and
  lets a reference left behind by a failed write be retried.
- **Low load on OpenCTI.** At most two batched, exact-match queries per poll for dedup, no
  full-text searches, no work item for an idle poll, and one create call per new article
  (the PDF is attached inline, `update=False`). The full article text lives only in the
  PDF; the indexed Report description is capped at 2,000 characters.
- **Render the live page, not the feed.** The feed carries only short excerpts. The renderer extracts the article
  with a site-specific selector and hides page chrome, so the PDF is the article, not the
  site around it.
- **Renderer outages are not the article's fault.** If the renderer is down, the poll stops
  and every remaining item waits for the next poll, without counting against it. A failing
  site is retried for a few polls; a page with no usable article still gets a Report,
  without a PDF.
- **Safe link handling.** Only `https` links on the site's own hosts are accepted, so a
  malformed or hijacked feed item cannot make the renderer fetch an arbitrary URL.
- **No age limit.** The feed itself only holds about two days of news, so an age gate would add nothing.

## What it does

On every poll the connector:

1. Fetches the headlines feed, which holds the latest 50 articles (about two days of news, per the notes in the code).
   - Only `https` links on the allowed hosts (`www.theregister.com`, `theregister.com`) are accepted. `http` links are
     upgraded, fragments and `utm_*` parameters are dropped, and every other part of the URL
     is kept as published.
   - Common feed defects are repaired before parsing: bare ampersands, HTML named entities
     and invalid UTF-8.
2. Applies the scope rules before any lookup, so out-of-scope items cost nothing:
   - there are no category, URL or title filters, and no age limit (`THE_REGISTER_MAX_AGE_DAYS` = 0): every item in the feed is in scope.
3. Checks which items are already in OpenCTI with two batched exact-match queries: External
   References whose URL is one of the item links, then the Reports that cite them. An item
   counts as imported only when a Report cites a reference with its URL.
4. Stops here if nothing is new. An idle poll opens no work item and writes nothing.
5. Opens one work item, `The Register feed poll`, and for each new item:
   - reads the title and date from the article page when the feed has none;
   - asks the shared `pdf-renderer` service to render the live article page
     (`POST /render/url`), with the site's content selector, a list of page parts to hide,
     and a byline (publisher, date, and the feed author);
   - creates the External Reference and the Report, with the PDF attached in the same call;
   - waits `THE_REGISTER_REQUEST_DELAY` seconds before the next item.
6. Closes the work item with the counts (created, skipped, failed), then sleeps
   `THE_REGISTER_POLL_INTERVAL` seconds (30 minutes by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed item title (the URL when there is none) |
| Published | The article's own date (UTC) |
| Description | The feed summary (tags stripped). When the feed has none, the article page's own meta description. Plain text, at most 2,000 characters. |
| Author | Organization "The Register" (created once at startup) |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name = the author name, description "Source article on The Register") |
| File | `the_register-rendered-<slug>.pdf`. Article URLs end in a numeric id; the slug uses the descriptive segment before it. |
| Report type | `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), the type it returns is written instead, at create time. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| One feed unreachable or unparseable | Logged; the other feeds are still used. |
| Every feed unreachable | The poll is skipped; nothing is written. |
| Dedup lookup fails | The whole poll is skipped, rather than risk duplicates. If only the second query (citing Reports) fails, every matching reference counts as imported. |
| PDF renderer down, busy, timed out or 5xx | Retried `THE_REGISTER_RENDER_RETRIES` times with backoff (starting at the request delay, capped at 30 seconds, doubling). Then the poll stops; remaining items are retried next poll and are never given up because of the renderer. |
| Site failure (navigation failed, HTTP 429/5xx from the site, bot challenge) | Transient: retried on later polls while the item is in the feed, up to 5 polls, then skipped for the life of the process. |
| Page reached but no usable article (renderer HTTP 403/422), or PDF over 25 MB | The Report is created without a PDF and a warning is logged. |
| Item with no usable date | Skipped for the life of the process. |
| Page fetch for a missing date or title fails | Transient for that item; retried next poll. |
| Classifier error or timeout | The Report gets `open-source-reporting`; a warning names the article and the error. |
| TLP marking not found at startup | The connector refuses to start. |
| Report type vocabulary cannot be registered | Warning only; add the value under Settings > Taxonomies if missing. |
| None of the feed items were already imported | A warning says posts may have scrolled off between polls (not shown when the feed reaches back past the age limit). |

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `The Register` | |
| `CONNECTOR_SCOPE` | `the_register` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `THE_REGISTER_FEED_URL` | `https://www.theregister.com/headlines.atom` | Feed URLs, comma-separated |
| `THE_REGISTER_POLL_INTERVAL` | `1800` | Seconds between polls |
| `THE_REGISTER_REQUEST_DELAY` | `3` | Seconds between articles and page probes; also the first render backoff |
| `THE_REGISTER_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `THE_REGISTER_MAX_AGE_DAYS` | `0` | Skip items older than this; 0 = no limit |
| `THE_REGISTER_RENDER_RETRIES` | `3` | Render attempts while the renderer is unavailable |
| `THE_REGISTER_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `THE_REGISTER_CONFIDENCE` | `50` | |
| `THE_REGISTER_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `THE_REGISTER_TLP` | `TLP:CLEAR` | |
| `THE_REGISTER_AUTHOR_NAME` | `The Register` | |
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
3. Build and start: `docker compose -f the_register/docker-compose.yml up -d --build`.
4. Start with `THE_REGISTER_MAX_REPORTS=3` and check the results (see Analyst checks). Then set
   it to `0`.
5. Memory: no limit is set in `docker-compose.yml`; the container is a small Python process.

## Expected volume

- **Each poll:** at most 50 items. Usually only the articles published since the last poll are new.
- **Rate:** about 25 articles a day (50 items cover about two days).
- **First run:** every item in the feed, up to 50 Reports.
- **Load on the site:** one feed request per poll, plus one render per new article and, when the classifier is configured, one plain page request per new article.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > The Register.
   - *Expect:* active, with "last seen" recent.
2. **Runs complete.** Open the connector's works.
   - *Expect:* a `The Register feed poll` work only for polls that found something new,
     completed without errors. Long gaps between works are normal when the source is quiet.
3. **Log.** Read `docker logs opencti-connector-the-register`.
   - *Expect:* at startup, the resolved author and marking and the report-type mode; per
     poll with new items, a line "Feed returned N items, M new: ... created ...".
   - *Problems:* repeated "Failed to fetch feed", "Dedup lookup failed" or "pdf-renderer
     unavailable".

### The data is right

4. **Fresh articles arrive.** Pick the newest article on theregister.com that is at least one
   poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "The Register", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, readable, without ads, the tag footer, social links or related articles.
   - A Report without a PDF means the renderer found no usable article (see the log
     warning "No PDF for ...").
7. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next poll creates no Reports for articles already imported.
   - Searching one article title still returns exactly one Report.
9. **Imported elsewhere.** If another connector already imported an article under the same URL:
    - *Expect:* this connector skips it.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container restarts in a loop | `microservices/` not mounted, a broken `config.yml`, or the TLP marking not found |
| No new works for a long time while the site publishes | The feed URL changed or is now blocked; check the log for fetch or parse errors |
| Works end in error with "pdf-renderer unavailable" | Renderer down or overloaded; items are retried next poll |
| Reports without PDFs | The site layout changed (content selector no longer matches) or the page is behind a challenge |
| PDFs full of menus or related links | The hide list no longer matches the site's markup |
| Every Report stays `open-source-reporting` | Classifier URL empty, unreachable or timing out (check the warnings) |
| "posts may have scrolled off" warnings | More posts per poll interval than the feed holds; shorten the poll interval |

## Known limitations

- The site's robots.txt disallows generic crawlers. The connector still loads each article page through the renderer. Operators should weigh this before deploying.
- Only the headlines feed is read. If more than 50 articles are published between two polls, the oldest are missed.
- No archive backfill beyond what is in the feed at first run.
- In-memory bookkeeping (permanent skips, transient failure counts) is lost on restart, so a
  skipped item that is still in the feed is tried again after a restart.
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
  feed sample;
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
