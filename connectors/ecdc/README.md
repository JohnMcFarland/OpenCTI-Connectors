# ECDC connector

Imports new publications from the [European Centre for Disease Prevention and Control](https://www.ecdc.europa.eu)
(ECDC), the EU agency for infectious disease surveillance, into OpenCTI. Each item becomes one
Report with a PDF of the live page attached.

- Source: three public ECDC RSS feeds, merged: news (`/en/taxonomy/term/1307/feed`), scientific
  and technical publications (`/term/1244/feed`) and epidemiological updates (`/term/1310/feed`).
  No account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- Self-contained connector. It uses the shared `microservices/` package for the PDF renderer
  client and the report-type classifier, but not the shared connector kit.

## Expected utility

- **Coverage:**
  - ECDC news items;
  - publications: the weekly Communicable Disease Threats Report (CDTR), threat assessment
    briefs, rapid risk assessments and surveillance reports;
  - epidemiological updates, including the standing "worldwide overview" pages (for example
    chikungunya, dengue, mpox).
- **Analyst use:**
  - a dated record of what the EU public health authority said about an outbreak, and when;
  - early warning on disease threats with EU relevance;
  - citable sources for health-security products, with a preserved copy of the page.
- **Why a PDF:** ECDC pages are updated and reorganized. The attached PDF is the page as it
  stood when imported.
- **What it is not:** no structured epidemiological data, no case counts as objects and no
  indicators. Publication pages are landing pages: the PDF holds the landing text, not the
  publication's own PDF download.

## Design philosophy

- **One item, one Report.** The Report is a container for the source document ("what the
  world says"). Feed categories are not turned into labels, and no entities are created.
- **Several feeds, one stream.** The three feeds are merged and deduplicated by link, because
  the same page can appear in more than one feed (for example an outbreak page in both news and
  epidemiological updates). The CDTR and risk-assessment feeds are subsets of the publications
  feed, so they are not read separately.
- **Dedup from the graph, not a state file.** An item counts as imported when an External
  Reference with its URL exists and a Report cites it. This also prevents duplicates of an
  article another connector already imported under the same URL. A reference left behind by a
  failed create does not block a retry.
- **Light on the platform.** At most two exact-match, batched lookups per poll, one write per new
  item (the Report is created with its PDF inline, `update=False`), and no work item for a poll
  with nothing new. Descriptions are capped at 2,000 characters; the full text lives only in the
  PDF.
- **Real dates only.** `published` is the feed's date. An item with no usable date is skipped,
  never stamped with the import time.
- **Safe link handling.** Only https links on the ECDC hosts are accepted, so a malformed feed
  item cannot make the renderer fetch an arbitrary URL. `utm_*` parameters are removed.
- **Failures are sorted by cause.** A renderer outage is not the item's fault, so it never
  counts against the item. A site failure is retried on later polls. A page with no usable
  article still gets its Report, without a PDF.

## What it does

On every poll the connector:

1. Fetches each configured feed (RSS 2.0 or Atom), repairs common XML faults (bare `&`, HTML
   entities, control characters), keeps only links on the allowed hosts and merges the items.
2. Skips items older than `ECDC_MAX_AGE_DAYS` (30 days).
3. Looks up which links are already imported (two batched queries). If the lookup fails, the
   whole poll is skipped.
4. For an item without a date or title, loads the article page once to read them (at most 50
   such pages per poll), then applies the age rule again.
5. Opens a work item and, for each new item:
   - sends the live page URL to the shared `pdf-renderer` (`/render/url`), with the page's
     content selector `#block-zika-content` and fallbacks, and the ECDC navigation, "latest
     reports" and "more on this topic" blocks removed;
   - creates the External Reference and the Report with the PDF attached;
   - waits `ECDC_REQUEST_DELAY` seconds.
6. Closes the work item with the counts, then sleeps `ECDC_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the URL when the title is empty) |
| Published | The item's date (UTC) |
| Description | The feed summary as plain text. When the feed has none, the page's meta description. At most 2,000 characters. |
| Author | Organization "European Centre for Disease Prevention and Control" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The page URL, source name = the author name |
| File | `ecdc-rendered-<slug>.pdf`; none when the page had no usable article or the PDF was over 25 MB |
| Report type | From the classifier service when `CRUCIBLE_COLLECTOR_URL` is set; otherwise `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, page URL)` |

No labels, entities, observables or relationships are created.

When the classifier is set, the connector sends it the title, summary, URL and the full page
text (one extra plain GET of the page). The text is not stored on the Report.

## Errors and retries

| Situation | What happens |
|---|---|
| One feed fails | The other feeds are used; bookkeeping for the failed feed's items is kept. |
| Every feed fails | The poll is skipped; nothing is written. |
| Dedup lookup fails | The poll is skipped. If only the second query fails, every matching reference counts as imported (never duplicate). |
| pdf-renderer down, busy or timed out | Retried `ECDC_RENDER_RETRIES` times with backoff, then the poll stops. Remaining items wait for the next poll and are not counted against. |
| The site fails (navigation error, HTTP 408/425/429/5xx, bot challenge) | The item is retried on later polls, up to 5 polls, then given up. |
| Renderer finds no usable article (HTTP 422/403), or the PDF is over 25 MB | The Report is created without a PDF; a warning is logged. |
| No usable date | Skipped for the life of the process. |
| Classifier error or timeout | The Report gets `open-source-reporting`; a warning is logged. |
| TLP marking not found | The connector refuses to start. |
| None of the feed items were already imported | A warning: items may have scrolled off the feed between polls. |

A work item with any failure is closed as in error.

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `ECDC`, `ecdc` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `ECDC_FEED_URL` | the three feeds above | Comma-separated feed URLs |
| `ECDC_POLL_INTERVAL` | `3600` | Seconds between polls |
| `ECDC_REQUEST_DELAY` | `2` | Seconds between items; also the start of the render backoff |
| `ECDC_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `ECDC_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `ECDC_RENDER_RETRIES` | `3` | Render attempts when the renderer is unavailable |
| `ECDC_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `ECDC_CONFIDENCE` | `50` | |
| `ECDC_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `ECDC_TLP` | `TLP:CLEAR` | |
| `ECDC_AUTHOR_NAME` | `European Centre for Disease Prevention and Control` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`; the connector does not start without
   it. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose -f ecdc/docker-compose.yml up -d --build`.
4. Start with `ECDC_MAX_REPORTS=3` and check the PDFs, then set it to `0`.

## Expected volume

- **Feeds:** about 10 items each, 30 items at most per poll before dedup.
- **Rate (from the feed history noted in the code):** news about 0.4 a day, publications about
  0.5 a day, epidemiological updates about one a month. A typical day adds about one Report.
- **First run:** whatever the feeds hold from the last 30 days.
- **Load on the site:** three feed requests per poll, one render per new item, and one page GET
  per new item only when the summary is missing or the classifier is set.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > ECDC.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Works.** Open the connector's works.
   - *Expect:* a work only for polls with new items (idle polls write none), completed.
3. **Log.** Read `docker logs opencti-connector-ecdc`.
   - *Expect:* "ECDC connector started" and, per poll with new items, "Feed returned N items,
     M new: ...".

### The data is right

4. **Fresh items arrive.** Pick a news item or CDTR on ecdc.europa.eu from the last few days.
   Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the published date is the item's date, the author is "European Centre for Disease
     Prevention and Control", the marking is TLP:CLEAR and the external reference is the page
     URL.
6. **PDF.** Open the attached file.
   - *Expect:* the page text without the side navigation or "latest reports" blocks. For a
     publication, the landing-page summary.
7. **Report type.** With a classifier configured:
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Item in two feeds.** Find a page listed in both the news and epidemiological update feeds.
   - *Expect:* one Report.
9. **Restart.** Restart the container.
   - *Expect:* the next poll writes nothing for items already imported.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No works for days while ECDC publishes | Container stopped, feed URL changed, or every feed failing (check the log) |
| Works in error with "pdf-renderer unavailable" | The renderer is down or not on the network |
| Reports without a PDF | The page layout changed (content selector) or the renderer refused the page |
| Warning that no feed item was already imported | Items scrolled off a feed between polls; lower the poll interval |
| Every Report stays `open-source-reporting` | Classifier URL empty, unreachable, or `microservices/` not mounted |

## Known limitations

- No archive backfill. Items older than 30 days at first run are never imported.
- Only items that appear in the three feeds are seen. A feed holds about 10 items.
- Publication landing pages summarize a PDF. The connector renders the landing page; the
  publication PDF itself is not attached.
- Standing overview pages keep changing after import. The Report keeps the version first seen;
  later updates under the same URL are not imported again.
- Some publication links redirect to report subdomains (for example the monthly measles report).
  Only the subdomains in the allow list are accepted.
- Permanent skips and retry counts are kept in memory. A restart forgets them, so an item given
  up on is tried again.
- There is no dry-run mode.
- The code carries unused discovery modes (sitemap, listing, JSON) shared with sibling
  connectors; this connector uses the feed mode only.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

The tests cover:

- feed parsing: RSS and Atom, several feeds merged, one or all feeds failing;
- link handling: `utm_*` removal, host allow list, http upgrade, fragments;
- XML repair: entities, bare ampersands, control characters, invalid UTF-8;
- scope rules: categories, URL and title exclusions, the age limit, and real titles from the feed;
- date parsing: RFC 2822, ISO, written and relative dates, dates read from the page;
- dedup by External Reference URL, including orphan references and lookup failures;
- rendering: selectors and byline, retries, renderer outage, site failures, no-content and
  oversized PDFs;
- descriptions and the classifier text, including that the text is never stored on the Report;
- whole polls: idle polls, the cap, a bad item, giving up after repeated failures, the
  scroll-off warning and a moving feed over several polls.
