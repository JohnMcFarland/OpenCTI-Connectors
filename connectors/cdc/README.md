# CDC connector

Imports new publications of the US Centers for Disease Control and Prevention (CDC) into OpenCTI: the MMWR weekly journal and the CDC Online Newsroom. Each item becomes one Report with a PDF of the live page attached.

- Source: two RSS feeds of the CDC Content Syndication API on `tools.cdc.gov`: media 132599 (MMWR journal) and 132608 (CDC Online Newsroom), each requested with `?max=50`. Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once an hour by default.
- Output: Report containers only (no entities, observables or relationships).
- Standalone: one `main.py`, not built on the shared connector kit. It uses the shared PDF
  client (`microservices/make_pdf.py`) and, when present, the shared classifier client
  (`microservices/classify_report.py`).

## Expected utility

- **Coverage:** MMWR Weekly reports and Notes from the Field (outbreak and surveillance findings), plus CDC press releases, statements, outbreak notices and briefing transcripts.
- **Analyst use:** a dated record of what the US public health authority published and when. This is useful for:
  - early context on outbreaks, recalls and health emergencies;
  - health-sector and biosecurity assessments;
  - citing the CDC text itself, with a preserved copy.
- **Why a PDF:** web pages change or disappear. The attached PDF is the page as it stood
  when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source
  reporting for reading, search and citation. Entity extraction, if wanted, is left to
  enrichment downstream.

## Design philosophy

- **One item, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships. Feed categories are not
  applied as labels, because labels are kept for collection requirements.
- **The feed finds items; the renderer reads them.** The feed is only the list of new items.
  The PDF is made from the live page by the shared `pdf-renderer` service, which loads the
  page in a browser, keeps the article container and removes site chrome.
- **Recent only.** Items older than 30 days are out of scope, so a first run or a restart never
  floods the platform with an archive.
- **The graph is the state.** There is no state file. An item counts as imported when an
  External Reference with its URL exists and a Report cites it. So an article that any
  connector already imported under the same URL is not duplicated, and a reference left behind
  by a failed write does not block a retry.
- **Cheap on Elasticsearch.** Dedup is at most two batched exact-match queries per poll, a work
  record is opened only when there is something new, and each Report is written in one call
  with its PDF attached. Full article text lives only in the PDF, never in the indexed
  description.
- **A renderer outage is not the item's fault.** When the renderer is down the poll stops and
  the remaining items wait. They are not counted as failures, so nothing is given up because
  the service was down.
- **Safe links only.** Only links on the publisher's own hosts are accepted from the feed, so a
  malformed item cannot make the renderer fetch an arbitrary URL.
- **Follow the redirector once.** Feed links point at a `tools.cdc.gov` download redirector, and the feed's `guid` changes on every response. Each link is resolved once (HEAD, no body, at most 5 hops) to the real `www.cdc.gov` page. That page URL is what the Report cites and what dedup uses.
- **Cap the feed request.** Without `?max=50` the syndication feeds return their whole archive (well over a thousand items each), so the cap is part of the default URL.

## What it does

On every poll the connector:

1. Fetches every configured feed (comma-separated in `CDC_FEED_URL`) and merges the items,
   deduplicated by link. The feeds carry title, description, date and categories only: no author and no article text. Titles can contain escaped HTML, which is stripped.
2. Skips the following:
   - titles starting `QuickStats:` (one-chart data items);
   - items older than `CDC_MAX_AGE_DAYS` (30 days);
   - items already in OpenCTI (see the design notes above);
   - items given up on earlier in the life of the process.
3. For an item with no date or title in the feed, reads them from the page itself (at most 50
   such page reads per poll). An item that still has no date is skipped, never stamped with the
   import time.
4. Sends the page URL to the `pdf-renderer` service with the site's content selector,
   `main` (fallbacks `.content`, `#content`), and a list of site chrome to strip.
5. Writes the Report with the PDF attached, then waits `CDC_REQUEST_DELAY` seconds.
6. Sleeps `CDC_POLL_INTERVAL` seconds (3600 by default).

When the feed has no summary, or when a classifier is configured and the feed has no full text,
the connector makes one plain GET of the page: for its meta description and for the article text
sent to the classifier.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the page title when the feed has none) |
| Published | The item's own publish date (UTC) |
| Description | The feed summary, else the page's meta description. Plain text, at most 2,000 characters. |
| Author | Organization "Centers for Disease Control and Prevention" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The page URL (tracking `utm_*` parameters removed) |
| File | `cdc-rendered-<slug>.pdf`; none when the page had no usable article (see below) |
| Report type | `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), the type it returns is written instead, at creation time. |
| Id | `uuid5(NAMESPACE_URL, page URL)` |

No labels, entities, observables or relationships are created. The PDF byline shows the publisher and the date.

## Errors and retries

| Situation | What happens |
|---|---|
| One feed unreachable or unparseable | That feed is skipped; the others are still read. |
| Every feed unreachable | The poll is skipped; the next poll tries again. |
| Dedup lookup fails | The whole poll is skipped, so nothing can be duplicated. |
| pdf-renderer down, busy or timing out | Retried 3 times with backoff; then the poll stops and the remaining items wait for the next poll. Not counted against the item. |
| The site fails for one item (navigation error, HTTP 429/5xx, bot challenge) | Transient: retried on later polls, up to 5 polls in a row, then given up. |
| Page reached but no usable article, URL refused, or PDF over 25 MB | The Report is written without a PDF and a warning is logged. |
| No usable date | The item is skipped for the life of the process. |
| Classifier down or slow | The Report gets `open-source-reporting`; a warning is logged. |
| No item of a poll was already imported | A warning that items may have scrolled off the feed between polls. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override the `cdc:` section of `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `CDC`, `cdc` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CDC_FEED_URL` | `https://tools.cdc.gov/api/v2/resources/media/132599.rss?max=50,https://tools.cdc.gov/api/v2/resources/media/132608.rss?max=50` | One or more feed URLs, comma-separated |
| `CDC_POLL_INTERVAL` | `3600` | Seconds between polls |
| `CDC_REQUEST_DELAY` | `3` | Seconds between items; also the base of the render backoff |
| `CDC_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `CDC_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `CDC_RENDER_RETRIES` | `3` | Render attempts while the renderer is unavailable |
| `CDC_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `CDC_CONFIDENCE` | `50` | |
| `CDC_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `CDC_TLP` | `TLP:CLEAR` | |
| `CDC_AUTHOR_NAME` | `Centers for Disease Control and Prevention` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder. `docker-compose.yml` mounts it
   read-only at `/microservices`; the connector does not start without it. The `pdf-renderer`
   service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Start with `CDC_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.

## Expected volume

- **Each poll:** at most 50 items per feed, of which only those from the last 30 days are in scope. The code notes put the rate at about two MMWR items a week and about five newsroom items a month.
- **First run:** items from the last 30 days only.
- **Load on the site:** one request per feed per poll, one HEAD per new redirector link (cached for the life of the process), one render per new item, and one plain GET per new item when a classifier is configured.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > CDC.
   - *Expect:* active, with "last seen" recent.
2. **Runs complete.** Open the connector's works.
   - *Expect:* a work only for polls that found something new, completed with 0 errors. Idle
     polls open no work, so a quiet source shows few works.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* a line per poll with the item count and created / skipped / failed counts.
   - *Problems:* repeated "Failed to fetch feed", "Dedup lookup failed" or "pdf-renderer
     unavailable".

### The data is right

4. **Fresh items arrive.** Take the newest MMWR report or CDC newsroom release, at least one poll interval old. Search its title
   under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the item's date, the author is
     "Centers for Disease Control and Prevention", the marking is TLP:CLEAR and the external reference is the page URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full page text, readable, without navigation, share bars or related-story
     blocks.
   - A Report without a PDF means the renderer found no usable article (check the log).
7. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next poll writes no Reports for items already imported; one title still
     returns exactly one Report.
9. **Bounded run.** Set `CDC_MAX_REPORTS=1` and restart.
   - *Expect:* at most one new Report per poll.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new Reports while the site has new items | Feed URL changed or unreachable (check the log), or the items are out of scope |
| Reports without a PDF | The page layout changed and the content selector no longer matches, or the site blocks the renderer |
| "Transient failure ... giving up" in the log | The site keeps failing or challenging the renderer for that page |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |
| "posts may have scrolled off the feed" warning | Too many items between polls; lower the poll interval |

## Known limitations

- Health Alert Network (HAN) notices are not covered: their syndication feed no longer works and the listing page is behind bot protection.
- `www.cdc.gov` refuses plain HTTP clients. The PDF is made by the renderer's browser, but the connector's own plain GET of the page (used for the classifier text) is likely to fail, so the classifier usually sees only the title and the feed summary.
- The feeds carry no author, so the PDF byline names the publisher only.
- Items given up on are remembered in memory only; a restart retries them once more.
- An item written without a PDF (no usable article at the time) is never re-rendered later.
- There is no dry-run mode; use `CDC_MAX_REPORTS=3` for a first test.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

Run from this folder, with the shared `microservices/` folder next to it. The tests cover:

- feed formats (RSS, Atom, several feeds merged, one feed failing, all feeds failing);
- scope rules (category allow / deny / keep, URL and title exclusions, the age limit) and the
  site's own scope settings against its real feed sample;
- XML repair (bare ampersands, HTML entities, control characters, invalid UTF-8);
- dates (RFC 2822, ISO, written and relative forms), titles and dates read from the page;
- sitemap, listing and JSON discovery, and redirect resolution;
- link clean-up (https upgrade, `utm_*` removal, allowed hosts);
- dedup by External Reference URL (batched queries, orphan references retried, references
  from other connectors respected, query failures);
- rendering (selectors, byline, retries and backoff, non-PDF payloads, refusals, oversized
  PDFs, site failures as transient);
- descriptions (WordPress trailer removal, page meta description fallback);
- report-type classification (text sources, standalone mode, text never stored);
- whole polls (idle polls write nothing, the cap, one bad item, giving up after 5 polls, a
  renderer outage never giving up, the scroll-off warning, a moving feed across polls).
