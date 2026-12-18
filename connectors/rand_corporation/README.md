# RAND Corporation connector

Imports new publications and commentary from the RAND Corporation, a nonprofit policy research organization, into OpenCTI. Each item becomes one Report with a PDF of the live page attached.

- Source: two Atom feeds on `www.rand.org`: `pubs/new.xml` (new publications) and `pubs/commentary.xml` (commentary). Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 30 minutes by default.
- Output: Report containers only (no entities, observables or relationships).
- Standalone: one `main.py`, not built on the shared connector kit. It uses the shared PDF
  client (`microservices/make_pdf.py`) and, when present, the shared classifier client
  (`microservices/classify_report.py`).

## Expected utility

- **Coverage:** RAND research reports, perspectives, research briefs, dissertations, journal articles and commentary. Topics include national security, defense, health, education, economics and technology policy.
- **Analyst use:** a dated record of RAND output for:
  - background and policy analysis on a topic or region;
  - finding the research behind a policy debate;
  - citing RAND with a preserved copy of the page.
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
- **Two feeds, one stream.** New publications and commentary are separate feeds. They are merged and deduplicated by link, so an item in both becomes one Report.

## What it does

On every poll the connector:

1. Fetches every configured feed (comma-separated in `RAND_CORPORATION_FEED_URL`) and merges the items,
   deduplicated by link. The feeds carry a summary only. The publications feed names each author; the commentary feed names none. Neither feed has categories.
2. Skips the following:
   - items older than `RAND_CORPORATION_MAX_AGE_DAYS` (30 days);
   - items already in OpenCTI (see the design notes above);
   - items given up on earlier in the life of the process.
3. For an item with no date or title in the feed, reads them from the page itself (at most 50
   such page reads per poll). An item that still has no date is skipped, never stamped with the
   import time.
4. Sends the page URL to the `pdf-renderer` service with the site's content selector,
   `main#page-content` (fallback `article.blog`), and a list of site chrome to strip.
5. Writes the Report with the PDF attached, then waits `RAND_CORPORATION_REQUEST_DELAY` seconds.
6. Sleeps `RAND_CORPORATION_POLL_INTERVAL` seconds (1800 by default).

When the feed has no summary, or when a classifier is configured and the feed has no full text,
the connector makes one plain GET of the page: for its meta description and for the article text
sent to the classifier.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the page title when the feed has none) |
| Published | The item's own publish date (UTC) |
| Description | The feed summary, else the page's meta description. Plain text, at most 2,000 characters. |
| Author | Organization "RAND Corporation" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The page URL (tracking `utm_*` parameters removed) |
| File | `rand_corporation-rendered-<slug>.pdf`; none when the page had no usable article (see below) |
| Report type | `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), the type it returns is written instead, at creation time. |
| Id | `uuid5(NAMESPACE_URL, page URL)` |

No labels, entities, observables or relationships are created. The PDF byline shows the publisher, the date and the feed's author.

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

Environment variables override the `rand_corporation:` section of `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `RAND Corporation`, `rand_corporation` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `RAND_CORPORATION_FEED_URL` | `https://www.rand.org/pubs/new.xml,https://www.rand.org/pubs/commentary.xml` | One or more feed URLs, comma-separated |
| `RAND_CORPORATION_POLL_INTERVAL` | `1800` | Seconds between polls |
| `RAND_CORPORATION_REQUEST_DELAY` | `3` | Seconds between items; also the base of the render backoff |
| `RAND_CORPORATION_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `RAND_CORPORATION_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `RAND_CORPORATION_RENDER_RETRIES` | `3` | Render attempts while the renderer is unavailable |
| `RAND_CORPORATION_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `RAND_CORPORATION_CONFIDENCE` | `50` | |
| `RAND_CORPORATION_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `RAND_CORPORATION_TLP` | `TLP:CLEAR` | |
| `RAND_CORPORATION_AUTHOR_NAME` | `RAND Corporation` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder. `docker-compose.yml` mounts it
   read-only at `/microservices`; the connector does not start without it. The `pdf-renderer`
   service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Start with `RAND_CORPORATION_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.

## Expected volume

- **Each poll:** at most the newest items of each feed (about 20 each in the code notes). The code notes put new publications at about two to three a day.
- **First run:** items from the last 30 days that are still in the feeds.
- **Load on the site:** one request per feed per poll, one render per new item, and one plain GET per new item when a classifier is configured.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > RAND Corporation.
   - *Expect:* active, with "last seen" recent.
2. **Runs complete.** Open the connector's works.
   - *Expect:* a work only for polls that found something new, completed with 0 errors. Idle
     polls open no work, so a quiet source shows few works.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* a line per poll with the item count and created / skipped / failed counts.
   - *Problems:* repeated "Failed to fetch feed", "Dedup lookup failed" or "pdf-renderer
     unavailable".

### The data is right

4. **Fresh items arrive.** Take the newest item on the RAND new-publications page, at least one poll interval old. Search its title
   under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the item's date, the author is
     "RAND Corporation", the marking is TLP:CLEAR and the external reference is the page URL.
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
9. **Bounded run.** Set `RAND_CORPORATION_MAX_REPORTS=1` and restart.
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

- For publications, the PDF is the landing page (abstract, key findings, recommendations), not the full research report. The report's own PDF is not downloaded.
- Commentary items carry no author in the feed, so their PDF byline names the publisher only.
- Items given up on are remembered in memory only; a restart retries them once more.
- An item written without a PDF (no usable article at the time) is never re-rendered later.
- There is no dry-run mode; use `RAND_CORPORATION_MAX_REPORTS=3` for a first test.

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
