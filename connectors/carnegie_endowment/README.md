# Carnegie Endowment for International Peace connector

Imports new research articles from the [Carnegie Endowment for International
Peace](https://carnegieendowment.org), a global think tank on international affairs and public
policy, into OpenCTI. Each article becomes one Report with a PDF of the article attached.

- Source: the research sitemap (`/sitemaps/research-0.xml`) and the article pages, public, no
  account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** policy research and commentary on international affairs, security and public
  policy, across regions and topics. The connector reads English articles only.
- **Analyst use:** keeps a searchable, dated record of what Carnegie published and when. This
  is useful for:
  - strategic and regional background for geopolitical assessments;
  - expert views on policy choices and their likely effects;
  - timelines and citable sourcing for finished products, including the publisher's own
    full-text PDF when there is one.
- **Why a PDF:** pages change or move. The attached PDF is the article as it stood when
  imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source analysis
  for reading, search and citation. Entity extraction, if wanted, is left to enrichment
  downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships.
- **The sitemap is the only list.** The site has no RSS feed, so the research sitemap is the
  enumeration surface.
- **Read only the window.** Only sitemap entries whose `<lastmod>` falls inside the freshness
  window are loaded. An article cannot be published after it was last modified, so an older
  entry could never pass the gate. The Report id check makes re-reading the window safe, so no
  cursor is kept.
- **English only.** Language versions under `/ru/`, `/zh/`, `/ar/`, `/fr/` and `/hi/` are copies
  of English articles and are dropped.
- **Metadata from the page.** Title, description, author and date come from the page's
  structured data (JSON-LD), Open Graph and citation tags, in that order. The body comes from
  the first content container that holds text, so related-content cards never stand in for a
  short article.
- **Point to the publisher's PDF.** When an article links its own full-text PDF, that URL is
  added as a second External Reference, so the authoritative version is one click away.
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only what is
  specific to Carnegie.

## What it does

On every poll the connector:

1. Fetches the research sitemap and keeps the English entries.
2. Keeps entries whose `<lastmod>` is inside the last `CONNECTOR_MAX_AGE_DAYS` days (7). An
   entry without a usable `lastmod` is kept when the `/YYYY/MM/` month in its URL is inside the
   window, or when the URL has no month.
3. Loads each of those article pages with a plain HTTP client, `CONNECTOR_REQUEST_DELAY`
   seconds apart, and reads its metadata, body and native PDF link.
4. Skips the following:
   - articles whose page could not be loaded (retried next poll);
   - articles with no date, or published more than `CONNECTOR_MAX_AGE_DAYS` ago. When the page
     has no date, the first day of the URL month is used;
   - articles already in OpenCTI.
5. For each remaining article, sends the cleaned body HTML (navigation, scripts, iframes, share
   buttons and related content removed) to the shared `pdf-renderer` service. If the body has
   under 200 characters of text, the PDF is made from the title and description with the note
   "Article body not available from source."
6. Writes the Report with the PDF attached and queues it for classification, then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
7. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title (JSON-LD headline, then Open Graph, then `<title>`; the URL slug when none) |
| Published | `article:published_time`, else `citation_publication_date`, else JSON-LD `datePublished`; else the first day of the URL month |
| Description | The page description, at most 2,000 characters |
| Author | Organization "Carnegie Endowment for International Peace" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External references | The article URL ("Source article on carnegieendowment.org"); the publisher's full-text PDF on `assets.carnegieendowment.org` when the page links one |
| File | `carnegie-<slug>.pdf`, with the article's authors on the byline |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Sitemap unreachable or unparseable | The poll is skipped; the next poll tries again. |
| One article page fails to load (network error or non-200) | That article is skipped; it is tried again next poll while its `lastmod` is in the window. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped; the next poll tries it again. |
| An OpenCTI error while writing | The run ends and its work is closed in error; the next poll retries. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| The account cannot update Reports | The classify worker does not start; jobs stay queued. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Carnegie Endowment for International Peace`, `carnegie_endowment` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between article page loads, and between articles written |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate, and the sitemap window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Carnegie Endowment for International Peace` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `CARNEGIE_ENDOWMENT_BASE_URL` | `https://carnegieendowment.org` | Site root; the sitemap is `{base}/sitemaps/research-0.xml` |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project.
   `docker-compose.yml` mounts it read-only at `/microservices` and mounts `./state` for the
   classify queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** one sitemap request, then one page request for every English entry modified in
  the last 7 days, already-imported ones included. New Reports are the articles published in
  that window and not yet in OpenCTI.
- **First run:** the articles published in the last 7 days.
- **Load on the site:** the sitemap plus the window's article pages, 2 seconds apart.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Carnegie Endowment for International Peace.
   - *Expect:* active, with "last seen" within a day.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per day, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Fetched N items; X English sitemap entries, Y inside the 7-day window loaded"
     and a "Run complete" line.
   - *Problems:* "Failed to read research sitemap", many "article page unavailable", or
     renderer errors.

### The data is right

4. **Fresh articles arrive.** Take an English research article on carnegieendowment.org from
   the last few days. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "Carnegie Endowment for International Peace", the marking is TLP:CLEAR and the first
     external reference is the article URL.
6. **Publisher PDF.** Open a Report for an article whose page links a full-text PDF.
   - *Expect:* a second external reference to the PDF on `assets.carnegieendowment.org`.
7. **PDF.** Open the attached file.
   - *Expect:* the article body with the authors on the byline, without share buttons or
     related-content cards.
8. **No translations.** Look for a `/ru/` or `/zh/` version of a recent article.
   - *Expect:* no Report for it.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for articles already imported.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a day | Container stopped or crashing at start (check the log) |
| "0 inside the window loaded" for days | Sitemap moved, renamed or stopped updating `lastmod` |
| Summary-only PDFs | The page layout changed and no content selector matches |
| Reports dated to the first of a month | The page lost its date metadata; the URL month was used |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- Only `research-0.xml` is read. If the site splits its research sitemap into more files, the
  others are not read.
- Every poll reloads every article page modified inside the window, including ones already in
  OpenCTI, because the page is read before the dedup check.
- When the page has no date, the first day of the URL month is used. That date can be weeks
  early, and it can make a new article look stale.
- The publisher's PDF is only referenced, not downloaded or attached.
- Language versions are dropped by URL prefix only; a new language prefix would be imported.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live site, writes nothing
```

The tests cover:

- the language filter and the date from the URL month;
- page date formats;
- the window by `lastmod`, then by URL month;
- page metadata, body and the publisher PDF link;
- the JSON-LD date fallback and a page with no body;
- related-content cards never beating a short body;
- loading only English entries inside the window;
- a sitemap failure;
- a run that writes a new article and skips a failed page and a stale one.
