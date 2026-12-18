# MERICS connector

Imports Reports and Briefs from [MERICS](https://merics.org/en/) (the Mercator Institute for
China Studies), a German research institute on China, into OpenCTI. Each article becomes one
Report with a rendered PDF of the live article page attached.

- Source: the MERICS English sitemap (`/en/sitemap.xml`) and each article page. Public, no
  account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- A self-contained connector (one `main.py`). It uses the shared `microservices/` package for
  the PDF client and the report-type classifier, but not the connector kit.

## Expected utility

- **Coverage:** European analysis of China: Chinese politics and the party-state, economy and
  industrial policy, technology and cyber, foreign and security policy, and EU-China and
  Germany-China relations. Two series are imported: Reports (long-form studies) and MERICS
  Briefs (shorter recurring briefings).
- **Analyst use:**
  - background and expert framing for products on China;
  - a dated record of how a leading European China institute read developments;
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** web pages change. The attached PDF is the article page as it stood when
  imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is policy research for
  reading, search and citation. MERICS's own downloadable publication PDF is not attached.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It adds no
  labels, entities, observables or relationships.
- **One live-page PDF per Report.** Every Report carries the live article page rendered by the
  shared `pdf-renderer` service, the same as other renderer-based connectors. The publisher's
  own PDF is not attached, so every Report has one consistent kind of file.
- **Sitemap, not a feed.** The English sitemap lists every article in one file. The connector
  keeps only Report and Brief URLs.
- **No cursor.** The corpus is small (a few hundred articles), and the site rewrites
  `<lastmod>` whenever an article is edited. A lastmod cursor would be unstable and could skip
  past failed articles. Each poll therefore walks the whole sitemap and checks each URL against
  the graph.
- **Idempotent.** The Report id is derived from the article URL, and it is checked before any
  page is fetched. Anything already present is skipped; anything that failed is tried again on
  the next poll.
- **The page's own date.** The published date comes from the article's date-published field,
  never the import time. A page without one is skipped.
- **Full archive by design.** There is no freshness gate. The first run imports every Report
  and Brief in the sitemap, which is a bounded backfill because the corpus is small.

## What it does

On every poll the connector:

1. Opens a work record and fetches the sitemap. If it fails or cannot be parsed, the work is
   closed in error and the poll ends.
2. Keeps sitemap URLs on the MERICS host whose path is `/en/report/<slug>` or
   `/en/merics-briefs/<slug>`, in sitemap order, without duplicates.
3. For each URL:
   - skips it if a Report with its id already exists (no page fetch);
   - fetches the article page and reads the title (`og:title`, else the first `h1`), the
     description (meta description) and the date (the date-published `time` element);
   - skips it if the page is gone (404/410) or has no title or date;
   - renders the live page through `pdf-renderer`, content `article.content--type-microsite`,
     with share blocks, newsletter and briefing promotions, related content, the table of
     contents, reading time, social links, the header and the footer removed;
   - asks the classifier service for a report type (see below);
   - creates the External Reference and the Report, then attaches the PDF.
4. Waits `MERICS_REQUEST_DELAY` seconds after every article that was not already present.
5. Stops at `MERICS_MAX_REPORTS` new Reports, if set.
6. Closes the work with the counts, then sleeps `MERICS_POLL_INTERVAL` seconds (24 hours by
   default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page's `og:title`, else its first `h1` |
| Published | The article's date-published field (UTC) |
| Description | The page's meta description (or `og:description`), cut on a word at 2,000 characters |
| Author | Organization "MERICS" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `merics-report-rendered-<slug>.pdf` or `merics-merics-briefs-rendered-<slug>.pdf` |
| Report type | From the classifier service when `CRUCIBLE_COLLECTOR_URL` is set; otherwise, or on error, `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Sitemap unreachable, HTTP error or malformed | The work is closed in error; the next poll tries again. |
| Article page 404 or 410 | Skipped as invalid for this poll; nothing is written. |
| Page has no title or no date | Skipped as invalid for this poll; nothing is written. |
| Page HTTP error, network error, or renderer unavailable | The whole article load is retried `MERICS_RENDER_RETRIES` times with a doubling delay (starting at `MERICS_REQUEST_DELAY`, capped at 60 seconds). If all fail, nothing is written and the poll moves on; the article is tried again next poll. |
| Renderer reached but no usable article, or URL blocked | The Report is created without a PDF and a warning is logged. |
| Classifier error or timeout | The Report gets `open-source-reporting`. |
| TLP marking cannot be found at start | The connector refuses to start. |
| Report type cannot be registered at start | A warning only. |
| Any other error during a poll | Logged with a traceback; the work is closed in error; the next poll runs as normal. |

## Settings

Environment variables override `config.yml`. An empty variable falls back to the default.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `MERICS`, `merics` | Connector name and scope |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `MERICS_BASE_URL` | `https://merics.org` | Site root; also sets the accepted host |
| `MERICS_SITEMAP_URL` | empty = `{base_url}/en/sitemap.xml` | Sitemap URL |
| `MERICS_POLL_INTERVAL` | `86400` | Seconds between polls |
| `MERICS_REQUEST_DELAY` | `3` | Seconds between article loads; also the start of the retry backoff |
| `MERICS_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `MERICS_RENDER_RETRIES` | `3` | Attempts per article load |
| `MERICS_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `MERICS_CONFIDENCE` | `50` | |
| `MERICS_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `MERICS_TLP` | `TLP:CLEAR` | |
| `MERICS_AUTHOR_NAME` | `MERICS` | Author Organization |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only, no call made |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`; the connector does not start without
   it. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Start with `MERICS_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it to
   `0` and let the first full run import the archive.
4. No state volume is needed: dedup is read from OpenCTI.

## Expected volume

- **First run:** every Report and Brief in the sitemap, a few hundred articles (about 180
  Reports and 260 Briefs when the connector was written), one render each, 3 seconds apart by
  default.
- **Later polls:** only articles added since the previous poll, usually none or a few.
- **Load on the site:** one sitemap request per poll, plus one page request and one render per
  new article. Existing articles cost one OpenCTI lookup each and no site request.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > MERICS.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "MERICS enumeration run" work per poll, completed without errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Sitemap yielded N in-scope posts" and a "Run complete: X created, Y already
     present, Z invalid, W failed" line.
   - *Problems:* "Sitemap unavailable", or a growing failed count.

### The data is right

4. **Coverage.** Count Reports by the author "MERICS" after the first full run.
   - *Expect:* close to the "in-scope posts" number in the log, minus invalid pages.
5. **Fresh articles arrive.** Open the newest MERICS Report or Brief on the site that is at
   least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
6. **Report fields.**
   - *Expect:* the title matches, the published date matches the date shown on the page, the
     author is "MERICS", the marking is TLP:CLEAR and the external reference is the article
     URL.
7. **PDF.** Open the attached file.
   - *Expect:* the article text without share bars, newsletter boxes, table of contents or
     footer.
8. **Scope.** Check that no Reports exist for other MERICS sections (for example events or
   news pages).
   - *Expect:* only `/en/report/` and `/en/merics-briefs/` URLs.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work reports every earlier article as "already present" and creates
     nothing new.
10. **One per URL.** Search one article title.
    - *Expect:* exactly one Report.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container restarts in a loop | `microservices/` not mounted, or the TLP marking is missing |
| Works closed in error with "Sitemap unavailable" | The sitemap moved or the site is blocking the client |
| "in-scope posts" drops to 0 | The site changed its URL paths for Reports or Briefs |
| Many "invalid" articles | The date-published element changed (`DATE_SELECTOR`) |
| Reports without PDFs | The article container changed (`CONTENT_SELECTOR`) |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |

## Known limitations

- Only the English site and only the Report and Brief series are imported.
- Invalid pages (gone, or no title or date) are not remembered. They are fetched again on
  every poll.
- During a renderer outage, every new article is tried with full retries before the poll
  ends; the poll does not stop early.
- The classifier is sent only the meta description, not the article text, so its report type
  rests on a short summary.
- A Report created without a PDF is not revisited later.
- Edits to an article after import are not picked up: an existing Report is never updated.
- Article pages are read with a browser User-Agent.
- There is no dry-run mode; use `MERICS_MAX_REPORTS=3` for a bounded first run.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

The tests cover:

- the deterministic Report id;
- URL scope (Reports, Briefs, trailing slashes, out-of-scope paths, host from config);
- date parsing and normalization to UTC, and rejected dates;
- description truncation on a word;
- page metadata (title, h1 fallback, date, ignoring dates in related content);
- sitemap filtering, deduplication, HTTP and connection errors and malformed XML;
- rendering through the shared client with the site selectors, and a renderer outage;
- article loading: one page fetch, no native PDF, no usable content, gone pages, server
  errors, missing title or date;
- the retry loop (first try, transient retries, exhaustion, permanent failures not retried);
- Report creation: fields, one live PDF only, the TLP marking on every file, Brief file names,
  no file when there is no PDF;
- per-article outcomes (existing skipped without a fetch, created, failed and invalid write
  nothing);
- startup references (all resolved, missing marking fatal, vocabulary failure a warning);
- the poll counts, a sitemap failure marked as an error, and the report cap counting only
  created Reports.
