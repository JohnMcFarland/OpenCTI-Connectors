# Organized Crime and Corruption Reporting Project connector

Imports new English articles from the
[Organized Crime and Corruption Reporting Project](https://www.occrp.org) (OCCRP), an
investigative journalism network, into OpenCTI. Each article becomes one Report with a PDF of
the article attached.

- Source: the OCCRP XML sitemaps (`/sitemap.xml` and its `sitemap_articles_N.xml` files), then
  one plain request per article page. Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** investigative reporting on organized crime, corruption, money laundering,
  sanctions evasion, kleptocracy and illicit trade, worldwide, plus OCCRP's shorter news
  items. English articles only.
- **Analyst use:** keeps a searchable, dated record of what OCCRP published and when. This is
  useful for:
  - background on criminal networks, corrupt officials, shell companies and their enablers;
  - due diligence and adverse-media checks on people and companies;
  - context for financial-crime, sanctions and supply-chain assessments;
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** investigations get updated, and pages move in redesigns. The attached PDF is
  the article as it stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured data on the people or companies named.
  It is investigative reporting for reading, search and citation. Entity extraction, if
  wanted, is left to enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not interpret the article or add labels, entities or relationships of its own.
- **Sitemaps, read in full, every poll.** The sitemaps are the complete list of articles.
  Every poll reads the index and every article sitemap and takes the English URLs whose
  `lastmod` is inside the freshness window. No position is kept between polls, because a
  saved position runs off the end of the list once the archive has been walked, after which
  nothing new would ever be read.
- **A cap against archive crawls.** At most 100 article pages are loaded per poll, newest
  `lastmod` first, so a site-wide `lastmod` refresh cannot turn into a crawl of the archive.
- **Body from the page, PDF from the body.** One plain request per article gives the title,
  description, publish date and body. The cleaned body is sent to the shared renderer, so the
  connector needs no browser.
- **No headline-only PDFs.** A page with fewer than 100 words of body is not written. It is
  logged and tried again at the next poll. Many such pages are the sign that the page template
  changed or that the body now needs a browser.
- **Reporting only.** Announcement, event and job sections, and OCCRP's own fundraising,
  hiring and event posts (a title/slug rule that can be changed in settings), are skipped. A
  bad rule stops the connector at start instead of silently matching nothing.
- **Recent only.** A freshness gate (7 days) on the page's own publish date keeps the
  connector to new reporting. There is no archive backfill.
- **Idempotent.** The Report id is derived from the article URL (the same id earlier versions
  wrote). An article already in OpenCTI is skipped before any PDF is made.
- **Polite.** The site's robots.txt asks for 1 second between requests, which is the default
  delay between every sitemap, page and article.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only what is specific to OCCRP.

## What it does

On every poll the connector:

1. Reads `/sitemap.xml` and every `sitemap_articles_N.xml` it lists
   (`CONNECTOR_REQUEST_DELAY` seconds apart). One failed sub-sitemap is passed over.
2. Keeps URLs under `/en/`, outside the announcement, event and job sections, whose `lastmod`
   is inside the freshness window. Sorts them newest first and keeps at most 100.
3. Loads each of those article pages (one plain GET, `CONNECTOR_REQUEST_DELAY` seconds apart)
   and reads:
   - the title (`og:title`, else the page heading, else `<title>`);
   - the description (`og:description`, else the meta description);
   - the publish date (the page's date element, else `article:published_time`, else JSON-LD
     `datePublished`);
   - the body (the article content block, without navigation, sidebars, related articles,
     newsletter and share blocks).
4. Skips the following:
   - pages that failed to load or have no title;
   - posts whose title or slug matches `ORGANIZED_CRIME_CORRUPTION_REPORTING_PROMO_EXCLUDE`;
   - items with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - pages with fewer than 100 words of body;
   - articles already in OpenCTI.
5. For each remaining article, sends the body HTML to the shared `pdf-renderer`
   (`POST /render/html`).
6. Writes the Report, attaches the PDF, queues the report-type job, then waits
   `CONNECTOR_REQUEST_DELAY` seconds before the next item.
7. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title |
| Published | The article's publish date from the page (UTC) |
| Description | The page's `og:description`. At most 2,000 characters. |
| Author | Organization "Organized Crime and Corruption Reporting Project" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL as listed in the sitemap ("Source article on occrp.org") |
| File | `occrp-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type from the article text. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Sitemap index unreachable or unparseable | The poll is skipped; the next poll tries again. |
| One article sitemap fails | It is passed over; the others are read. If none can be read, the poll is skipped. |
| An article page fails | That article is skipped this poll and tried again next poll. |
| A page has fewer than 100 words of body | Not written; a warning gives the count; tried again next poll. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped; tried again next poll. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Invalid `ORGANIZED_CRIME_CORRUPTION_REPORTING_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `1` | Seconds between requests and between articles (robots.txt crawl delay) |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate, used for both `lastmod` and the publish date (environment only) |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Organized Crime and Corruption Reporting Project` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume) |
| `ORGANIZED_CRIME_CORRUPTION_REPORTING_BASE_URL` | `https://www.occrp.org` | |
| `ORGANIZED_CRIME_CORRUPTION_REPORTING_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on the title and the URL slug (hyphens read as spaces); `off` turns it off; an empty value falls back to the default |

Older versions read `ORGANIZED_CRIME_CORRUPTION_REPORTING_POLL_INTERVAL`, `_REQUEST_DELAY`,
`_MAX_REPORTS`, `_CONFIDENCE`, `_REPORT_TYPE`, `_TLP` and `_AUTHOR_NAME`. These are ignored
now; use the kit names.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Keep the `./state` volume: it holds the classify queue.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** the sitemap index and every article sitemap, then up to 100 article pages
  (the English URLs changed in the last 7 days). New Reports are the articles published since
  the previous poll.
- **First run:** every English article published in the last 7 days, within the 100-page
  cap.
- **Load on the site:** all sitemaps plus up to 100 article pages per poll, 1 second apart.
  Pages are loaded before the "already present" check, so already imported articles still
  cost one request each while their `lastmod` stays inside the window.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Organized Crime and Corruption Reporting
   Project.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "... poll" work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Fetched N items; recent in sitemaps: N, pages failed: F, without a body: T",
     then "Run complete: ...".
   - *Problems:* "Failed to fetch sitemap", "No article sub-sitemap could be read", or a high
     "without a usable body" count.

### The data is right

4. **Fresh articles arrive.** Open the newest English article on occrp.org that is at least
   one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "Organized Crime and Corruption Reporting Project", the marking is TLP:CLEAR and the
     external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, without navigation, sidebars or related-article blocks.
7. **Skips.** Find a job, event or "support OCCRP" post.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within a few minutes
     of import.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work counts the imported articles as "already present". Searching one
     article title still returns exactly one Report.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write or skip and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a day | Container stopped or crashing at start (check the log, e.g. a bad promo regex) |
| Works complete, but nothing created and many "without a body" | The page template changed, or the body is now loaded by script and needs a browser |
| Works complete, but nothing created and many "stale/undated" | The page's date element changed and no other date source is found |
| "100 recently changed articles" warnings every day | A site-wide `lastmod` refresh; the newest 100 are still read |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- English only: articles in other languages are not read.
- Every poll re-reads every article sitemap and up to 100 pages, even when nothing is new.
- If more than 100 English URLs change in 7 days, the oldest changes are not read.
- The Report is written before the PDF is attached. If the attach call fails, the Report stays
  without a PDF and later polls count it as present, so it is not retried.
- `CONNECTOR_MAX_AGE_DAYS` is read from the environment only. A value of 0 or less means the
  default (7), not "no limit".

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live site, writes nothing
```

The tests cover:

- the Report id, which matches earlier versions;
- date parsing and the page date sources;
- sitemap parsing;
- the sitemap walk: only recent English articles, no stall at the end of the sitemaps, the
  100-page cap and sitemap failures;
- body extraction, including joining blocks, dropping page furniture and falling back past a
  thin container;
- the skip rules and the promotion setting;
- a full run through the kit with a fake OpenCTI.

The full-run test imports `microservices/test_report_connector.py`, which is not in this
repository, so that one test fails here; the others pass.
