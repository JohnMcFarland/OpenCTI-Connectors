# Migration Observatory connector

Imports new briefings, commentaries and reports from the
[Migration Observatory](https://migrationobservatory.ox.ac.uk) at the University of Oxford, an
independent, non-partisan source of data analysis on migration and migrants in the UK, into
OpenCTI. Each article becomes one Report with a PDF of the article attached.

- Source: the site's Yoast sitemaps for briefings, commentaries and reports, then one plain
  request per article page. Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** UK migration data and analysis:
  - briefings: data-led overviews of a topic, revised in place as new figures come out;
  - commentaries, many of them also revised in place;
  - reports.
- **Analyst use:**
  - authoritative numbers and context for UK migration and border questions;
  - background for reporting on migration policy and its effects;
  - sourcing finished products with a citable URL and a preserved copy of the text.
- **Why a PDF:** briefings are rewritten in place. The attached PDF is the edition that stood
  when imported, so a citation can still be checked later.
- **What it is not:** no structured statistics, no entities, no indicators. Charts are
  interactive embeds on the site and are not in the PDF.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not add labels, entities or relationships.
- **Sitemaps, not the API or the feed.** The WordPress REST API does not expose these post
  types, and the RSS feed only carries an old placeholder post. The per-type sitemaps list
  every article with a last-modified date, so they are the reliable source.
- **The edition date is the published date.** Briefings and many commentaries are living
  documents. The page shows the date of its current edition under the title; that date is
  the Report's published date, with JSON-LD `datePublished` (the first edition) as the
  fallback. A minor edit that keeps the shown date does not make a page fresh.
- **One Report per URL.** The Report id is the article URL, so a document revised again
  later is not written a second time.
- **Recent only, no cursor.** Only sitemap entries whose `<lastmod>` falls inside the
  freshness window (`CONNECTOR_MAX_AGE_DAYS`, 7 days) are loaded. There is nothing to
  remember between polls, and there is no archive backfill.
- **Very polite.** The site's robots.txt asks for a 600-second crawl delay, so
  `CONNECTOR_REQUEST_DELAY` is 600 here, between every sitemap and page request and after
  each written Report. The site publishes a few items a month, so a daily poll is enough.
- **Promotions skipped.** Event, webinar, conference and video announcements, vacancies,
  newsletters and podcasts are not analysis. A title and slug regex drops them. An invalid
  regex stops the connector at start.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only the sitemap, page and promotion parts.

## What it does

On every poll the connector:

1. Reads each section sitemap (`<base_url>/<name>-sitemap.xml` for `briefing`, `commentary`
   and `report`), `CONNECTOR_REQUEST_DELAY` seconds apart.
2. Keeps the article entries (section index pages are dropped) whose `<lastmod>` is within
   `CONNECTOR_MAX_AGE_DAYS`. An entry with no usable `<lastmod>` is kept.
3. Loads each kept page, oldest first, `CONNECTOR_REQUEST_DELAY` seconds apart, and reads:
   - the title (the title block's `<h1>`, else `og:title`);
   - the edition date under the title, else JSON-LD `datePublished`;
   - the description (`og:description`);
   - the authors (the people links in the "by ..." line);
   - the body (`<article>`, without scripts, chart embeds, forms and share widgets).
4. Skips the following:
   - pages that failed to load;
   - promotion posts matching `MIGRATION_OBSERVATORY_PROMO_EXCLUDE`;
   - pages with no date or an edition date older than `CONNECTOR_MAX_AGE_DAYS`;
   - articles already in OpenCTI.
5. For each remaining article, sends the body HTML to the shared `pdf-renderer` service
   (`POST /render/html`) with the title, authors, date and URL. If the body has under 200
   characters of text, the PDF is made from the title and description with the note
   "Article body not available from source".
6. Writes the Report with the PDF attached and queues it for classification, then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
7. Sleeps `CONNECTOR_POLL_INTERVAL` seconds (24 hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The article title (the URL slug when the page has none) |
| Published | The edition date shown under the title, else JSON-LD `datePublished` (UTC) |
| Description | The page's `og:description` (else its meta description). At most 2,000 characters. |
| Author | Organization "Migration Observatory" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `migobs-<slug>.pdf`; the PDF byline names the article's authors |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| One section sitemap fails | Logged; the other sections are still read. |
| Every sitemap fails | The poll is skipped; the next poll tries again. |
| One article page fails | That article is skipped this poll and tried again next poll while its `<lastmod>` is in the window. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Account cannot update Reports | The classify worker does not start; jobs stay queued. |
| TLP marking not found | The connector refuses to start. |
| Invalid `MIGRATION_OBSERVATORY_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `600` | Seconds between sitemap and page requests and after each written Report (robots.txt crawl delay) |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and the sitemap window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Migration Observatory` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts when it falls back |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `MIGRATION_OBSERVATORY_BASE_URL` | `https://migrationobservatory.ox.ac.uk` | |
| `MIGRATION_OBSERVATORY_SECTIONS` | `briefing,commentary,report` | Sitemap names to read (`<name>-sitemap.xml`) |
| `MIGRATION_OBSERVATORY_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on the title and the slug (hyphens as spaces); `off` turns it off; empty = the default |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project.
   `docker-compose.yml` mounts it read-only at `/microservices` and mounts `./state` for the
   classify queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`. With the 600-second delay, a first poll with several pages takes hours.
4. Memory limit: 512 MB.

## Expected volume

- **Rate:** the site publishes a few items a month, so most daily polls write nothing or one
  Report.
- **Each poll:** 3 sitemap requests plus one page request per entry modified in the last 7
  days, 10 minutes apart. Pages are loaded before the already-imported check, so an article
  stays in the daily load list for 7 days after its last change.
- **First run:** articles modified and dated within the last 7 days.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Migration Observatory.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work a day, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Sitemap reachable: N 'briefing' entries" at start, then a cycle line such as
     "N sitemap entries in briefing,commentary,report, M inside the 7-day window loaded".
   - *Problems:* "Failed to read sitemap", "article page unavailable", renderer errors.

### The data is right

4. **Fresh articles arrive.** Open a commentary published on the site in the last few days,
   at least one day old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the date shown under the title, the
     author is "Migration Observatory", the marking is TLP:CLEAR and the external reference
     is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the article text with the authors in the byline, without share widgets.
   - Charts are missing by design (interactive embeds).
7. **Promotions skipped.** Find an event or webinar post in a section sitemap.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for articles already imported.
10. **Revised briefing.** When a briefing already in OpenCTI is revised on the site:
    - *Expect:* no second Report; the existing Report and PDF keep the earlier edition.
11. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI. It loads pages
      with the full delay, so it is slow.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a day | Container stopped or crashing at start (bad promo regex, marking not found) |
| Works complete, but no new Reports while the site has new articles | Sitemap names changed, or the page layout changed so no date is found (skipped as undated) |
| Reports with summary-only PDFs | The `<article>` element moved or is empty |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles last changed more than 7 days before the first run are
  never imported.
- A revised edition of a document already in OpenCTI is not captured. The Report keeps the
  first imported edition.
- Pages are loaded before the dedup check, so every in-window entry costs one page request
  and 10 minutes of delay each poll, even when it is already imported.
- An entry whose `<lastmod>` is in the window but whose shown edition date is older is loaded
  and then skipped as stale.
- Press releases, charts, people and project pages are not read.
- Charts and other interactive embeds are removed from the PDF.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live sitemaps and pages, writes nothing
```

The tests cover:

- the window, date and section helpers, the section index check and sitemap parsing;
- parsing an article page: title, edition date, description, authors and body cleaning;
- the promotion rule, and refusing to start on a bad regex;
- reading the sitemaps and the skip reasons;
- one or every section sitemap failing;
- one article end to end.

The end-to-end test imports `microservices/test_report_connector.py`, which is not in the
published repository, so that test fails until the file is added.
