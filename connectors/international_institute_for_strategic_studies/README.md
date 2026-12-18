# International Institute for Strategic Studies connector

Imports new analysis and publications from the [International Institute for Strategic
Studies](https://www.iiss.org) (IISS), a defense and security think tank, into OpenCTI. Each
article becomes one Report with a PDF of the article attached.

- Source: the site's XML sitemap (`/sitemap.xml`) for discovery, and the article pages,
  opened in a headless browser. Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** the sections `/online-analysis/`, `/publications/` and `/research/`: defense
  and military analysis, regional security, armed conflict, arms control, defense economics
  and geopolitics.
- **Analyst use:** a dated record of what the institute published, for:
  - background on military capabilities, regional security and conflicts;
  - strategic context for threat and country assessments;
  - sourcing finished products with a citable URL and a preserved copy of the text.
- **Why a PDF:** pages change, move or go behind a paywall. The attached PDF is the article as
  it stood when imported.
- **What it is not:** no indicators and no structured data. Paywalled content is never
  imported. Entity extraction, if wanted, is left to enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It adds no
  labels, entities or relationships.
- **The sitemap finds articles.** The site has no usable feed, so the sitemap (and its child
  sitemaps, up to 3 levels) is the list of pages. It is read with a plain HTTP client.
- **A browser only where needed.** Article pages need a real browser to load. They are opened
  in headless Chromium, in a child process with a hard time limit, so a stuck browser can
  never hold the poll loop. The browser only fetches; the shared `pdf-renderer` makes the PDF
  from the cleaned article body.
- **Open as few pages as possible.** A page is opened only if it can be inside the freshness
  window, judged by its sitemap `lastmod` and the year and month in its URL. At most 50 pages
  are opened per run, newest change first.
- **Never work around bot protection.** If the site refuses the sitemap or the pages, the
  connector stops trying and records the run in OpenCTI as a work in error with the reason.
  Without that, a blocked source would look the same as an idle one.
- **Recent only.** A freshness gate (7 days) keeps the connector to new reporting. There is no
  archive backfill.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI
  is skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, the cap, the run
  loop and dry runs. This connector holds only what is specific to IISS.

## What it does

On every poll the connector:

1. Reads `/sitemap.xml` and follows the child sitemaps on the same host (up to 3 levels,
   pausing between them).
2. Keeps URLs under `/online-analysis/`, `/publications/` or `/research/` whose `lastmod` or URL
   month can be inside `CONNECTOR_MAX_AGE_DAYS`. A URL with neither date is left out.
3. Opens the newest 50 of those pages in headless Chromium, `CONNECTOR_REQUEST_DELAY` seconds
   apart, retrying navigation errors with a growing wait. The first page that answers with
   bot protection (HTTP 401/403/429/503 or a challenge page) ends the browser run.
4. From each page takes the title (`og:title`, `h1`, `<title>`), the date
   (`article:published_time`, the first `<time>`, or the `lastmod` when it falls in the URL's
   month), the description and the article body (site chrome removed).
5. Skips the following:
   - pages that could not be read or that redirected to another site;
   - paywalled pages;
   - promotional posts matching `IISS_PROMO_EXCLUDE` (events, calls for papers, vacancies,
     sales);
   - pages with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - pages with no article body;
   - articles already in OpenCTI.
6. Sends the article HTML to the `pdf-renderer` service. A body under 200 characters becomes a
   short PDF of the description with the note "Article body not available from source".
7. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds.
8. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title, without a trailing "- IISS" |
| Published | The article's date (UTC) |
| Description | `By <author>. [<series>] <page description>`, where the series is the second part of the URL path. At most 2,000 characters. |
| Author | Organization "International Institute for Strategic Studies" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL ("Source article on iiss.org") |
| File | `iiss-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Sitemap refused by bot protection, unreachable or not XML | No article URLs: the run is recorded as a work in error with the reason; the next poll tries again. |
| A child sitemap fails | Logged as a warning; the URLs that could be read are used. |
| Every page opened fails | The run is recorded as a work in error. |
| One page fails or is blocked | That page is skipped; it is tried again on the next poll while it is still recent. Pages after a blocked one are not opened in that run. |
| Browser process hangs | It is ended at its time limit; pages finished before that are kept. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Invalid `IISS_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (the kit default is 3600; `config.yml` sets 86400) |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between page loads and between written articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; 0 or an invalid value means 7 |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `International Institute for Strategic Studies` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `IISS_BASE_URL` | `https://www.iiss.org` | Site root |
| `IISS_PLAYWRIGHT_NAV_TIMEOUT` | `60000` | Browser navigation timeout, in milliseconds |
| `IISS_RENDER_RETRIES` | `3` | Navigation tries per page |
| `IISS_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on the title; `off` turns it off |

Older versions read `IISS_*` names for the poll interval, delay, cap, confidence, type, TLP and
author. These are ignored now; use the kit names.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. The image is built on the Playwright base image, which ships Chromium. `init: true` in the
   compose file reaps browser processes left behind by an ended child.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 2 GB, because Chromium runs in the container.

## Expected volume

- **Each poll:** one sitemap read (the index and its children), then at most 50 browser page
  loads. Only pages changed recently are opened, so most polls open far fewer.
- **Reports per poll:** the articles of the last 7 days not yet in OpenCTI; a typical daily
  run writes a handful.
- **First run:** only articles from the last 7 days.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > International Institute for Strategic
   Studies.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per day, completed with 0 errors.
   - A work in error with "Source not read: ..." means the site refused or failed; read the
     reason first.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* a line with the sitemap article count, pages opened and pages failed.
   - *Problems:* "refused by the site's bot protection", "browser process ended after ...
     seconds", renderer errors.

### The data is right

4. **Fresh articles arrive.** Take an online-analysis article on iiss.org from the last few
   days, at least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "International Institute for Strategic Studies", the marking is TLP:CLEAR and the
     external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, readable, without navigation, cookie banners or share
     buttons.
   - A PDF with only a summary and the note "Article body not available from source" means
     the body selectors did not match.
7. **Paywall and promotions.** Find a members-only page or an event post from the last week.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next run counts imported articles as "already present" and writes none
     again.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Daily works in error, "Source not read" | The site's bot protection refuses the sitemap or the pages |
| Works complete, "pages failed" high | Navigation timeouts, or the browser is blocked partway through |
| Works complete, no new Reports while the site has new articles | Sitemap `lastmod` not updated, or pages without a parseable date |
| Summary-only PDFs | The page layout changed and the content selectors no longer match |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- Only the three sections are covered. Other site sections, events and podcasts are not.
- Paywalled content is skipped, not imported in part.
- Paywall detection looks for marker words in headings and gate blocks. A heading that
  happens to use one of those words ("access denied", "members only") skips a real article.
- If more than 50 pages changed inside the window (for example after a site-wide `lastmod`
  update), only the 50 newest are opened that run; the rest wait for later runs.
- One blocked page ends the browser run for the remaining pages of that poll.
- A page with no date of its own and a `lastmod` outside its URL month is skipped as undated.

## Tests

```
python -m pytest -q test_main.py      # offline; no network, no browser
python main.py --dry-run              # reads the site, writes nothing
```

The tests cover:

- date parsing and the unchanged Report id;
- a run that writes one Report, and an article already present that is not rendered again;
- a blocked source recorded as a work in error, and every page failing as an error;
- an empty sitemap as an error, while no new articles is not one;
- sitemap indexes and invalid XML;
- the skip reasons, an off-site redirect and the paywall check;
- page loading in the browser child, its time limit and failure, and reading its output;
- the section scope and the freshness window from `lastmod` and the URL month;
- page parsing, and `lastmod` used as a date only when it matches the URL month.
