# ScienceDaily connector

Imports the release corpus of [ScienceDaily](https://www.sciencedaily.com), a science news site
that republishes research press releases from universities, institutes and journals, into
OpenCTI. Each article becomes one Report with a PDF of the article page attached. It walks the
whole archive, oldest year first, and then keeps up with new releases.

- Source: the ScienceDaily XML sitemaps (`/sitemap-index.xml` and the gzipped yearly
  `sitemap-releases-YYYY.xml.gz` files), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- A standalone connector, not built on the shared connector kit. It renders PDFs itself with
  headless Chromium (Playwright) and uses the shared `microservices/` package for the PDF
  helper and the report-type classifier client.

## Expected utility

- **Coverage:** research news across every science field: health and medicine, biology,
  environment and climate, physics, space, chemistry, computing and engineering, and the
  social sciences. Every topic is collected; the sitemaps carry no topic.
- **Analyst use:** keeps a searchable, dated record of published research findings. This is
  useful for:
  - background on new technologies, biomedical findings and environmental research;
  - early signals in science and technology fields (for example biotech, materials, energy
    and AI research);
  - sourcing finished products with a citable URL and a preserved copy of the release.
- **Why a PDF:** releases are edited or moved. The attached PDF is the page as it stood when
  imported, figures, source institution and journal reference included.
- **What it is not:** no indicators and no structured threat data, and most of the corpus has
  no security relevance. It is science news for reading, search and citation. ScienceDaily
  restates other people's research; the original paper remains the primary source.

## Design philosophy

- **Container-only.** The connector creates Report containers and nothing else. Research news
  has no extractable threat entities, so a container is the right shape, and it keeps the
  connector purely additive however large the corpus grows.
- **Sitemaps, because they are complete.** The site has no content API, and its RSS feeds show
  only a rolling window of recent items per topic. The yearly release sitemaps are the only
  complete list of articles.
- **One cursor for backfill and steady state.** The connector walks the years oldest first,
  behind a saved cursor (year, position). The cursor moves after every article, so an
  interrupted backfill resumes within an article or two. Once it reaches the newest year,
  each poll re-reads that year and picks up what was appended, and it rolls on to a new
  year's sitemap when one appears. One code path covers both.
- **The graph is the safety net.** Before rendering, each URL is checked for an existing
  External Reference. The cursor makes the walk efficient; the lookup keeps it idempotent if
  the cursor state is lost.
- **Date from the URL.** The publication date is encoded in the release URL
  (`/releases/YYYY/MM/<YYMMDDHHMMSS>.htm`), so no request is needed for it. The title and
  description are read from the article page in the browser.
- **Skip, do not fake.** A render that fails all retries is logged and skipped; no Report is
  written without its PDF.
- **Report, never Incident Response.** ScienceDaily content is a third-party assertion, so it
  is filed as an external Report. No Sightings are created.
- **Medium confidence.** ScienceDaily is a secondary aggregator of press releases, not
  original analysis, so a single blanket confidence of 50 is used.
- **Bounded memory.** The browser is restarted every 50 renders, and the container has a
  memory limit, so a long backfill does not grow without bound on a host shared with
  Elasticsearch.

## What it does

At startup the connector resolves the author and marking and checks that the sitemap index is
reachable and lists yearly release sitemaps. Then, on every poll, it:

1. Reads the sitemap index and lists the yearly release sitemaps, oldest first, from
   `SCIENCEDAILY_BACKFILL_START_YEAR` on (all years when it is 0).
2. Reads the saved cursor (year, position); with no state, it starts at the oldest year.
3. For each year from the cursor on, downloads and unzips that year's sitemap and takes every
   `/releases/` URL, in file order. For each URL from the cursor position:
   - if an External Reference with that URL already exists, it moves the cursor on and
     continues;
   - otherwise it renders the page to PDF with headless Chromium (A4, page footer with the URL
     and import time), then loads the page a second time to read the title and description,
     retrying up to `SCIENCEDAILY_RENDER_RETRIES` times with growing waits;
   - writes the Report, attaches the PDF, saves the cursor and waits
     `SCIENCEDAILY_REQUEST_DELAY` seconds.
4. Stops when `SCIENCEDAILY_MAX_REPORTS` new Reports have been written, or at the end of the
   newest year.
5. Closes the work item with the counts, then sleeps `SCIENCEDAILY_POLL_INTERVAL` seconds (24
   hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title without the trailing " - ScienceDaily"; the URL slug when there is none |
| Published | From the URL: year and month from the path, day and time from the file name, taken as UTC. The first of the month when the file name is malformed. |
| Description | The page's meta description, else `og:description` |
| Author | Organization "ScienceDaily" |
| Marking | TLP:CLEAR on the Report (the attached file carries no marking of its own) |
| Confidence | 50 |
| External reference | Source "ScienceDaily", the article URL, "Source article on sciencedaily.com" |
| File | `sciencedaily-<slug>.pdf` |
| Report type | `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), it is called once before the Report is written, with the title and description; its answer becomes the type. |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Sitemap index unreachable, or without yearly sitemaps, at startup | The connector refuses to start (exits after 10 seconds; Docker restarts it). |
| TLP marking not found at startup | The connector refuses to start. |
| Sitemap index or a yearly sitemap fails during a poll | The poll ends with an error in the log. Its work item is not closed. The cursor keeps its last saved place, so the next poll resumes there. |
| A page fails to render after all retries (timeout, bot challenge) | Logged and skipped; the cursor moves past it, so it is never revisited. |
| Classifier down or timing out | The Report keeps `open-source-reporting`. |
| No date can be read from the URL | The import time is used as the published date, with a warning. |
| Any other error in a poll | Logged; the next poll runs as normal. |

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `ScienceDaily` | |
| `CONNECTOR_SCOPE` | `sciencedaily` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `SCIENCEDAILY_BASE_URL` | `https://www.sciencedaily.com` | Site root |
| `SCIENCEDAILY_POLL_INTERVAL` | `86400` | Seconds between polls |
| `SCIENCEDAILY_REQUEST_DELAY` | `2` | Seconds between articles and between yearly sitemaps; also the first retry wait |
| `SCIENCEDAILY_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `SCIENCEDAILY_BACKFILL_START_YEAR` | `0` | Earliest year to collect; 0 = the oldest year in the sitemap |
| `PLAYWRIGHT_NAV_TIMEOUT` | `60000` | Page load timeout in milliseconds |
| `SCIENCEDAILY_RENDER_RETRIES` | `3` | Render attempts per article |
| `SCIENCEDAILY_CONFIDENCE` | `50` | |
| `SCIENCEDAILY_REPORT_TYPE` | `open-source-reporting` | Type used when no classifier answers |
| `SCIENCEDAILY_TLP` | `TLP:CLEAR` | Must exist on the platform |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. The connector imports the shared `microservices/` package at start, but neither the
   `Dockerfile` nor `docker-compose.yml` provides it. Mount the shared folder read-only at
   `/microservices` in your `docker-compose.override.yml` (as the other connectors do with
   `../microservices:/microservices:ro`), or the container exits at start with an import
   error.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build with `docker compose up -d --build`. The image is the Playwright Python image, which
   ships Chromium.
4. Run a bounded test with `SCIENCEDAILY_MAX_REPORTS=3` first. Decide how far back to go with
   `SCIENCEDAILY_BACKFILL_START_YEAR` before you set `SCIENCEDAILY_MAX_REPORTS=0`.
5. Memory limit: 2 GB (Chromium). Tune it to the host.

## Expected volume

- **Full backfill:** the code notes put the whole corpus at about 300,000 articles, one PDF
  render each. The 2-second delay alone adds up to about a week, before render time, and every
  article adds a PDF to OpenCTI's file storage. Most of it is general science with no security
  relevance.
- **Steady state:** each poll re-reads the current year's sitemap and does one External
  Reference lookup per URL from the cursor on, then renders the new releases (tens a day).
- **Narrowing it down:** set `SCIENCEDAILY_BACKFILL_START_YEAR` (for example to a recent year)
  to skip the older archive.
- **Load on the site:** one sitemap request per year walked per poll, plus two page loads per
  new article (render and metadata).

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > ScienceDaily.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "ScienceDaily enumeration run" work per poll, completed with the message
     "Run complete: N created, M already present, F failed (render)."
   - A work that never completes means the poll stopped on a sitemap error (see the log).
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Sitemap index reachable: N release years available." at startup, then
     "Resuming at year=..., url_index=..." and "Year YYYY: N articles; starting at index I."
   - *Problems:* "Render attempt 3/3 failed", "Cloudflare challenge interstitial detected", or
     a fatal start.

### The data is right

4. **Cursor progress.** Compare the "Resuming at" line of two polls.
   - *Expect:* the year or index moves forward between polls during the backfill.
5. **Report fields.** Open a recent Report.
   - *Expect:* the title matches the page without " - ScienceDaily", the published date matches
     the date in the URL, the author is "ScienceDaily", the marking is TLP:CLEAR and the
     external reference is the release URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full release with figures, source institution and journal reference, and a
     footer with the URL and import time.
7. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Restart.** Restart the container.
   - *Expect:* the next poll resumes at the saved cursor, not at the oldest year.
9. **One release, one Report.** Search one release title.
   - *Expect:* exactly one Report.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start with an import error | The `microservices/` folder is not mounted at `/microservices` |
| Container exits at start with a sitemap error | The sitemap index moved or changed its file names |
| Many "failed (render)" counts | The site is challenging the headless browser, or page loads time out |
| Cursor stuck at one year and index across polls | That year's sitemap fails to download (see the log) |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable, or the `microservices/` folder is not mounted |

## Known limitations

- The published `docker-compose.yml` does not mount `microservices/`, so the container does
  not start as shipped (see Deploying).
- A render that fails all retries is skipped for good: the cursor does not go back.
- An article added to an earlier year's sitemap after the cursor has passed that year is never
  picked up.
- Deduplication only checks that an External Reference with the URL exists. If a Report
  write fails after its reference was created, that article is never retried.
- A URL without a readable date gets the import time as its published date.
- The attached PDF has no marking of its own (only the Report is marked).
- The classifier sees only the title and description, not the article text.
- Each new article costs two page loads (one for the PDF, one for the title and description).
- The sitemaps carry no topic, so Reports cannot be filtered by ScienceDaily's topics.
- The live page is printed as it is now, which can differ from the original release (late
  edits, banners, related-story modules).
- A poll that fails on a sitemap leaves its work item open.

## Tests

There are no tests for this connector. A bounded live run (`SCIENCEDAILY_MAX_REPORTS=3`) is the
only check.
