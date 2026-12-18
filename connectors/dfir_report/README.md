# The DFIR Report connector

Imports every incident report published by [The DFIR Report](https://thedfirreport.com), a
threat intelligence team that publishes detailed analyses of real-world intrusions, into
OpenCTI. Each post becomes one Report with a full-page PDF of the article attached.

**Status:** Deprecated: this source is collected by the Waypoint connector; this connector is
kept for reference and is not deployed.

- Source: the site's public WordPress REST API (`/wp-json/wp/v2/posts`), no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- A standalone connector. It renders PDFs itself with headless Chromium (Playwright) and uses
  the shared report-type classifier client (`microservices/classify_report.py`).

## Expected utility

- **Coverage:** end-to-end intrusion write-ups: initial access, malware and loaders (for
  example Bumblebee or IcedID), post-exploitation tooling, lateral movement, data theft and
  ransomware deployment, with timelines, indicators and MITRE ATT&CK mappings.
- **Analyst use:**
  - read how a given intrusion chain unfolded, step by step and with timings;
  - find reports on a tool, malware family or technique through OpenCTI search;
  - source finished products with a citable URL and a preserved copy of the report,
    including its screenshots.
- **Why a full-page PDF:** each report carries dozens of lazy-loaded evidence screenshots.
  Rendering the live page in a browser keeps them; a text-only renderer would lose them.
- **What it is not:** no indicators, observables or ATT&CK objects. The reports contain
  them, but as defanged text in HTML. Extracting them is a separate step, done downstream.

## Design philosophy

- **Container-only.** The connector creates Reports and nothing else. This keeps it purely
  additive: it cannot push wrong or unvetted entities into the graph.
- **The API, not the web pages.** The site's REST API gives a stable link, slug, publication
  date (`date_gmt`), title and excerpt for every post in one pass. The browser is used only
  to render the PDF, never to scrape metadata.
- **Every post is a report.** The site's categories name malware and tools, not report and
  non-report, and the posts are essentially the whole report corpus. So there is no category
  filter.
- **The whole backlog.** The corpus is small (about a hundred posts), so the connector
  imports all of it, not only new posts. Every run re-lists the full post set and skips what
  is already imported, which makes an interrupted backfill resume on its own.
- **The graph is the state.** There is no state file. A post counts as imported when an
  External Reference with its URL exists.
- **No PDF, no Report.** A failed render skips the post; it is retried on the next run.
  A Report never exists without its PDF.
- **High confidence.** Confidence is 80: the reports are evidence-backed analysis from a
  well-regarded source.
- **Bounded memory.** Chromium is restarted every 50 renders, and the container is capped at
  2 GB.

## What it does

At start, the connector resolves the author and the TLP marking, registers the report type,
and checks that the REST API answers with an `X-WP-Total` header. If the API does not, it
refuses to start.

On every run it:

1. Opens a work item, "The DFIR Report enumeration run".
2. Lists every post through the REST API, 100 per page, until the last page
   (`X-WP-TotalPages`), `DFIR_REPORT_REQUEST_DELAY` seconds between pages.
3. For each post, in API order (newest first):
   - skips it when an External Reference with its URL already exists;
   - renders the live page to PDF in Chromium (waits for the network to go idle, scrolls to
     load images, then prints A4 with a footer naming the URL and import time). A render
     that fails is retried `DFIR_REPORT_RENDER_RETRIES` times with doubling backoff;
   - creates the External Reference, asks the classifier for a report type (when
     configured), creates the Report and uploads the PDF;
   - waits `DFIR_REPORT_REQUEST_DELAY` seconds.
4. Stops at `DFIR_REPORT_MAX_REPORTS` new Reports, when set.
5. Closes the work item ("N created, M already present, K failed"), then sleeps
   `DFIR_REPORT_POLL_INTERVAL` seconds (24 hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title (tags and entities stripped), else the slug |
| Published | The post's `date_gmt` (UTC) |
| Description | The post excerpt, tags stripped (not length-capped) |
| Author | Organization "The DFIR Report" |
| Marking | TLP:CLEAR (`DFIR_REPORT_TLP`) on the Report |
| Confidence | 80 |
| External reference | The post URL (source name "The DFIR Report") |
| File | `dfir-report-<slug>.pdf`, the full rendered page |
| Report type | `open-source-reporting`, or the type returned by a classifier service when `CRUCIBLE_COLLECTOR_URL` is set (the classifier sees the title and excerpt only) |
| Id | Generated by OpenCTI from the name and published date; the Report is written with `update=True` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| REST API unreachable, or no `X-WP-Total` header, at startup | The connector refuses to start; the container restarts and tries again. |
| REST API error during a run | The run ends in error (work item marked in error); the next run starts over. |
| Render fails (timeout, navigation error, Cloudflare challenge page) | Retried with doubling backoff; after the last attempt the post is skipped and retried next run. |
| Classifier error or timeout | The Report gets `open-source-reporting`. |
| TLP marking not found at startup | The connector refuses to start. |
| Pagination never reaches a last page | Stops at 1,000 API pages with a warning. |
| Run dies between creating the External Reference and the Report | That post is treated as imported and never retried (see Known limitations). |

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `The DFIR Report`, `dfir-report` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `DFIR_REPORT_BASE_URL` | `https://thedfirreport.com` | Site root |
| `DFIR_REPORT_POLL_INTERVAL` | `86400` | Seconds between runs |
| `DFIR_REPORT_REQUEST_DELAY` | `3` | Seconds between API pages and between renders; also the first render backoff |
| `DFIR_REPORT_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `PLAYWRIGHT_NAV_TIMEOUT` | `60000` | Page navigation timeout, in milliseconds |
| `DFIR_REPORT_RENDER_RETRIES` | `3` | Render attempts before a post is skipped for this run |
| `DFIR_REPORT_CONFIDENCE` | `80` | |
| `DFIR_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `DFIR_REPORT_TLP` | `TLP:CLEAR` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only, no call made |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Build from the folder. The image is the Playwright Python image (Chromium included);
   keep the `playwright` pip version equal to the image tag.
2. Keep the shared `microservices/` folder next to this one: `docker-compose.yml` mounts it
   read-only at `/microservices`, and the connector does not start without it.
3. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used,
   `CRUCIBLE_COLLECTOR_URL`.
4. Start with `DFIR_REPORT_MAX_REPORTS=3` and check the results (see Analyst checks). Then set
   it to `0` for the full backfill.
5. Memory limit: 2 GB (Chromium).

## Expected volume

- **Backlog:** the whole post set, about a hundred posts at the time of writing (the API
  reports the count at startup). The backfill takes one run with no cap, about one render
  every few seconds plus render time.
- **After the backfill:** the site publishes a report or two a month, so most daily runs
  create nothing.
- **Load on the site:** each run lists every post (one API page of 100 holds the whole
  corpus today) and renders only new posts. Each render loads the full page with its images.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > The DFIR Report.
   - *Expect:* active, with "last seen" within a day.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "The DFIR Report enumeration run" per day, completed, with the line
     "Run complete: N created, M already present, K failed (render)".
3. **Log.** Read `docker logs opencti-connector-dfir-report`.
   - *Expect:* at startup "WP REST API reachable: N posts in backlog"; per run "Enumerated N
     posts from the WP REST API."
   - *Problems:* "Render attempt ... failed", "Cloudflare challenge interstitial detected", or
     a fatal error at start.

### The data is right

4. **Backfill complete.** Count Reports by author "The DFIR Report".
   - *Expect:* the same number as the backlog count in the startup log, minus any posts that
     failed to render.
5. **Newest report.** Open the newest report on thedfirreport.com. Search its title under
   Analyses > Reports.
   - *Expect:* exactly one Report, with the post's date, TLP:CLEAR, confidence 80 and the
     post URL as external reference.
6. **PDF.** Open the attached file.
   - *Expect:* the full report, including the evidence screenshots, with a footer showing the
     URL and the import time. Blank image areas mean lazy images did not load.
7. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next run shows "0 created" and the full count "already present".
9. **One per post.** Search one report title.
   - *Expect:* exactly one Report.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container restarts in a loop, "No module named 'microservices'" | The shared folder is not mounted at `/microservices` |
| Container restarts in a loop, "WordPress REST API ... refusing to run" | API blocked or moved |
| Runs complete with many "failed (render)" | Site behind a challenge, or renders timing out (raise `PLAYWRIGHT_NAV_TIMEOUT`) |
| Container killed during runs | Memory limit too low for Chromium |
| A known post never appears | An orphan External Reference from an interrupted run (see Known limitations) |

## Known limitations

- Dedup counts any External Reference with the post URL, even one with no Report. A run
  that dies between creating the reference and the Report leaves that post skipped forever;
  delete the orphan reference to retry it. An External Reference with the same URL created by
  another connector or an analyst also blocks the import.
- The Report has no deterministic id and is written with `update=True`, so dedup rests
  entirely on the External Reference check.
- The PDF is attached in a second call after the Report is created. If that upload fails, the
  Report exists without a PDF and is not retried.
- The file attachment is not given its own marking.
- The description is the excerpt in full; it is not capped.
- Every run lists the whole corpus. This is cheap now (one API page) but grows with the site.
- The classifier sees only the title and excerpt, not the report text.
- There are no tests and no dry-run mode.

## Tests

There are no tests in this folder. To check a deployment, run with
`DFIR_REPORT_MAX_REPORTS=3` and follow the Analyst checks.
