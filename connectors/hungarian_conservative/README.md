# Hungarian Conservative connector

Imports new articles from [Hungarian Conservative](https://www.hungarianconservative.com), a
Hungarian English-language conservative news and analysis outlet, into OpenCTI. Each post
becomes one Report with a PDF of the article attached.

- Source: the site's WordPress REST API (`/wp-json/wp/v2/posts`), public, no account or key
  needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** every category of the site: current affairs, politics, culture and society,
  opinion, interviews, and Hungarian and European Union affairs, written from a
  Hungarian conservative viewpoint.
- **Analyst use:**
  - how Hungarian conservative commentators frame European, migration and security
    questions;
  - background and timelines for Hungarian and Central European politics;
  - sourcing finished products with a citable URL and a preserved copy of the text.
- **Why a PDF:** articles change or disappear. The attached PDF is the article as it stood
  when imported, so a citation can still be checked later.
- **What it is not:** opinion and commentary, not neutral reporting, and no structured data.
  It is kept for reading, search and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not add labels, entities or relationships.
- **No category filter.** All of the site's categories are editorial content; there are no
  ticker or machine-generated categories to drop.
- **One source surface.** The REST API is open and returns each post's title, excerpt,
  dates, link, author id, categories and full article HTML (`content.rendered`) in one call.
  The live page is loaded only when the REST body is too short to be the article.
- **Clean body.** In-article ad slots, the donation box, embeds of the site's own articles and
  scripts are removed before the PDF is made, so the PDF holds only the article.
- **Byline in the text, one author identity.** The author's name goes into the description
  and the PDF byline. The Report's author stays the one "Hungarian Conservative"
  Organization, as in every other connector. Author names come from the WordPress users
  endpoint, read once per process, with the post's SEO metadata ("Written by") as the
  fallback.
- **Recent only, no cursor.** Each poll asks the API only for posts published inside the
  freshness window (`CONNECTOR_MAX_AGE_DAYS`, 7 days). There is nothing to remember between
  polls, and there is no archive backfill.
- **Idempotent.** The Report id is derived from the article URL. A post already in OpenCTI is
  skipped before any PDF is made, so reading the window again each poll is safe.
- **Polite.** robots.txt sets no crawl delay; the connector still waits 2 seconds between
  REST pages and between written Reports.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only the REST, body and byline parts.

## What it does

On every poll the connector:

1. Once per process, reads the WordPress author and category names (non-fatal if blocked).
2. Reads `/wp-json/wp/v2/posts` for posts published after now minus
   `CONNECTOR_MAX_AGE_DAYS`, oldest first, `HUNGARIAN_CONSERVATIVE_PER_PAGE` (100) per page,
   `CONNECTOR_REQUEST_DELAY` seconds between pages.
3. Skips the following:
   - posts with no link, no usable date (before 2000 counts as none), or older than
     `CONNECTOR_MAX_AGE_DAYS`;
   - posts already in OpenCTI.
4. For each remaining post, cleans `content.rendered`. If it has under 200 characters of text,
   loads the live article page and takes the Elementor post-content container instead,
   cleaned the same way, when that is longer.
5. Sends the cleaned HTML to the shared `pdf-renderer` service (`POST /render/html`) with the
   title, author, date and URL. If the body is still under 200 characters, the PDF is made
   from the title and description with the note "Article body not available from source".
6. Writes the Report with the PDF attached and queues it for classification, then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
7. Sleeps `CONNECTOR_POLL_INTERVAL` seconds (24 hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title, HTML removed |
| Published | `date_gmt`, else `modified_gmt` (UTC) |
| Description | `By <author>.` then the post excerpt. At most 2,000 characters. |
| Author | Organization "Hungarian Conservative" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `hungarian-conservative-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| First REST page fails (network, HTTP error, non-JSON) | The poll is skipped; the next poll tries again. |
| A later REST page fails | The posts already read are used. |
| Users or categories endpoint blocked | Logged as a warning; author names fall back to the SEO metadata. |
| Live page fallback fails | The REST body is used. |
| PDF renderer down or busy | The run stops at that post and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That post is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Account cannot update Reports | The classify worker does not start; jobs stay queued. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between REST pages and between written Reports |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and the REST window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Hungarian Conservative` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts when it falls back |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `HUNGARIAN_CONSERVATIVE_BASE_URL` | `https://www.hungarianconservative.com` | |
| `HUNGARIAN_CONSERVATIVE_PER_PAGE` | `100` | Posts per REST request (1-100) |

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

- **Rate:** when the connector was built the site held about 10,000 posts since March 2021,
  roughly 5 a day.
- **Each poll:** the 7-day window, a few dozen posts in one REST page. Only posts new since
  the previous day are written.
- **First run:** the last 7 days, a few dozen Reports.
- **Load on the site:** one or two REST requests per poll, plus the users and categories
  lookups once per process and a page request only for the rare thin REST body.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Hungarian Conservative.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work a day, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Cached N WordPress authors and M categories" and "REST endpoint reachable" at
     start, then a cycle line listing the categories seen.
   - *Problems:* "Failed to fetch page 1", "returned HTTP ...", renderer errors.

### The data is right

4. **Fresh articles arrive.** Open an article from the site that is at least a day old.
   Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the post's date, the description
     starts with "By <author>.", the author is "Hungarian Conservative", the marking is
     TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text with the author in the byline, without ad slots, the
     donation box or embedded cards for other articles of the site.
7. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for posts already imported.
   - Searching one article title still returns exactly one Report.
9. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a day | Container stopped or crashing at start (marking not found) |
| Works complete, but no new Reports while the site has new posts | REST API blocked or changed |
| Descriptions without "By <author>." | Users endpoint blocked and no SEO author on the post |
| Summary-only PDFs | REST body thin and the live page layout changed (`LIVE_CONTENT_SELECTORS`) |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: posts older than 7 days at first run are never imported.
- The author list is read once per process. An author added later is named from the SEO
  metadata until the container restarts.
- On the first run after a start, posts already present with the default type are queued for
  classification again; building them can trigger a live page request for a thin post.
- The furniture selectors (`STRIP_SELECTORS`) match the site's current markup.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live API, writes nothing
```

The tests cover:

- HTML stripping, titles and dates;
- removing site furniture from the body, and extracting the live page container;
- the byline and description;
- building an article from a post, and the switch to the live page for a thin body;
- reading the window oldest first across pages, and a failed first or later page;
- loading the author and category names once, tolerating a blocked endpoint;
- one run end to end.

The end-to-end test imports `microservices/test_report_connector.py`, which is not in the
published repository, so that test fails until the file is added.
