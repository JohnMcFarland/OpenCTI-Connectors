# QNS connector

Imports articles from [QNS](https://qns.com) (Queens News), a local news site for Queens, New
York City, into OpenCTI. Each article becomes one Report with a PDF of the live page and a
raw HTML snapshot attached. It walks the whole archive from the first post, then keeps up with
new posts.

- Source: the qns.com WordPress REST API (`/wp-json/wp/v2/posts`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default; a run continues until it
  reaches the newest post or the per-run cap.
- Output: Report containers only (no entities, observables or relationships).
- A standalone connector. It uses the shared `microservices/` package (mounted read-only at
  `/microservices`) for the `pdf-renderer` client and the optional report-type classifier.

## Expected utility

- **Coverage:** local news across Queens: crime and policing, courts, local politics and
  elections, transit, housing, schools, business, arts and neighborhood life. Some articles
  are shared with the sister title amNewYork.
- **Analyst use:**
  - local detail on incidents, arrests and court cases in Queens that national outlets do not
    carry;
  - community and political context for a neighborhood;
  - sourcing finished products with a citable URL and a preserved copy of the page.
- **Why a PDF and a snapshot:** local news pages change, move or disappear. The PDF and the
  HTML snapshot are the page as it stood when imported.
- **What it is not:** no indicators and no structured data. It is local open-source reporting
  for reading, search and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships.
- **The REST API is the only list.** The WordPress REST API is open (no key, no bot
  protection) and paginated, so it is the one enumeration surface. No sitemap or page
  scraping is needed to find articles.
- **Walk by ascending date.** Posts are listed in ascending publication-date order. New posts
  carry the latest dates and land on the last page. So one positional cursor `{page, index}`
  covers the archive backfill and, once it reaches the end, picks up new posts on each later
  run.
- **Slide the window past the page limit.** At page 100 of a full listing the cursor adds
  `after=<site-local date of the last post on that page, minus one second>` and starts again at
  page 1, so any archive size can be walked. The listing order and the window filter use the
  same date, so the slide cannot pass over a post; posts on the one-second boundary are listed
  again and skipped by the graph check.
- **Resumable cursor, graph backstop.** The cursor is saved after every post. The Report id
  is derived from the article URL and checked before rendering, so a re-scan after lost state
  imports nothing twice.
- **Canonical URL from the API.** Some articles redirect to amNewYork (amny.com). The renderer
  follows the redirect; the External Reference keeps the qns.com link from the API.
- **Names, not numbers.** WordPress author and category ids are resolved to names once at
  start, so the description carries the byline and section names.

## What it does

At start the connector resolves the "QNS" author and the TLP marking, registers the report
type, caches the WordPress users and categories (id -> name), and logs the total post count
from the API. Then, on every run:

1. Reads the saved cursor `{page, index, window_after}` (page 1 on the first run).
2. Fetches the page of posts (`orderby=date&order=asc`, `per_page=QNS_PER_PAGE`, plus
   `after=` when a window is set).
3. For each post from the saved index:
   - a post without a link is passed over;
   - if the per-run cap is reached, the run ends;
   - a post with neither `date_gmt` nor `modified_gmt` is skipped and logged (counted as
     undated);
   - if a Report with the URL-derived id exists, the post is skipped;
   - otherwise `pdf-renderer` is asked for a PDF of the live page (`POST /render/url`, content
     selector `article`, with share bars, the article footer, comments and related posts
     stripped, and an author/publisher/date byline), up to `QNS_RENDER_RETRIES` tries;
   - if the render service stays unavailable, the run ends with the cursor left on that post,
     so it is retried on the next run;
   - if the service reports no usable article, the Report is written without a PDF and a
     warning is logged;
   - the HTML snapshot is fetched with one plain GET of the article URL, the Report is
     written, the PDF and HTML snapshot are attached, and the connector waits
     `QNS_REQUEST_DELAY` seconds;
   - the cursor is saved after each post.
4. A short page means the end of the archive: the cursor is saved there and the run ends. At
   page 100 of a full listing, the window slides forward as described above.
5. Closes the work record with the counts and sleeps `QNS_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title (the URL if there is none) |
| Published | `date_gmt` (UTC), else `modified_gmt`; with neither, the post is not imported |
| Description | `By <author>. <excerpt> [<categories>]`, from the WordPress excerpt, author and category names |
| Author | Organization "QNS" |
| Marking | TLP:CLEAR, on the Report and on each attached file |
| Confidence | 50 |
| External reference | The article URL from the API, source name "QNS" |
| Files | `qns-<slug>.pdf` (absent when the page had no usable article) and `qns-raw-<slug>.html` (absent when the snapshot fetch failed) |
| Report type | `open-source-reporting`, or the classifier's answer when one is configured (`CRUCIBLE_COLLECTOR_URL`). The classifier gets the title and the description. |
| Id | `uuid5(NAMESPACE_URL, article URL)`, written with `update=True` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| The TLP marking cannot be found | The connector refuses to start. |
| REST API unreachable at start | Logged as an error; the run loop starts anyway. |
| Users or categories cannot be cached | Logged; descriptions fall back to ids for categories and no byline. |
| A page fetch fails (network, non-200, not JSON) | The run ends; the cursor is kept, and the next run retries that page. |
| HTTP 400 on a page (past the last page) | Treated as the end; the cursor is saved there. |
| Render service unavailable after `QNS_RENDER_RETRIES` tries | Counted as failed; the run ends with the cursor on that post, which is retried on the next run. |
| Render service finds no usable article (HTTP 422/403) | The Report is written without a PDF and a warning is logged. |
| HTML snapshot fetch fails | The Report is written without the HTML file and a warning is logged. |
| Post has no usable date | Skipped, counted as undated, and logged. |
| Classifier down or slow | The Report gets `open-source-reporting`; the failure is not logged. |
| Any other error during a run | Logged; the next run starts from the saved cursor. |

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `QNS` | |
| `CONNECTOR_SCOPE` | `qns` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | Base URL of the shared `pdf-renderer` service |
| `RENDER_TIMEOUT` | `120` | Seconds per render, sent to the service; the HTTP call waits 30 seconds longer |
| `QNS_BASE_URL` | `https://qns.com` | Site root; the API is `<base>/wp-json/wp/v2/posts` |
| `QNS_PER_PAGE` | `100` | Posts per API page (1-100) |
| `QNS_POLL_INTERVAL` | `86400` | Seconds between runs |
| `QNS_REQUEST_DELAY` | `2` | Seconds after each Report and between pages; also the first render-retry wait |
| `QNS_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `QNS_RENDER_RETRIES` | `3` | Render attempts per post |
| `QNS_CONFIDENCE` | `50` | |
| `QNS_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `QNS_TLP` | `TLP:CLEAR` | |
| `QNS_AUTHOR_NAME` | `QNS` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. The compose file mounts the shared `microservices/` folder read-only at `/microservices`;
   keep the connector folder next to it, as in the repository.
2. Run the shared `pdf-renderer` on the same Docker network (reachable as
   `http://pdf-renderer:8000`), or set `PDF_RENDERER_URL`.
3. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
4. Build and start: `docker compose up -d --build`. Run first with `QNS_MAX_REPORTS=3` and
   check the results, then set it to `0`.

## Expected volume

- **Archive:** the code notes about 163,000 posts since July 2015 when the connector was
  built. A full backfill renders every one of them.
- **Rate:** one render per post plus a `QNS_REQUEST_DELAY` (2 s) wait, so a full backfill
  takes weeks of continuous running.
- **Steady state:** once at the end of the archive, each run reads the last page and renders
  only the posts added since the previous run.
- **Storage:** two files per Report (PDF and HTML snapshot).
- **Load on the site:** one API request per page, and one render plus one snapshot GET per new
  post.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > QNS.
   - *Expect:* active, with "last seen" recent. During a backfill a run can last many hours.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "QNS enumeration run" work per run, closed with `Run complete: N created,
     M already present, U undated, K failed (render)`.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, `Cached N WP users`, `Cached N WP categories` and `REST endpoint
     reachable: N posts reported by API`. Each run: `Resuming at page=..., index=...,
     window_after=...`.
   - *Problems:* `Render service unavailable ... stopping run` (the renderer is down or
     `PDF_RENDERER_URL` is wrong), or `Page N fetch failed`.

### The data is right

4. **A known article.** Pick a recent qns.com article that is at least a day old (once the
   backfill has caught up). Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the post's date, the description
     starts with `By <author>.` and ends with the section names in brackets, the author is
     "QNS", the marking is TLP:CLEAR and the external reference is the qns.com URL.
6. **Files.** Open the attachments.
   - *Expect:* a PDF with the article text and no comments or related posts, and an HTML
     snapshot, each marked TLP:CLEAR.
7. **Cursor moves.** Compare the `Resuming at page=...` lines of two runs.
   - *Expect:* the page or window moves forward during a backfill.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next run counts posts already present and creates none for them.
9. **One Report per URL.** Search one article title.
   - *Expect:* exactly one Report.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start with an import error | `microservices/` not mounted at `/microservices` |
| Every run ends `0 created, ... 1 failed (render)` with the cursor not moving | `pdf-renderer` unreachable or `PDF_RENDERER_URL` wrong |
| Reports without a PDF | The renderer found no `article` container on the page (logged as `No PDF for ...`) |
| Runs end at once with `Page N fetch failed` | The API is down or now blocking the client |
| Descriptions show category numbers | The category cache failed at start |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |

## Known limitations

- The shared `microservices/` package is required; the container stops at start if it is not
  mounted.
- The walk follows publication date. A post published later with a date behind the cursor
  (back-dated) is not seen.
- A Report written without a PDF (no usable article) is not re-rendered later, because the post
  is then skipped as already present.
- Posts without a usable date are never imported.
- The users and categories are cached once at start; new authors or sections show as missing
  or as ids until a restart.
- Classifier failures are not logged, and the classifier sees only the excerpt-based
  description.
- No freshness gate: the first run starts a full archive backfill.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

The tests cover:

- HTML stripping, Report ids and URL slugs;
- the published date (date_gmt, modified_gmt, missing, too old, malformed);
- post titles;
- the cursor: scope signature and saving with and without a window, and the window start
  (one second before the boundary post);
- the author byline and category names;
- page fetches: success, past the last page, HTTP errors, network errors, bad JSON, the
  window parameter, ascending date order;
- the render request through the real `microservices/make_pdf.py` client (only the HTTP call is
  faked): endpoint `/render/url` on port 8000, payload, byline, timeout, raw PDF bytes, and the
  422 and connection-refused error mapping;
- render retries, a non-PDF payload, giving up, and no usable article;
- the HTML snapshot fetch;
- Report creation: objects, file names, file markings, without a PDF, without an HTML
  snapshot, title and description fallbacks;
- paging through the WordPress users and categories;
- start-up references and the API probe;
- the run loop: a short page, the cursor left on a post when the renderer is down and the
  retry on the next run, no usable article, undated posts, existing Reports, a cursor saved
  under the old order, the window slide at the page limit, and one run end to end through the
  real render client.
