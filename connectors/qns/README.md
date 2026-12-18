# QNS connector

Imports articles from [QNS](https://qns.com) (Queens News), a local news site for Queens, New
York City, into OpenCTI. Each article becomes one Report with a PDF of the live page and a
raw HTML snapshot attached. It walks the whole archive from the first post, then keeps up with
new posts.

- Source: the qns.com WordPress REST API (`/wp-json/wp/v2/posts`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default; a run continues until it
  reaches the newest post or the per-run cap.
- Output: Report containers only (no entities, observables or relationships).
- A standalone connector. It uses the shared `microservices/` package only for the optional
  report-type classifier, and a separate render service for the PDF.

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
- **Walk by ascending id.** Posts are listed in ascending post-id order, not by date. Ids are
  stable and increase over time, and new posts always get the highest ids and land on the last
  page. So one positional cursor `{page, index}` covers the archive backfill and, once it
  reaches the end, picks up new posts on each later run.
- **Slide the window past the page limit.** At page 100 of a full listing the cursor adds
  `after=<date of the last processed post>` and starts again at page 1, so any archive size can
  be walked.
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
2. Fetches the page of posts (`orderby=id&order=asc`, `per_page=QNS_PER_PAGE`, plus
   `after=` when a window is set).
3. For each post from the saved index:
   - a post without a link is passed over;
   - if the per-run cap is reached, the run ends;
   - if a Report with the URL-derived id exists, the post is skipped;
   - otherwise the render service is asked for a PDF and an HTML snapshot of the live page
     (content selector `article`, with share bars, the article footer, comments and related
     posts hidden), up to `QNS_RENDER_RETRIES` tries. A post that cannot be rendered is
     skipped and logged;
   - the Report is written, the PDF and HTML snapshot attached, and the connector waits
     `QNS_REQUEST_DELAY` seconds.
   - the cursor is saved after each post.
4. A short page means the end of the archive: the cursor is saved there and the run ends. At
   page 100 of a full listing, the window slides forward as described above.
5. Closes the work record with the counts and sleeps `QNS_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title (the URL if there is none) |
| Published | `date_gmt` (UTC), else `modified_gmt`; with neither, the import time (logged as a warning) |
| Description | `By <author>. <excerpt> [<categories>]`, from the WordPress excerpt, author and category names |
| Author | Organization "QNS" |
| Marking | TLP:CLEAR, on the Report |
| Confidence | 50 |
| External reference | The article URL from the API, source name "QNS" |
| Files | `qns-<slug>.pdf` and, when returned, `qns-raw-<slug>.html` |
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
| Render fails after `QNS_RENDER_RETRIES` tries | The post is skipped, counted as failed, and the cursor moves past it (not retried). |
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
| `RENDER_SERVICE_URL` | `http://pdf-renderer:8080/render` | Render service endpoint (see Known limitations) |
| `RENDER_TIMEOUT` | `120` | Seconds per render |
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

1. Make the shared `microservices/` folder available at `/microservices` in the container.
   `main.py` imports the classifier client from it and does not start without it. The
   committed `docker-compose.yml` does not mount it and the image does not copy it, so add a
   read-only volume `../microservices:/microservices:ro`.
2. Point `RENDER_SERVICE_URL` at a render service that accepts this connector's request
   format (see Known limitations).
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

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > QNS.
   - *Expect:* active, with "last seen" recent. During a backfill a run can last many hours.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "QNS enumeration run" work per run, closed with `Run complete: N created,
     M already present, K failed (render)`.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, `Cached N WP users`, `Cached N WP categories` and `REST endpoint
     reachable: N posts reported by API`. Each run: `Resuming at page=..., index=...,
     window_after=...`.
   - *Problems:* `Render attempt ... failed` on every post, or `Page N fetch failed`.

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
     snapshot.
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
| Every post "failed (render)" | `RENDER_SERVICE_URL` does not point to a service that speaks this connector's format |
| Runs end at once with `Page N fetch failed` | The API is down or now blocking the client |
| Descriptions show category numbers | The category cache failed at start |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |

## Known limitations

- The render client is out of step with the shared `pdf-renderer` service. It posts to
  `http://pdf-renderer:8080/render` and expects JSON with base64 `pdf` and `html` fields. The
  shared service in this repository listens on port 8000 at `/render/url` and returns PDF
  bytes. Against it, every render fails and no Report is written.
- The committed compose file and image do not provide `microservices/`, which `main.py`
  imports unconditionally. Without a volume added in the override, the container fails at
  start.
- A post that fails to render is skipped and the cursor moves past it, so it is never
  retried.
- The window slide filters by date (`after=`) while the listing is ordered by id. A post with
  a higher id but an earlier date than the window start is missed.
- The attached files have no marking of their own.
- A post with no usable date is stamped with the import time.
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
- the cursor: scope signature and saving with and without a window;
- the author byline and category names;
- page fetches: success, past the last page, HTTP errors, network errors, bad JSON, the
  window parameter;
- the render request and its retries;
- Report creation: objects, file names, without an HTML snapshot, title and description
  fallbacks;
- paging through the WordPress users and categories;
- start-up references and the API probe.

The run loop itself (`_process`) and the window slide are not covered by tests.
