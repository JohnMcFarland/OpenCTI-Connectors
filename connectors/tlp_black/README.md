# TLPBLACK connector

Imports research posts from the [TLPBLACK blog](https://tlpblack.net/blog), a cyber threat
intelligence and security research publisher, into OpenCTI. Each post becomes one Report with
a PDF of the page and a raw HTML snapshot attached.

- Source: the TLPBLACK RSS feed (`/rss.xml`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Uses the shared `microservices/` package (mounted read-only at `/microservices`) for the
  `pdf-renderer` client, the freshness gate and the optional report-type classifier.

## Expected utility

- **Coverage:** TLPBLACK's own cybersecurity research and threat intelligence posts. The blog
  is small (about 9 posts when the connector was written).
- **Analyst use:**
  - read and cite TLPBLACK research next to other open sources;
  - keep a preserved copy of each post, as PDF and as HTML.
- **What it is not:** no indicators and no structured threat data. Entity extraction, if
  wanted, is left to enrichment downstream.

## Design philosophy

- **One post, one Report.** The Report is a container for the source document. It does not add
  labels, entities or relationships of its own.
- **Re-walk the whole feed.** The feed lists every post, newest first, with no cursor, and the
  corpus is small. So each run reads the full feed and checks each post against the graph
  instead of keeping state. A crash simply means the next run walks the feed again.
- **Idempotent.** The Report id is derived from the post URL, and a post whose Report exists is
  skipped before anything is rendered.
- **Rendering is delegated.** The connector has no browser or PDF library; the shared
  `pdf-renderer` service loads the live page and returns the PDF. The HTML snapshot is one plain
  GET of the post URL.
- **Forward only, on-site only.** Posts must have a parseable date inside the shared freshness
  window and a link on the site's own host. Undated posts are skipped, never stamped with the
  import time.

## What it does

On every run the connector:

1. Opens a work record and fetches `{base_url}/rss.xml`.
2. For each feed item with a link:
   - skips it (out of scope) if the link is not on the `TLP_BLACK_BASE_URL` host or its `www.`
     form;
   - skips it (out of scope) if the `pubDate` is missing, unparseable or older than
     `CONNECTOR_MAX_AGE_DAYS`;
   - skips it if a Report with its id already exists;
   - asks `pdf-renderer` for the page (`POST /render/url`, content selector `article`, the feed
     title and a publisher/date byline), retrying `TLP_BLACK_RENDER_RETRIES` times with doubling
     backoff that starts at the request delay;
   - if the render service stays unavailable, counts the item as failed and ends the run; that
     post and the rest are tried again on the next run;
   - if the service reports no usable article, writes the Report without a PDF and logs a
     warning;
   - fetches the HTML snapshot, writes the Report, then attaches the PDF and, when present, the
     HTML snapshot;
   - waits `TLP_BLACK_REQUEST_DELAY` seconds after each new Report.
3. Stops early at `TLP_BLACK_MAX_REPORTS` new Reports, if set.
4. Closes the work record with the counts and sleeps `TLP_BLACK_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the URL when empty) |
| Published | The feed `pubDate` (UTC); posts without a usable date are not imported |
| Description | The feed description |
| Author | Organization "TLPBLACK" |
| Marking | TLP:CLEAR on the Report and on each attached file |
| Confidence | 50 |
| External reference | The post URL (source name "TLPBLACK") |
| Files | `tlpblack-<slug>.pdf` (absent when the page had no usable article) and `tlpblack-raw-<slug>.html` (absent when the snapshot fetch failed) |
| Report type | From a report-type classifier service when `CRUCIBLE_COLLECTOR_URL` is set (sent the title and description); `open-source-reporting` otherwise or on failure |
| Id | `uuid5(NAMESPACE_URL, post URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable or unparseable | The work is closed in error; the next run tries again. |
| Render service unavailable after all retries | That post is counted as failed, nothing is written, the run ends, and the post is tried again on the next run. |
| Render service finds no usable article (HTTP 422/403) | The Report is written without a PDF and a warning is logged. |
| HTML snapshot fetch fails | The Report is written without the HTML file and a warning is logged. |
| Post has no usable date, or is older than the freshness window | It is skipped (out of scope). |
| Post link on another host | It is skipped (out of scope) and a warning is logged. |
| Classifier service down | The default type is kept, without a warning. |
| TLP marking not found | The connector refuses to start. |
| Report-type vocabulary cannot be registered | Warning only. |

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `TLPBLACK`, `tlp_black` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | Base URL of the shared `pdf-renderer` service |
| `RENDER_TIMEOUT` | `120` | Seconds per render, sent to the service; the HTTP call waits 30 seconds longer |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness window in days; older or undated posts are skipped |
| `TLP_BLACK_BASE_URL` | `https://tlpblack.net` | Site root; the feed is `{base_url}/rss.xml` |
| `TLP_BLACK_POLL_INTERVAL` | `86400` | Seconds between runs |
| `TLP_BLACK_REQUEST_DELAY` | `3` | Seconds after each new Report; also the first retry wait |
| `TLP_BLACK_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `TLP_BLACK_RENDER_RETRIES` | `3` | Render attempts per post |
| `TLP_BLACK_CONFIDENCE` | `50` | |
| `TLP_BLACK_REPORT_TYPE` | `open-source-reporting` | |
| `TLP_BLACK_TLP` | `TLP:CLEAR` | |
| `TLP_BLACK_AUTHOR_NAME` | `TLPBLACK` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. The compose file mounts the shared `microservices/` folder read-only at `/microservices`;
   keep the connector folder next to it, as in the repository.
2. Run the shared `pdf-renderer` on the same Docker network (reachable as
   `http://pdf-renderer:8000`), or set `PDF_RENDERER_URL`.
3. Supply `OPENCTI_URL`, `OPENCTI_TOKEN` and `CONNECTOR_ID` through an uncommitted
   `docker-compose.override.yml`, build with `docker compose up -d --build`, start with
   `TLP_BLACK_MAX_REPORTS=3`, and check the results.
4. To import the older posts once, raise `CONNECTOR_MAX_AGE_DAYS` for the first run.

## Expected volume

- **Per run:** the whole feed (about 9 posts when the connector was written). Only posts not
  yet in OpenCTI are rendered, so a normal run writes nothing or one new post.
- **First run:** only posts inside the freshness window (`CONNECTOR_MAX_AGE_DAYS`, 7 days by
  default).
- **Load on the site:** one feed request per run, and one render plus one snapshot GET per new
  post.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > TLPBLACK.
   - *Expect:* active, with "last seen" within a day.
2. **Works.** Open the connector's works.
   - *Expect:* one "TLPBLACK blog enumeration run" per day, completed, with "Run complete: N
     created, N already present, N out of scope, N failed (render)".
3. **Log.** Read the container log.
   - *Expect:* "RSS feed returned N items" each run.
   - *Problems:* "Render attempt 3/3 failed" followed by "Render service unavailable" means
     `pdf-renderer` is down or `PDF_RENDERER_URL` is wrong.

### The data is right

4. **Every post present.** Compare the posts on tlpblack.net/blog with Analyses > Reports
   filtered on author TLPBLACK.
   - *Expect:* one Report per post published inside the freshness window since the connector
     started.
5. **Report fields and files.**
   - *Expect:* title, published date and URL match the post; a PDF and an HTML file are
     attached, each marked TLP:CLEAR; marking TLP:CLEAR on the Report.

### Nothing is duplicated

6. **Re-run.** Restart the container.
   - *Expect:* "0 created" and every post "already present".

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start with an import error | `microservices/` not mounted |
| Every run ends "1 failed (render)" and creates nothing | `pdf-renderer` unreachable or `PDF_RENDERER_URL` wrong |
| Reports without a PDF | The renderer found no `article` container on the page (logged as "No PDF for ...") |
| Posts missing | Older than `CONNECTOR_MAX_AGE_DAYS`, undated, or linked on another host (logged as skipped) |

## Known limitations

- The shared `microservices/` package is required; the container stops at start if it is not
  mounted.
- A Report written without a PDF (no usable article) is not re-rendered later, because the post
  is then skipped as already present.
- Posts without a parseable date are never imported.
- There is no dry-run mode.
- The classifier is sent only the feed description, and its failures are not logged.

## Tests

```
python -m pytest -q test_main.py      # offline; run from the connector folder with
                                      # microservices/ next to it
```

The tests cover:

- the deterministic Report id;
- slugs from post URLs;
- RFC 2822 date parsing;
- feed parsing, items without a link, HTTP errors, malformed XML, an empty feed and missing
  fields;
- the host allow-list;
- the render request through the real `microservices/make_pdf.py` client (only the HTTP call is
  faked): endpoint `/render/url` on port 8000, payload, timeout, raw PDF bytes, and the 422 and
  503 error mapping;
- render retries, a non-PDF payload, giving up, and no usable article;
- the HTML snapshot fetch;
- Report creation with the PDF and HTML files, the file names, the file markings and the field
  values;
- skipping existing Reports, renderer failure, undated, stale and off-site posts;
- author, marking and vocabulary at start;
- a full run, a feed failure, the per-run cap, the outcome counts, stopping at a renderer
  failure, and one run end to end through the real render client.
