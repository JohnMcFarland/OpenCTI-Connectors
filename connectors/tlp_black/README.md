# TLPBLACK connector

Imports research posts from the [TLPBLACK blog](https://tlpblack.net/blog), a cyber threat
intelligence and security research publisher, into OpenCTI. Each post becomes one Report with
a PDF of the page and a raw HTML snapshot attached.

- Source: the TLPBLACK RSS feed (`/rss.xml`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Status: **does not work as shipped.** It calls an older render-service interface that the
  shared `pdf-renderer` no longer offers, and it needs the shared `microservices/` package,
  which its compose file does not mount. See Known limitations.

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
- **Rendering is delegated.** The connector has no browser or PDF library; a render service
  loads the live page and returns the PDF and the HTML.

## What it does

On every run the connector:

1. Opens a work record and fetches `{base_url}/rss.xml`.
2. For each feed item with a link:
   - skips it if a Report with its id already exists;
   - asks the render service for the page (content selector `article`), retrying
     `TLP_BLACK_RENDER_RETRIES` times with doubling backoff that starts at the request delay;
   - if the render fails every time, counts the item as failed and moves on;
   - otherwise writes the Report, then attaches the PDF and, when present, the HTML snapshot;
   - waits `TLP_BLACK_REQUEST_DELAY` seconds after each new Report.
3. Stops early at `TLP_BLACK_MAX_REPORTS` new Reports, if set.
4. Closes the work record with the counts and sleeps `TLP_BLACK_POLL_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the URL when empty) |
| Published | The feed `pubDate` (UTC); the import time when the date is missing or unparseable |
| Description | The feed description |
| Author | Organization "TLPBLACK" |
| Marking | TLP:CLEAR on the Report |
| Confidence | 50 |
| External reference | The post URL (source name "TLPBLACK") |
| Files | `tlpblack-<slug>.pdf` and `tlpblack-raw-<slug>.html` |
| Report type | From a report-type classifier service when `CRUCIBLE_COLLECTOR_URL` is set (sent the title and description); `open-source-reporting` otherwise or on failure |
| Id | `uuid5(NAMESPACE_URL, post URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable or unparseable | The work is closed in error; the next run tries again. |
| Render fails after all retries | That post is counted as failed and tried again on the next run. |
| Post has no usable date | It is written with the import time as published date, and a warning is logged. |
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
| `RENDER_SERVICE_URL` | `http://pdf-renderer:8080/render` | Render service endpoint (older interface; see Known limitations) |
| `RENDER_TIMEOUT` | `120` | Seconds per render, sent to the service; the HTTP call waits 30 seconds longer |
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

As shipped, the container does not start and could not render if it did. To run it:

1. Mount the shared `microservices/` folder read-only at `/microservices` (the compose file
   lacks this mount; the Dockerfile copies only this folder).
2. Point `RENDER_SERVICE_URL` at a service that accepts `POST` with `url`, `content_selector`,
   `hide_selectors` and `timeout_sec` and returns JSON with base64 `pdf` and `html`, or port the
   connector to the shared connector kit and `pdf-renderer`.
3. Supply `OPENCTI_URL`, `OPENCTI_TOKEN` and `CONNECTOR_ID` through an uncommitted
   `docker-compose.override.yml`, start with `TLP_BLACK_MAX_REPORTS=3`, and check the results.

## Expected volume

- **Per run:** the whole feed (about 9 posts when the connector was written). Only posts not
  yet in OpenCTI are rendered, so a normal run writes nothing or one new post.
- **First run:** every post in the feed; there is no age limit.
- **Load on the site:** one feed request per run and one render per new post.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > TLPBLACK.
   - *Expect:* active, with "last seen" within a day.
2. **Works.** Open the connector's works.
   - *Expect:* one "TLPBLACK blog enumeration run" per day, completed, with "Run complete: N
     created, N already present, N failed (render)".
3. **Log.** Read the container log.
   - *Expect:* "RSS feed returned N items" each run.
   - *Problems:* "Render attempt 3/3 failed" for every post means the render service is wrong
     or missing.

### The data is right

4. **Every post present.** Compare the posts on tlpblack.net/blog with Analyses > Reports
   filtered on author TLPBLACK.
   - *Expect:* one Report per post.
5. **Report fields and files.**
   - *Expect:* title, published date and URL match the post; a PDF and an HTML file are
     attached; marking TLP:CLEAR.

### Nothing is duplicated

6. **Re-run.** Restart the container.
   - *Expect:* "0 created" and every post "already present".

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start with an import error | `microservices/` not mounted |
| Every run ends "N failed (render)" and creates nothing | The render service does not offer the expected interface (the case with the shared `pdf-renderer`) |
| Reports with the import day as published date | The feed item had no parseable date |

## Known limitations

- **Render interface mismatch.** The connector posts to `http://pdf-renderer:8080/render` and
  expects JSON with a base64 PDF and HTML. The shared `pdf-renderer` listens on port 8000 and
  offers `/render/url` and `/render/html`, which return a PDF. Against it every render fails
  and no Report is written.
- **Missing shared package.** `main.py` imports `microservices.classify_report` without a
  fallback, and neither the Dockerfile nor the compose file provides it, so the container stops
  at start unless the folder is mounted.
- A post without a parseable date is stamped with the import time.
- The attached files carry no marking of their own.
- There is no age limit, no host allow-list on feed links, and no dry-run mode.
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
- the render request and its timeout;
- render retries and giving up;
- Report creation with the PDF and HTML files, the file names and the field values;
- skipping existing Reports, a failed render, and the import-time fallback for a bad date;
- author, marking and vocabulary at start;
- a full run, a feed failure, the per-run cap and the outcome counts.

The tests mock the render service, so they pass even though the real service interface no
longer matches.
