# Shared connector package (microservices)

A Python package of shared code used by the Report connectors in this repository. It is not a
connector and does not run on its own. Connectors mount it read-only at `/microservices` and
import from it.

- Contents: the connector kit, the PDF client, the report-type classifier helpers and the
  freshness gate.
- Used by: most article connectors in this repository. When this was written, about 90 connector
  folders imported the PDF client, about 95 the inline classifier helper, about 40 the connector
  kit and about 15 the freshness gate directly.
- No Dockerfile and no requirements file of its own: each connector image supplies the libraries
  (pycti, requests, PyYAML).

## Expected utility

- **For connector authors:** a new article connector needs only its source-specific parts (how to
  list items, their URL, date and body). The kit does the rest, the same way in every connector.
- **For operators:** every kit connector has the same settings, the same log lines, the same
  failure behavior and the same Report shape, so one set of checks works for all of them.
- **What it is not:** it does not render PDFs itself (the separate `pdf-renderer` service does)
  and it does not classify reports itself (a separate classifier service does).

## Design philosophy

- **Fix once, fix everywhere.** Behavior that every Report connector needs lives here. A fix in
  the kit reaches every kit connector at once.
- **Mounted, not copied.** Connectors mount the folder instead of copying it into their image, so
  every connector runs the same version after a restart, without a rebuild.
- **Deterministic Reports.** The kit makes the Report id from the article URL
  (`uuid5(NAMESPACE_URL, url)`) and checks for it before anything is rendered. Reports are
  created with `update=False`, so an existing Report is never rewritten.
- **Fail closed on markings.** The kit refuses to start when the configured TLP marking cannot be
  found, so nothing is ever written unmarked. PDFs get the same marking as their Report.
- **The poll never waits for the classifier.** Reports are written at once with a default type.
  A background worker asks the classifier for the real type and patches it in later. The queue is
  a folder of job files that survives restarts.
- **Outages are not the article's fault.** A renderer outage stops the run and the next poll
  retries. Only a refusal (the page has no usable article, the URL is blocked or the HTML is too
  large) skips an item, and a refused item is not rendered again on every poll.
- **Forward-only collection.** The freshness gate rejects old and undated items. Undated items
  are never stamped with the ingestion time.

## What it contains

| File | What it does | Used by |
|---|---|---|
| `report_connector.py` | The connector kit: base class `ReportConnector`, the `Article` record, shared settings, startup, the per-item pipeline, the run loop, the dry run and `main()` | Kit connectors (subclasses) |
| `classify_queue.py` | Background report-type classification: a file queue and one worker thread | The kit |
| `classify_report.py` | `classify_report()`: one inline call to the classifier service, with a fallback type on any error | Non-kit connectors |
| `make_pdf.py` | Client for the `pdf-renderer` service (`render_live_pdf`, `render_html_pdf`), `attach_pdf` and `resolve_marking_id`. Also two older local renderers (WeasyPrint and Playwright). | Almost every article connector; the older renderers by a few connectors only |
| `freshness.py` | `is_fresh(published)`: the shared age gate | The kit and some crawling connectors |
| `test_report_connector.py` | Unit tests for the kit; its `FakeHelper` is also used by the tests of kit connectors | - |
| `test_classify_queue.py` | Unit tests for `classify_queue.py` | - |
| `test_make_pdf_html.py` | Unit tests for the PDF client | - |
| `test_classify_report.py` | Unit tests for `classify_report.py` | - |

### The connector kit

A kit connector sets `NAME`, `AUTHOR_DESCRIPTION`, `FILE_PREFIX` and `RENDER_MODE`, and implements
`fetch_items`, `item_url`, `item_published` and `build_article` (optionally `setup`,
`skip_reason`, `describe_cycle` and `startup_check`). On start the kit:

1. upserts the author Organization, resolves the TLP marking (fail-closed) and registers the
   default report type in the `report_types_ov` vocabulary (non-fatal);
2. starts the classify worker, when a classifier URL is set and the account may update Reports;
3. runs the connector's startup check (non-fatal);
4. polls forever.

On each poll it:

1. calls `fetch_items`; `None` means the fetch failed and the poll is skipped;
2. opens a work item `<NAME> poll`;
3. for each item: stops at `CONNECTOR_MAX_REPORTS`; skips items with no URL, undated or stale
   (and whatever the connector's own `skip_reason` rejects); skips items the renderer refused
   earlier; skips items whose Report id already exists and holds a PDF (on the first poll after
   a start, such Reports that still have exactly the default type are queued for classification
   once). A Report that exists without a PDF (the upload failed after the Report was written)
   is rendered again and the PDF is attached to it; no second Report is created;
4. renders the PDF:
   - `RENDER_MODE = "html"`: posts the article HTML to `/render/html`. Under 200 characters of
     text, the PDF is made from the title and summary with the note "Article body not available
     from source.";
   - `RENDER_MODE = "url"`: posts the URL and site selectors to `/render/url`, and the renderer
     loads the live page;
5. creates the Report (name, description capped at 2,000 characters, published date, default
   report type, confidence, author, marking, External References), attaches the marked PDF as
   `<FILE_PREFIX>-<last URL segment>.pdf` and queues the classify job;
6. waits `CONNECTOR_REQUEST_DELAY` seconds;
7. closes the work item with the counts: created, from summary, already present, stale or
   undated, and when not zero the other skips in their own buckets (promotion, page or lookup
   error, filtered), refused, refused earlier and not retried, missing PDF attached, queued.

`--dry-run` (or `CONNECTOR_DRY_RUN=true`, which repeats every poll interval) builds no OpenCTI
helper, renders nothing and prints what would be written.

### The classify queue

- One JSON job file per Report, named after the Report's UUID, written atomically. A file is
  removed only after its result is applied, so a restart can repeat a job but never lose one.
- The worker takes the oldest due job and posts the title, description and the first 4,000
  characters of text to `<classifier URL>/classify`. It uses a 10-second connect timeout and a
  2-hour read guard, with no shorter read deadline, so a slow classifier is waited for.
- Outcomes:
  - classifier unreachable, HTTP error or no type in the answer: retry in 5 minutes;
  - the classifier fell back (`method: fallback`): retry in 30 minutes, up to `CLASSIFY_RETRIES`
    times, then keep the default type;
  - same type as the default: the job is dropped;
  - a new type: `report_types` is replaced on the Report; a refused patch is retried in 5
    minutes.
- The worker starts only when the account has `KNOWLEDGE_KNUPDATE` (or `BYPASS`). Without it,
  jobs are still queued and an error is logged.

### The inline classifier helper

`classify_report(title, description, content, source, source_url, default_types, logger)` posts
to `<CRUCIBLE_COLLECTOR_URL>/classify` and returns `[report_type]`. With no URL set it makes no
call. On any failure (network, timeout, HTTP error, bad JSON, empty type) it returns
`default_types` and, when a logger is given, logs a warning that names the source and the title.
The `collection_requirements` field of the answer is ignored. Without `default_types` the
fallback is `["threat-report"]`, kept for older callers.

### The PDF client

- `render_live_pdf(url, title, connector, byline, selectors, strip, timeout, headers)` and
  `render_html_pdf(html, title, source_url, connector, byline, min_chars, timeout)` post JSON to
  the `pdf-renderer` service and return PDF bytes.
- Failures map to two exceptions:
  - `RendererUnavailable`: the service is unreachable, busy, timed out or returned 5xx;
  - `ContentUnavailable`: HTTP 403 (URL blocked), 413 (article HTML too large) or 422 (no
    usable article).
- The HTTP timeout is the render timeout plus 30 seconds.
- `attach_pdf` uploads a PDF to a Report with the file itself marked. `resolve_marking_id`
  looks up a marking by its definition.
- `render_html_to_pdf` (WeasyPrint) and `render_page_to_pdf` (Playwright) are older local
  renderers. They need WeasyPrint or Playwright in the calling connector's image.

### The freshness gate

`is_fresh(published, now=None, max_age_days=None)` returns `(True, "fresh")` or `(False, reason)`.
It accepts a datetime or an ISO 8601 string (naive means UTC). Missing or unparseable dates are
"undated", always. The maximum age is the `max_age_days` argument when given (the kit passes its
`report.max_age_days` setting), else `CONNECTOR_MAX_AGE_DAYS`, default 7. A value of 0, a negative
or an invalid value falls back to 7, so a typo never turns the gate off.

## Errors and retries

| Situation | What happens |
|---|---|
| `fetch_items` returns `None` | The poll is skipped with a warning; no work item is opened. |
| Renderer unavailable | The run stops; the work item is closed with "Stopped: pdf-renderer unavailable"; the next poll retries. |
| Renderer refuses the item (403/413/422) | The item is counted as refused and skipped. The refusal is remembered for 30 days (in memory, and in `render-refusals.json` next to the classify queue folder when that folder's parent exists, normally the `/state` volume), so later polls skip it without rendering. |
| PDF upload fails after the Report was written | The run ends in error. The next poll finds the Report without a PDF, renders it again and attaches the PDF to the same Report. |
| Any other error during a poll | The work item is closed in error; the loop logs it and polls again after the interval. |
| TLP marking not found | `RuntimeError` at startup; the connector does not start. |
| Vocabulary entry cannot be registered | A warning; startup continues. |
| Classifier problems | See the classify queue and the inline helper above; a Report always keeps at least the default type. |
| A classify job cannot be queued | A warning; the Report write is never undone. |

## Settings

These are read by the kit (and by `freshness.py`, `make_pdf.py` and `classify_report.py`). Each
kit connector can also set them in its `config.yml` under `report:`; environment variables win.

| Variable | Default | Meaning |
|---|---|---|
| `CONNECTOR_POLL_INTERVAL` | `3600` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between written Reports |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written, once per poll interval |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; `config.yml` key `report.max_age_days`; 0 or invalid = 7 |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The `pdf-renderer` service (environment only) |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | Report confidence |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on Reports and files |
| `REPORT_AUTHOR_NAME` | the connector's `NAME` | Author Organization |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per call of the inline helper `classify_report()`; the kit's queue does not use it |
| `CLASSIFY_RETRIES` | `3` | Classifier fallbacks before the default type is kept |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder; put it on a volume. Renderer refusals are kept in `render-refusals.json` in its parent folder |

## Deploying

1. Keep this folder next to the connector folders. Each connector's compose file mounts it as
   `../microservices:/microservices:ro`. The connector's `main.py` adds the parent of its own
   folder to `sys.path`, so `/microservices` sits next to `/app`.
2. Run the `pdf-renderer` service on the same Docker network as the connectors.
3. For kit connectors, mount a writable volume at `/state` for the classify queue and the
   remembered renderer refusals.
4. A change here takes effect in a connector when its container restarts; no image rebuild is
   needed.

## Analyst checks

These checks apply to any kit connector.

### It runs

1. **Startup.** Read the connector log after a start.
   - *Expect:* "Resolved author identity", "Resolved marking TLP:CLEAR", a "classify:" line
     (worker started, or URL not set) and "<NAME> connector started."
2. **Polls.** Open the connector's works.
   - *Expect:* one "<NAME> poll" work per interval, closed with a "Run complete" summary.

### The data is right

3. **Report shape.** Open a Report from a kit connector.
   - *Expect:* author = the source Organization, TLP:CLEAR on the Report and on its PDF, one
     External Reference to the article URL, no labels or related entities.
4. **Classification.** With a classifier configured, list the job folder (`/state/classify-queue`).
   - *Expect:* the queue drains; the log shows "classified <url>: ... -> <type>" lines.

### Nothing is duplicated

5. **Restart.** Restart a kit connector.
   - *Expect:* the first poll counts existing items as "already present" and creates none of them
     again.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| `ModuleNotFoundError: microservices` | The folder is not mounted at `/microservices` |
| "Could not resolve marking" at start | The TLP marking named in `REPORT_TLP` does not exist on the platform |
| "Stopped: pdf-renderer unavailable" in every work | The renderer is down or unreachable at `PDF_RENDERER_URL` |
| "worker NOT started" | The connector account lacks `KNOWLEDGE_KNUPDATE` |
| Queue folder keeps growing | The classifier is unreachable or keeps falling back |

## Known limitations

- The kit opens a work item on every poll, even when nothing is new.
- `PDF_RENDERER_URL` is read from the environment only, not from `config.yml`.
- `report.max_age_days` in `config.yml` reaches the kit's gate only. Connectors that call
  `is_fresh` themselves, or work out their own listing window from `CONNECTOR_MAX_AGE_DAYS`,
  still read the environment.
- A remembered refusal is retried only after 30 days. A page that was refused for a passing
  reason waits that long, unless the refusals file is removed and the connector restarted.
- Reports are told apart from Reports without a PDF by their files: a Report that holds any
  `.pdf` file counts as complete.
- The older WeasyPrint and Playwright renderers are still here for the few connectors that use
  them. They render without the cleaning the `pdf-renderer` service does.

## Tests

```
cd microservices
python -m pytest -q test_classify_report.py test_make_pdf_html.py      # offline
cd ..
python -m pytest -q microservices/test_report_connector.py microservices/test_classify_queue.py
```

The kit and queue tests import `microservices`, so they run from the folder above this one.

`test_report_connector.py` covers the write pipeline (deterministic id, marking, default type,
`update=False`), the gate and the skip buckets, the renderer outage and refusal paths, the
remembered refusals (in memory, across a restart, the 30-day expiry), the PDF attached to a
Report that lacks one, the cap, the classify queueing, the dry run and the max-age setting
(default, `config.yml`, environment, 0 and bad values fall back to 7).

`test_classify_queue.py` covers the job files, the worker outcomes and the rights check.

`test_make_pdf_html.py` covers the `/render/html` payload and the status mapping (403, 413 and
422 refuse the article; 5xx is an outage).

`test_classify_report.py` covers:

- no call when the classifier URL is unset;
- a successful answer, with `collection_requirements` ignored;
- fallbacks on timeout, connection error, HTTP error and an empty or missing type, each logged;
- silence on failure when no logger is given;
- the old `threat-report` default for callers that pass no default;
- the timeout setting (valid, empty, invalid, zero and negative values).
