# NSA The Next Wave connector

An unfinished connector that would import issues of NSA's research journal *The Next Wave*,
published as PDFs on govinfo.gov, into OpenCTI. Each PDF link found on a listing page would
become one Report that cites the PDF.

**Status: not a working connector.** As published it stops at startup with a circular-import
error (see Known limitations). It has no compose file, no `config.yml` and no tests. The
description below is what the code would do once those problems are fixed.

- Source: a listing page set in `TNW_LISTING_URL` (no default), scanned for links to govinfo.gov
  PDFs.
- Connector type: `EXTERNAL_IMPORT` (a plain loop, not the standard connector run loop). Runs
  every 60 minutes by default.
- Output: Report containers only, with the govinfo PDF as an External Reference. The PDF is not
  downloaded or attached.

## Expected utility

- **Coverage:** *The Next Wave*, NSA's technical research journal, one Report per issue PDF.
- **Analyst use:** a dated pointer to each issue in OpenCTI, so research topics can be searched
  and cited with a stable government-hosted link.
- **What it is not:** no full text, no PDF copy, no entities or indicators. Each Report carries
  only the link text as its title and the PDF link.

## Design philosophy

- **Prefer the stable copy.** Issues are linked from the NSA site but hosted on govinfo.gov,
  whose package URLs do not change. The connector keeps only govinfo PDF links and uses the
  govinfo package id (for example `GPO-TNW-24-1-2023`) as the item's identity.
- **Minimal, safe publish.** Only a Report with an External Reference is written. No download,
  no observables, no relationships, so a wrong item costs little.
- **Gentle on the source.** The listing request waits 10 seconds plus up to 5 seconds of random
  jitter, sends browser-like headers, retries up to 4 times with exponential backoff, and tries a
  lowercase `/research/` variant of the URL when the first form fails.
- **Local memory of what was imported.** A JSON state file lists the imported ids. It is written
  after every successful Report, so a crash does not cause re-imports.

## What it does

Every `CONNECTOR_RUN_INTERVAL` minutes the connector:

1. Builds an OpenCTI helper (once per cycle).
2. Fetches `TNW_LISTING_URL` with pacing, retries and the lowercase fallback.
3. Collects every link containing `govinfo.gov` and ending in `.pdf`, deduplicated by URL. The
   id is the govinfo package name from `/pkg/<id>/`, else the URL; the title is the link text.
4. Drops ids already in the state file, and keeps at most `TNW_MAX_INGEST_PER_CYCLE` new ones.
5. For each, creates a Report and records the id in the state file.
6. Saves the state (last run time and a cycle counter), then sleeps.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | `<TNW_REPORT_PREFIX> \| <link text>`, for example `NSA TNW \| ...` |
| Description | "Ingested by NSA Published Reports connector. Source PDF: <url>" |
| Published, created, modified | The ingestion time, not the issue date |
| Author | Organization `TNW_REPORT_AUTHOR` (default "NSA/CSS"), created if missing |
| Marking | `TNW_REPORT_MARKING_DEFINITION_NAME` (TLP:CLEAR); none if it is not found |
| Confidence | `TNW_CONFIDENCE_LEVEL` (15) |
| External reference | Source name `govinfo.gov`, the PDF URL, external id = the package id |
| Report type | From the classifier service when `CRUCIBLE_COLLECTOR_URL` is set; otherwise `TNW_REPORT_TYPE` (`technical-report`) |
| Id | Random (no deterministic id) |

## Errors and retries

| Situation | What happens |
|---|---|
| Listing request fails | Up to 4 tries per URL form with backoff; then the cycle fails, is logged, and the next cycle tries again. |
| HTTP 403 from the listing | Extra backoff before the retry. |
| A Report cannot be created | Logged; the id is not recorded, so it is tried again next cycle. |
| State file unreadable | Treated as empty, so every listed PDF is imported again. |
| Marking not found | The Report is created with no marking. |

## Settings

All settings are environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_RUN_INTERVAL` | `60` | **Minutes** between cycles |
| `NSA_STATE_PATH` | `/opt/connector/state/state.json` | State file of imported ids |
| `TNW_LISTING_URL` | empty | Page to scan for govinfo PDF links (required) |
| `TNW_PDF_TIMEOUT` | `30` | Request timeout in seconds (used for the listing page) |
| `TNW_USER_AGENT` | `Mozilla/5.0 (compatible; OpenCTI-NSA-TNW/1.0)` | |
| `TNW_MIN_SECONDS_BETWEEN_REQUESTS` | `10` | Wait before each request |
| `TNW_JITTER_SECONDS` | `5` | Extra random wait, 0 to this many seconds |
| `TNW_MAX_INGEST_PER_CYCLE` | `30` | New Reports per cycle |
| `TNW_REPORT_PREFIX` | `NSA TNW` | Report name prefix |
| `TNW_REPORT_TYPE` | `technical-report` | Type used without a classifier answer |
| `TNW_REPORT_AUTHOR` | `NSA/CSS` | Author Organization |
| `TNW_CONFIDENCE_LEVEL` | `15` | |
| `TNW_REPORT_MARKING_DEFINITION_NAME` | `TLP:CLEAR` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

Not deployable as published. Before it can run:

1. Fix the circular import (see Known limitations).
2. Add `lxml` to `requirements.txt`, or switch the parser to `html.parser`.
3. Mount the shared `microservices/` folder at `/opt/microservices` (the code imports the
   classifier helper from two levels above `src/`).
4. Mount a volume at `/opt/connector/state`; the image does not create that folder.
5. Set `TNW_LISTING_URL` and the OpenCTI variables, and add a compose file.

## Expected volume

- **First cycle:** every govinfo PDF linked from the listing page, up to 30.
- **Later cycles:** only newly linked issues. New issues are rare, so most cycles write nothing.
- **Load on the source:** one listing request per cycle, plus retries.

## Analyst checks

### It runs

1. **Log.** Read the container log.
   - *Expect:* the settings echo, "TNW discovered=N new=M" and "Cycle complete".
   - *Today:* the log shows an `ImportError` about a partially initialized module and the
     container exits.

### The data is right

2. **One Report per issue.** Search Reports for "NSA TNW |".
   - *Expect:* one Report per linked issue, author "NSA/CSS", with a govinfo.gov External
     Reference whose external id is the package name.
3. **Dates.**
   - *Expect:* the published date is the import time, not the issue date (known limitation).

### Nothing is duplicated

4. **Re-run.** Restart the container with the state volume kept.
   - *Expect:* no new Reports for issues already imported.
5. **State loss.** With the state file removed:
   - *Expect:* duplicates. The Reports have random ids, so OpenCTI cannot merge them.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| `ImportError: cannot import name 'create_report_from_item'` at start | The circular import between `connector.py` and `opencti_publish.py` |
| `FeatureNotFound: lxml` | `lxml` is not installed |
| `ModuleNotFoundError: microservices` | The shared folder is not mounted at `/opt/microservices` |
| "Failed to process item" after a Report was created, and the same Reports again next cycle | The state folder does not exist, so the state cannot be written |
| `discovered=0` | `TNW_LISTING_URL` is empty or wrong, or the page no longer links govinfo PDFs directly |

## Known limitations

- **Cannot start.** `connector.py` imports `opencti_publish`, which imports `_utc_now_iso` back
  from `connector`. Run as a script, this re-imports `connector` while `opencti_publish` is half
  loaded, and Python raises `ImportError`.
- `BeautifulSoup(..., "lxml")` is used, but `lxml` is not in `requirements.txt`.
- The classifier import needs the shared `microservices/` folder, which nothing mounts.
- If the state folder is missing, the state write fails after each Report is created. The id is
  never recorded and the same Report is created again every cycle.
- Report ids are random and duplicates are prevented only by the local state file.
- The published date is the import time. The issue date is not read.
- The title is the link text, which may be generic (for example "PDF").
- A new OpenCTI helper is built every cycle, and no work items are opened, so runs do not show
  under the connector's works.
- Log messages still carry a development label ("Step 4").

## Tests

There are no tests for this connector.
