# NSA The Next Wave connector

Imports issues of NSA's research journal *The Next Wave*, published as PDFs on govinfo.gov,
into OpenCTI. Each PDF link found on a listing page becomes one Report that cites the PDF.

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
- **Local memory of what was imported, graph backstop.** A JSON state file lists the imported
  ids. It is written after every Report. Each Report also has a deterministic id derived from
  the PDF URL, checked in OpenCTI before creating, so a lost or unwritable state file does not
  cause re-imports.

## What it does

Every `CONNECTOR_RUN_INTERVAL` minutes the connector:

1. Builds an OpenCTI helper (once per cycle).
2. Fetches `TNW_LISTING_URL` with pacing, retries and the lowercase fallback.
3. Collects every link containing `govinfo.gov` and ending in `.pdf`, deduplicated by URL. The
   id is the govinfo package name from `/pkg/<id>/`, else the URL; the title is the link text.
4. Drops ids already in the state file, and keeps at most `TNW_MAX_INGEST_PER_CYCLE` new ones.
5. For each, reads its deterministic Report id in OpenCTI. If the Report exists, it only records
   the id; otherwise it creates the Report and records the id. The state file is saved after
   each item (its folder is created if missing).
6. Saves the state (last run time and a cycle counter), then sleeps.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | `<TNW_REPORT_PREFIX> \| <link text>`, for example `NSA TNW \| ...` |
| Description | "Ingested by NSA Published Reports connector. Source PDF: <url>" |
| Published | The issue year from the govinfo package id (for example `GPO-TNW-24-1-2023` gives 2023-01-01); the import time when the id carries no year |
| Created, modified | The import time |
| Author | Organization `TNW_REPORT_AUTHOR` (default "NSA/CSS"), created if missing |
| Marking | `TNW_REPORT_MARKING_DEFINITION_NAME` (TLP:CLEAR); none if it is not found |
| Confidence | `TNW_CONFIDENCE_LEVEL` (15) |
| External reference | Source name `govinfo.gov`, the PDF URL, external id = the package id |
| Report type | From the classifier service when `CRUCIBLE_COLLECTOR_URL` is set; otherwise `TNW_REPORT_TYPE` (`technical-report`) |
| Id | `uuid5(NAMESPACE_URL, PDF URL)`, written with `update=True` |

## Errors and retries

| Situation | What happens |
|---|---|
| Listing request fails | Up to 4 tries per URL form with backoff; then the cycle fails, is logged, and the next cycle tries again. |
| HTTP 403 from the listing | Extra backoff before the retry. |
| A Report cannot be created | Logged; the id is not recorded, so it is tried again next cycle. |
| State file unreadable | Treated as empty; listed PDFs whose Report already exists are recorded again, not re-created. |
| State file cannot be written | Logged as an error; the cycle continues. The next cycle finds the Reports by their ids and does not re-create them. |
| Marking not found | The Report is created with no marking. |

## Settings

The TNW settings are environment variables. `config.yml` holds the platform and connector
defaults; environment variables override it.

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

1. The compose file mounts the shared `microservices/` folder read-only at
   `/opt/microservices` (the code imports the classifier helper from two levels above `src/`),
   and a `./state` volume at `/opt/connector/state` for the state file. Keep the connector
   folder next to `microservices/`, as in the repository.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID`, `TNW_LISTING_URL` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose up -d --build`. To test first, set
   `TNW_MAX_INGEST_PER_CYCLE=3` and check the results.

## Expected volume

- **First cycle:** every govinfo PDF linked from the listing page, up to 30.
- **Later cycles:** only newly linked issues. New issues are rare, so most cycles write nothing.
- **Load on the source:** one listing request per cycle, plus retries.

## Analyst checks

### It runs

1. **Log.** Read the container log.
   - *Expect:* the settings echo, "TNW discovered=N new=M" and "Cycle complete".

### The data is right

2. **One Report per issue.** Search Reports for "NSA TNW |".
   - *Expect:* one Report per linked issue, author "NSA/CSS", with a govinfo.gov External
     Reference whose external id is the package name.
3. **Dates.**
   - *Expect:* the published date is January 1 of the issue year in the package id.

### Nothing is duplicated

4. **Re-run.** Restart the container with the state volume kept.
   - *Expect:* no new Reports for issues already imported.
5. **State loss.** With the state file removed:
   - *Expect:* no duplicates; the log shows "Report already in OpenCTI" for each issue.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| `ModuleNotFoundError: microservices` | The shared folder is not mounted at `/opt/microservices` |
| "Could not write state file" every cycle | The state volume is read-only or not writable; Reports are not duplicated, but each cycle re-checks every listed issue in OpenCTI |
| `discovered=0` | `TNW_LISTING_URL` is empty or wrong, or the page no longer links govinfo PDFs directly |

## Known limitations

- The shared `microservices/` folder is required at `/opt/microservices`; without it the
  container stops at start.
- The issue date is only the year from the package id (month and day are set to January 1);
  PDFs whose id carries no year get the import time.
- Only absolute govinfo links are recognised; a relative link on the listing page is ignored.
- The title is the link text, which may be generic (for example "PDF").
- A new OpenCTI helper is built every cycle, and no work items are opened, so runs do not show
  under the connector's works.

## Tests

```
python -m pytest -q test_connector.py      # offline; run from the connector folder with
                                           # microservices/ next to it
```

The tests cover:

- running `connector.py` as a script without an import cycle;
- listing parsing with `lxml`, deduplication and package ids;
- the deterministic Report id and the issue date from the package id;
- Report fields, including the id, published date and `update=True`;
- one cycle against a mocked OpenCTI and listing: Reports created, the state folder created and
  the state written, a second cycle served from the state file, no duplicates after the state
  file is lost or cannot be written, a failed create not recorded, the per-cycle cap, and no
  development label in the log;
- the helper configuration from `config.yml` and the environment.
