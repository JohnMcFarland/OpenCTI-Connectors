# CrowdStrike Intel Reports connector

Imports finished intelligence reports from CrowdStrike Falcon Intelligence into OpenCTI. Each
CrowdStrike report becomes one Report container with CrowdStrike's own PDF of the report
attached.

**Status:** Not deployed: it needs a vendor API account that is not currently available.

- Source: the CrowdStrike Falcon Intel API (combined report entities and report PDF
  endpoints), through the FalconPy library. Needs a CrowdStrike subscription and an API client
  with the "Reports (Falcon Intelligence): READ" scope.
- Connector type: `EXTERNAL_IMPORT`. Runs every 24 hours by default.
- Output: Report containers only, marked TLP:AMBER+STRICT (no entities, observables or
  relationships).

## Expected utility

- **Coverage:** CrowdStrike's finished intelligence: alerts, adversary reports, periodic
  summaries, vulnerability, malware and hunting reports, as the subscription allows.
- **Analyst use:**
  - read and cite CrowdStrike reporting next to other sources in one platform;
  - search the report library by title and date;
  - keep the original PDF, as published by CrowdStrike, with the Report.
- **What it is not:** no indicators, actors or malware objects are imported; only the report
  documents. Structured CrowdStrike data needs a different connector. The content is
  licensed and marked TLP:AMBER+STRICT.

## Design philosophy

- **The publisher's PDF, not a rendering.** CrowdStrike serves each report as a finished PDF,
  so the connector attaches that file as is. A report without a PDF is not imported.
- **Restricted by default.** Licensed vendor reporting must not spread beyond the
  organization, so every Report is marked TLP:AMBER+STRICT. The marking is fixed in code.
- **Use the existing CrowdStrike identity.** Reports are authored by an Organization named
  "CrowdStrike" that must already exist, so they line up with other CrowdStrike data in the
  platform instead of creating a second identity.
- **Map CrowdStrike types to report types.** The CrowdStrike report type is mapped to an
  OpenCTI report type (table below). A report-type classifier service, when configured, can
  refine it.
- **Resume from the last import.** Each cycle starts from the newest CrowdStrike Report
  already in the platform, so a long outage is caught up on the next run, and the first run is
  bounded by a lookback window.

## What it does

On every cycle the connector:

1. Opens a work record.
2. Works out the start time: the newest `published` date among Reports authored by
   "CrowdStrike", plus one second. When there are none, or the lookup fails, it uses now minus
   `CROWDSTRIKE_LOOKBACK_DAYS` (7 by default).
3. Asks the API for every report created since then, oldest first, 100 per page, until a short
   page.
4. For each report:
   - skips it if `CROWDSTRIKE_REPORT_TYPES` is set and the report's type is not in it;
   - skips it if a Report with exactly the same name already exists;
   - downloads the report PDF; skips the report if the download fails or is empty;
   - sends one bundle with the author and the Report, PDF attached, without updating anything
     that already exists.
5. Closes the work record with the counts (ingested, skipped, errors) and sleeps
   `CROWDSTRIKE_INTERVAL_HOURS` hours.

CrowdStrike type to OpenCTI report type:

| CrowdStrike type | Report type |
|---|---|
| Alert, Adversary Intelligence Report, Intelligence Summary, Monthly Report, Weekly Report, Threat Intelligence Report, Indicator Report, Hunting Report | `threat-report` |
| Vulnerability Report | `vulnerability-advisory` |
| Malware Analysis, Malware Report, Technical Analysis | `malware-analysis` |
| Anything else, or no type | `threat-report` |

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The CrowdStrike report name (`CrowdStrike Report <id>` when empty) |
| Published | The report's `created_date` (the import time if missing, with a warning) |
| Description | The report's short description |
| Author | The existing Organization "CrowdStrike" |
| Marking | TLP:AMBER+STRICT on the Report |
| Report type | From the type table above; replaced by the classifier's answer when `CRUCIBLE_COLLECTOR_URL` is set and the service answers (it is sent the title, short description and URL) |
| External reference | "CrowdStrike Falcon Intelligence", the report URL, with the CrowdStrike id and type in the description (only when the report has a URL) |
| File | `crowdstrike_<CrowdStrike id>.pdf` |
| Objects | Only the author identity |
| Id | OpenCTI's standard Report id from the name and published date |

No labels, entities, observables or relationships are created. The connector sets no
confidence of its own.

## Errors and retries

| Situation | What happens |
|---|---|
| Falcon API error while listing reports | The cycle is aborted and logged; the next cycle starts again from the same point. |
| PDF download fails or is empty | That report is skipped and logged. |
| An error on one report | Logged and counted; the cycle goes on with the next report. |
| Start-time lookup fails | Falls back to the lookback window; reports already present are skipped by name. |
| Classifier service down | The mapped report type is kept, without a warning. |
| "CrowdStrike" Organization or TLP:AMBER+STRICT marking missing | The connector refuses to start (and exits after 60 seconds). |
| `microservices/` package not reachable | The connector fails at start with an import error (see Deploying). |

The work record is closed as completed even when a cycle aborts; the reason is in its message.

## Settings

Environment variables are read first; a `src/config.yml` is used only if present.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `CrowdStrike Intel Reports` | |
| `CONNECTOR_TYPE` | `EXTERNAL_IMPORT` | |
| `CONNECTOR_SCOPE` | `identity,report` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_CONFIDENCE_LEVEL` | `75` (compose file) | Read by the platform helper; the connector itself does not set confidence |
| `CROWDSTRIKE_CLIENT_ID`, `CROWDSTRIKE_CLIENT_SECRET` | - | Falcon API client credentials (Reports READ scope) |
| `CROWDSTRIKE_BASE_URL` | `https://api.crowdstrike.com` | API region, for example `https://api.eu-1.crowdstrike.com` |
| `CROWDSTRIKE_API_TIMEOUT` | `60` | Seconds per API call, PDF downloads included |
| `CROWDSTRIKE_LOOKBACK_DAYS` | `7` | Days fetched when no CrowdStrike Report exists yet |
| `CROWDSTRIKE_INTERVAL_HOURS` | `24` | Hours between cycles (whole hours) |
| `CROWDSTRIKE_REPORT_TYPES` | empty | Comma-separated CrowdStrike type names to keep (case-insensitive); empty = all |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = mapped type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Create a Falcon API client with "Reports (Falcon Intelligence): READ".
2. Make sure the platform has an Organization named exactly "CrowdStrike" and the
   TLP:AMBER+STRICT marking.
3. Build the image from this folder (`docker compose build`, or
   `docker build -t crowdstrike-intel-reports .`).
4. Mount the shared `microservices/` folder read-only at `/microservices` in the container. The
   connector imports the classifier client from there and does not start without it. The
   compose file mounts `../microservices` there.
5. Supply the variables through an uncommitted `.env` or override (the compose file reads
   `OPENCTI_BASE_URL`, `CS_INTEL_REPORTS_OPENCTI_TOKEN`, `CS_INTEL_REPORTS_CONNECTOR_ID` and the
   `CROWDSTRIKE_*` values from the environment).
6. Start it and check the first cycle (see Analyst checks).

## Expected volume

- **Per cycle:** every CrowdStrike report created since the last imported one. The number
  depends on the subscription; there is no per-run cap.
- **First run:** 7 days of reports (`CROWDSTRIKE_LOOKBACK_DAYS`).
- **API load:** one listing call per 100 reports, one name lookup in OpenCTI per report, and
  one PDF download per new report.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > CrowdStrike Intel Reports.
   - *Expect:* active, with "last seen" within the interval.
2. **Works.** Open the connector's works.
   - *Expect:* one "CrowdStrike Intel Reports - <time>" work per cycle, with a message
     "Cycle complete - ingested: N, skipped: N, errors: N".
   - A message starting "Cycle aborted" means the Falcon API refused the listing.
3. **Log.** Read the container log.
   - *Expect:* "Connector initialized" with the author, marking, lookback and interval, then a
     "High-water mark" or "Using N-day lookback" line each cycle.

### The data is right

4. **Spot-check a report.** Pick a recent report in the Falcon console. Search its title under
   Analyses > Reports.
   - *Expect:* exactly one Report, author "CrowdStrike", marking TLP:AMBER+STRICT, published on
     the report's creation date.
5. **PDF.** Open the attached file.
   - *Expect:* the same PDF the Falcon console serves for that report.
6. **Report type.** Compare a vulnerability report and an alert.
   - *Expect:* `vulnerability-advisory` and `threat-report` (or the classifier's answer).
7. **Type filter.** If `CROWDSTRIKE_REPORT_TYPES` is set:
   - *Expect:* no Reports of other types, and "not in filter" skips in the log.

### Nothing is duplicated

8. **Next cycle.** After a second cycle:
   - *Expect:* "ingested: 0" unless CrowdStrike published new reports; no Report title appears
     twice.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start with an import error | `microservices/` not mounted at `/microservices` |
| Container exits at start, "no Organization identity named 'CrowdStrike'" | Create that Organization first |
| Every work says "Cycle aborted ... HTTP 401/403" | Wrong credentials, region or missing Reports scope |
| Reports listed but all skipped with "PDF download failed" | The API client lacks access to report files |
| Reports missing after an outage | A failed PDF older than a newer imported report is never retried (see Known limitations) |

## Known limitations

- The start time comes from the newest CrowdStrike-authored Report in at most the first 100
  returned by the platform, in no set order. With many Reports, or with other connectors also
  writing Reports authored by "CrowdStrike", it can start later than the last report this
  connector imported, and reports in between are missed.
- A report whose PDF download failed is not retried once a newer report has been imported,
  because the start time moves past it.
- Dedup is by exact Report name, across all authors. Two different reports with the same name
  keep only the first; a report renamed by CrowdStrike is imported again.
- The attached PDF carries no marking of its own; it relies on the Report's marking.
- The classifier is sent only the short description, not the report text, and its failures are
  not logged.
- A report without `created_date` is stamped with the import time.
- The interval is whole hours only.
- There are no tests and no dry-run mode.

## Tests

There are no automated tests in this folder. Check a deployment with the Analyst checks above.
