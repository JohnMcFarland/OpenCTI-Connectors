# NIST NVD connector

Imports CVEs from the NIST National Vulnerability Database (NVD API 2.0) into OpenCTI as
Vulnerabilities, with the affected Software and the links between them.

- Source: `https://services.nvd.nist.gov/rest/json/cves/2.0` (public; an API key is optional).
- Connector type: `EXTERNAL_IMPORT`. Scope: `report,vulnerability,software`.
- Runs on its own schedule (every 4 hours by default). It needs no manual trigger.
- Output: Vulnerability, Software and relationship objects, plus one Report per NVD page.

## Expected utility

- **Coverage:** every CVE that NVD publishes or modifies, with NVD's description, CVSS 2.0,
  3.x and 4.0 scores and vectors, reference URLs (advisories, patches, exploits) and the
  affected products as CPE-based Software.
- **Analyst use:**
  - look up a CVE from a report, alert or scan and see its scores, references and affected
    products in the same graph as the threat reporting that mentions it;
  - pivot from a product (Software) to every CVE that names it;
  - filter or dashboard by CVSS severity, vector parts (attack vector, impacts) or version;
  - keep CVE records current: a CVE that NVD re-analyzes is updated in place on the next run.
- **What it is not:** no exploitation status (KEV), no CWE weakness data, no version ranges and
  no threat-actor links. It is reference data about vulnerabilities, not reporting about who
  exploits them.

## Design philosophy

- **Follow modifications, not publications.** The window is by NVD's last-modified date, so a
  CVE that is re-analyzed, rescored or rejected comes back and is updated in place. New CVEs
  are modifications too, so nothing is missed.
- **A window that only moves on success.** The saved state is the end of the last fully sent
  window. It moves only after every page has been sent, so an outage, a restart or a refused
  bundle never loses a CVE: the next run covers the whole gap in one window.
- **Respect NVD's limits.** Windows are cut into pieces of at most 120 days and pages of at
  most 2,000 CVEs (NVD's maximums), requests are spaced 10 seconds apart, 429 answers are
  honored, and the interval cannot be set under 2 hours, which is NVD's guidance for API
  users.
- **Deterministic ids.** Vulnerability ids come from the CVE id, Software ids from the CPE
  string and Report ids from the Report name and window end. Re-runs and overlapping windows
  update objects instead of duplicating them, and one CPE is one Software however many CVEs
  name it.
- **One Report per page.** Each NVD page becomes a Report holding its Vulnerabilities, so every
  imported CVE can be traced to the run and window that brought it in.
- **Each CVSS version in its own fields.** OpenCTI has separate fields for CVSS 2, 3 and 4, so
  no version overwrites another. A vector that does not match its version is left out,
  because OpenCTI rejects the whole object for one bad vector; the rest of the CVE still
  lands.
- **Bounded fan-out.** At most 50 Software per CVE, and only CPEs NVD marks vulnerable, so a
  very broad CVE cannot flood the graph.
- **Fall back rather than fail.** If OpenCTI refuses a bundle because of a custom relationship
  type, the bundle is resent with `related-to`.
- **A targeted, one-time refill.** CVEs that older versions lost (CVSS 4.0- or 2.0-only) can be
  resent once from a chosen date, in a separate work item, without moving the normal window.
- **Add and update only.** The connector never deletes anything in OpenCTI.

## What it does

On every run the connector:

1. Reads its saved state, which holds the end of the last successful run.
2. Asks NVD for every CVE **modified** between that point and now. A CVE that NVD re-analyzes or
   updates is therefore sent again, and the copy in OpenCTI is updated in place.
3. Splits the time window into pieces of at most 120 days, which is NVD's limit, and reads each
   piece in pages of up to 2,000 CVEs.
4. Turns each page into one STIX bundle and sends it to OpenCTI. The bundle holds a Report, the
   page's Vulnerabilities, the Software named in their CPE configurations, and Software ->
   Vulnerability relationships.
5. Saves the end of the window as the new state, but only once every page has been sent.
6. Waits `CVE_INTERVAL` hours, then starts again.

It only adds and updates. It never deletes anything in OpenCTI.

### Schedule, state and run lifecycle

**Interval:** `CVE_INTERVAL` hours between runs, 4 by default. Values under 2 are raised to 2,
  because NVD asks API users to poll no more than once every two hours.
- **The first run after a container start begins at once.** After that, the next run starts
  `CVE_INTERVAL` hours after the previous one ends.
- **State** (stored by OpenCTI for the connector):
  - `last_successful_ts`: the end of the last successful window, in epoch seconds.
  - `refill_done`: the refill date already completed (see "The first run and the one-time refill").
- **Work items:** each run opens an OpenCTI work item, visible under Data -> Ingestion ->
  Connectors -> NIST NVD.
  - A normal run is named `NIST NVD <start> -> <end>` and closes with
    `Run complete. Total: vulns=N, software=N, rels=N. State advanced.`
  - A failed run closes in error with `Run failed: <error>`.
- **Restarting the container loses nothing.** The next run starts from the saved state.
- **Requests to NVD:** at least `CVE_NVD_MIN_SECONDS_BETWEEN_REQUESTS` (10) seconds apart. An HTTP
  429 response is honored (Retry-After, otherwise a growing back-off). Each request is retried up
  to `CVE_NVD_MAX_RETRIES` (5) times.

### The first run and the one-time refill

**First run** (no saved state): looks back `CVE_INITIAL_LOOKBACK_DAYS` (1,825 days, about five
  years) of modifications. It is large: expect hours of NVD paging and a long OpenCTI queue.
- **Refill** (`CVE_REFILL_FROM=YYYY-MM-DD`): one extra pass from that date up to the last
  successful run.
  - It resends only the CVEs that have a CVSS 4.0 or 2.0 score and no CVSS 3 score. Older
    connector versions lost exactly these CVEs, because OpenCTI rejected their vectors.
  - It has its own work item, `NIST NVD refill <start> -> <end>`, which closes with
    `Refill Run complete. ... Window unchanged.`
  - It does not move the normal window.
  - It runs once for a given date. Once it succeeds, `refill_done` records the date and the
    refill is skipped from then on. A new date starts a new refill.
  - If the refill fails, it is closed in error and tried again on the next run. The normal run
    still goes ahead.
  - An invalid date is logged and ignored.
  - Leave the setting empty for no refill.
- Both can be large. OpenCTI processes them in order, so normal runs queued behind a big
  first run or refill reach OpenCTI late until the queue clears.

## What it creates in OpenCTI

### Vulnerability (one per CVE)

| Field | Value |
|---|---|
| Name | The CVE id, e.g. `CVE-2024-3400` |
| Description | NVD's English description (up to 20,000 characters). If NVD has none: "NVD record present but no description provided. vulnStatus=..." |
| External references | `cve` -> the CVE id; `url` -> every reference URL NVD lists (advisories, patches, exploits) |
| CVSS fields | See "How CVSS scores are stored" below |
| Author (created by) | The identity named in `CVE_REPORT_AUTHOR` (default "NIST NVD"), if it exists in OpenCTI |
| Marking | `CVE_REPORT_MARKING_DEFINITION_ID`, or else the marking named in `CVE_REPORT_MARKING_DEFINITION_NAME` (default TLP:CLEAR) |
| Confidence | `CVE_CONFIDENCE_LEVEL` (default 15) |
| STIX id | Deterministic, derived from the CVE id. A CVE always maps to the same object. |

### Software (one per CPE)

- Made from each vulnerable CPE 2.3 string in the CVE's configurations. Entries NVD marks
  `vulnerable: false` are skipped, and so are CPEs without a vendor or product.
- Name: `vendor product version`, or `vendor product` when the version is a wildcard.
  Example: `paloaltonetworks pan-os 11.1.0`.
- Fields: `x_opencti_cpe`, `x_opencti_vendor`, `x_opencti_product`, and `x_opencti_version` when
  known. The external reference `cpe` holds the full CPE string.
- At most `CVE_MAX_CPES_PER_CVE` (default 50) per CVE.
- The STIX id is deterministic, derived from the CPE string. The same CPE is one Software no
  matter how many CVEs name it.
- Turned off entirely with `CVE_CREATE_SOFTWARE_FROM_CPE=false`.

### Relationship

- Software -> `related-to` -> Vulnerability, one per CPE kept. The type can be changed with
  `CVE_SOFTWARE_RELATIONSHIP_TYPE`.
- If OpenCTI refuses a bundle because of the relationship type, the connector sends that bundle
  again with `related-to`.

### Report (one per NVD page)

- Name: `NVD CVEs - <window start> to <window end> (page startIndex=<n>, count=<m>)`, for
  example `NVD CVEs - 2026-12-17 20:49Z to 2026-12-18 00:49Z (page startIndex=0, count=214)`.
  The prefix comes from `CVE_REPORT_PREFIX`.
- Type `technical-report`; published = window end. The description gives the window and page.
- Contains the page's Vulnerabilities.
- The id is deterministic, derived from the name and the window end. If the same window and page
  are sent again, the existing Report is updated rather than duplicated.

### How CVSS scores are stored

Each CVSS version goes to its own OpenCTI fields. Where NVD lists several scores for one version,
the Primary (NVD) score is used, and otherwise the first.

| NVD metric | OpenCTI fields |
|---|---|
| CVSS 3.1 (or 3.0 if no 3.1) | `x_opencti_cvss_base_score`, `_base_severity`, `_vector_string`, `_attack_vector`, `_confidentiality_impact`, `_integrity_impact`, `_availability_impact` |
| CVSS 4.0 | `x_opencti_cvss_v4_base_score`, `x_opencti_cvss_v4_base_severity`, `x_opencti_cvss_v4_vector_string` |
| CVSS 2.0 | `x_opencti_cvss_v2_base_score`, `x_opencti_cvss_v2_vector_string` |
| (summary) | `x_opencti_cvss_version`: the newest version present, in the order 3.1, 3.0, 4.0, 2 |

- A vector string is stored only if it matches its version (`CVSS:3.`, `CVSS:4.` or `AV:` for
  v2). A malformed vector is left out and the rest of the CVE is still imported, because OpenCTI
  rejects the whole object when a vector is invalid.
- A CVE with no score at all (for example one still "Awaiting Analysis" at NVD) is imported
  without CVSS fields. It gains them on a later run once NVD scores it.

## Errors and retries

| Situation | What happens |
|---|---|
| NVD down, timing out or rate-limiting for longer than the retries | The run fails, its work item closes in error, and the state stays where it was. The next run covers the whole missed window. |
| OpenCTI refuses a bundle | The run fails as above. If the cause was the relationship type, the bundle is first resent with `related-to`. |
| A single bad value in one CVE (e.g. a malformed CVSS vector) | That field is left out and the CVE is still imported. |
| Author identity not found in OpenCTI | Logged at startup; objects are sent without an author. |
| Marking not found | Logged at startup as an error; objects are sent without a marking. |
| Any error inside the loop | Logged. The schedule keeps running and never exits. |

## Settings

All settings come from environment variables (see `docker-compose.yml`). `config.yml` only
documents the defaults.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | OpenCTI address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once and kept |
| `CONNECTOR_NAME` | `NIST NVD` | Name shown in OpenCTI |
| `CONNECTOR_SCOPE` | `report,vulnerability,software` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CVE_INTERVAL` | `4` | Hours between runs (minimum 2) |
| `CVE_REFILL_FROM` | empty | `YYYY-MM-DD`: a one-time refill from this date (see "The first run and the one-time refill") |
| `CVE_NVD_API_KEY` (or `NVD_API_KEY`) | empty | NVD API key; optional, raises NVD's rate limit |
| `CVE_NVD_BASE_URL` | NVD CVE API 2.0 | |
| `CVE_NVD_TIMEOUT_SECONDS` | `60` | Per request |
| `CVE_NVD_MAX_RETRIES` | `5` | Per request |
| `CVE_NVD_RETRY_BACKOFF_SECONDS` | `10` | Back-off unit; grows with each attempt |
| `CVE_NVD_MIN_SECONDS_BETWEEN_REQUESTS` | `10` | Spacing between NVD requests |
| `CVE_NVD_PAGE_SIZE` | `2000` | NVD maximum |
| `CVE_NVD_MAX_DAYS_PER_REQUEST` | `120` | NVD maximum |
| `CVE_INITIAL_LOOKBACK_DAYS` | `1825` | First run only |
| `CVE_CREATE_SOFTWARE_FROM_CPE` | `true` | Create Software and relationships |
| `CVE_MAX_CPES_PER_CVE` | `50` | Cap on Software per CVE |
| `CVE_SOFTWARE_RELATIONSHIP_TYPE` | `related-to` | |
| `CVE_CONFIDENCE_LEVEL` | `15` | Confidence on every object |
| `CVE_REPORT_PREFIX` | `NVD CVEs` | Start of each Report name |
| `CVE_REPORT_TYPE` | `technical-report` | |
| `CVE_REPORT_AUTHOR` | `NIST NVD` | Name of an existing OpenCTI identity used as author |
| `CVE_REPORT_MARKING_DEFINITION_ID` | empty | Marking id; takes precedence over the name |
| `CVE_REPORT_MARKING_DEFINITION_NAME` | `TLP:CLEAR` | Set in `docker-compose.yml`; the code itself has no default |

## Deploying

1. Create an OpenCTI user for the connector and give it the Connector role. Create an
   Organization identity named "NIST NVD" (or the value of `CVE_REPORT_AUTHOR`) to act as author.
2. Copy `docker-compose.yml` next to a `docker-compose.override.yml` that sets `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if you have one, the NVD API key. Never commit the
   override.
3. Run `docker compose up -d --build`. The image is `python:3.11-slim` with
   `requirements.txt` (pycti pinned to the platform's version). Memory limit: 1 GB.
4. Watch the log for `[schedule] Running every 4 hours.`, followed by `[CVE] NVD window: ...`.

Keep `pycti` in `requirements.txt` at the same version as the OpenCTI platform. A mismatch stops
the connector at startup with a `SystemExit` from `OpenCTIConnectorHelper`.

## Expected volume

**Normal run (every 4 hours):** usually a few hundred to about two thousand modified CVEs, plus
  their Software and relationships. NVD paging takes minutes.
- **Catching up after downtime:** a single run, sized by how long the connector was down. For
  example, three days is roughly 6,500 CVEs and 15,000 objects.
- **First run or refill:** can be hundreds of thousands of objects. OpenCTI's workers set the pace,
  not NVD.

## Analyst checks

Run these after installing, after any change, and whenever CVE freshness is in doubt. Each check
gives the place to look and the result to expect.

### It runs

1. **Registered and active.** Data -> Ingestion -> Connectors -> NIST NVD.
   - *Expect:* status active and a recent "last seen".
2. **A run every 4 hours.** Open the connector's works list.
   - *Expect:* a `NIST NVD <start> -> <end>` work about every `CVE_INTERVAL` hours. Each work's
     start equals the previous work's end, with no gaps.
3. **Runs complete.** Look at the latest works.
   - *Expect:* status complete, the message
     `Run complete. Total: vulns=..., software=..., rels=.... State advanced.`, and errors at or near 0.
   - Any work closed in error must be followed by a run whose window starts where the failed one
     started.
4. **The log agrees.** Read `docker logs <container>`.
   - *Expect:* `[schedule] Running every 4 hours.`, then for each run `[CVE] NVD window: ...` and
     `[CVE] Run complete. ...`.
   - *Problems:* tracebacks, repeated `[NVD] 429`, or `This is not a valid CVSS3 vector`.

### The data is right

5. **Freshness.** On nvd.nist.gov, pick a CVE modified in the last 8 hours. Search for it in
   OpenCTI under Arsenal -> Vulnerabilities.
   - *Expect:* present, with the description matching NVD.
6. **CVSS 3 CVE.** Open a recent CVE that NVD scored with CVSS 3.1.
   - *Expect:* the base score, severity and vector (`CVSS:3.1/...`) match the NVD page.
7. **CVSS 4.0-only CVE.** Find a CVE whose NVD page shows only a CVSS 4.0 score; some recent
   CNA-scored CVEs do.
   - *Expect:* the v4 base score, severity and `CVSS:4.0/...` vector are filled in, and the CVSS 3
     fields are empty.
8. **CVSS 2.0-only CVE.** Find an older CVE whose NVD page shows only a CVSS 2.0 score.
   - *Expect:* present, with the v2 score and vector (`AV:...`).
9. **References.** On any Vulnerability, open External references.
   - *Expect:* a `cve` reference with the id, and the same reference URLs NVD lists.
10. **Software.** On a CVE with CPE configurations, look at the Knowledge or relationships tab.
    - *Expect:* Software named `vendor product version`, each linked `related-to` the
      Vulnerability, with the CPE in its external reference.
11. **Author, marking, confidence.**
    - *Expect:* created by "NIST NVD", marking TLP:CLEAR, and confidence 15 (or your settings).
12. **Reports.** Search Reports for `NVD CVEs`.
    - *Expect:* one Report per page and window, named as described above, holding the page's
      Vulnerabilities.

### Nothing is duplicated

13. **No duplicates.** Search Vulnerabilities for one CVE id that NVD has modified several times.
    - *Expect:* exactly one Vulnerability.
    - Search Reports for one window name. *Expect:* exactly one Report.
14. **Restart safety.** Restart the container and look at the next work.
    - *Expect:* its window starts at the end of the last completed work, not five years back.
15. **Outage recovery.** After an NVD or network outage, look at the first successful work.
    - *Expect:* it covers the whole outage period in one window.
16. **Refill (when set).** Look for a `NIST NVD refill ...` work.
    - *Expect:* it finishes with `... Window unchanged.` and no refill work for the same date
      appears again.
    - Sampled CVSS 2.0- or 4.0-only CVEs from the refill period are now present.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than `CVE_INTERVAL` + 1 hours | The container is stopped or looping on an error: read the log |
| Works complete but newer CVEs are missing | OpenCTI's queue is behind (a large first run or refill); check the work's processed count |
| Works close in error with HTTP 403/404 | Bad NVD API key or base URL |
| Many `429` lines | Too frequent requests: raise `CVE_NVD_MIN_SECONDS_BETWEEN_REQUESTS` or add an API key |
| Objects without author or marking | The author identity or marking was not found at startup (see the log) |

## Known limitations

Reports list only the Vulnerabilities. The page's Software and relationships are imported but
  not attached to the Report.
- The NVD search link on each Report filters by **publication** date, while the window is by
  **modification** date. The link is a convenience, not an exact list of the page.
- The NVD publication and last-modified dates are not copied onto the Vulnerability. OpenCTI's
  created and modified dates reflect ingestion.
- CVSS 2.0 severity and the CVSS 3 sub-scores (exploitability, impact) are not stored.
- CVEs that NVD marks Rejected are imported with NVD's rejection text as the description. They
  are not removed.
- At most 50 CPEs per CVE become Software. Very broad CVEs are cut off.
- NVD's KEV, CWE and CPE-range fields (`versionStartIncluding`, etc.) are not imported.

## Tests

```
python -m pytest src
```

The tests make no network calls; NVD and OpenCTI are mocked. They cover:

- the 4-hour default and 2-hour minimum;
- work items opened and closed;
- a failed run closes in error and keeps the state;
- the loop survives errors;
- an empty window still advances;
- deterministic ASCII Report ids;
- each CVSS version to its own fields;
- malformed vectors left out;
- the refill runs once, sends only the CVEs it targets and keeps the window;
- a refill failure does not block the run;
- an invalid refill date is ignored.
