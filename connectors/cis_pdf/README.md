# CIA Studies in Intelligence (cis_pdf) connector

Imports issues of *Studies in Intelligence*, the journal of the CIA's Center for the Study of
Intelligence, into OpenCTI. Each published PDF becomes one Report with the original PDF attached.
"CIS" in the folder name refers to this CIA center; it is not the Center for Internet Security or
the Center for Immigration Studies.

- Source: a seed list of 81 PDF URLs on cia.gov (`seeds_urls.txt`), then the journal's listing
  page on cia.gov, checked once a month. Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Loops every 60 seconds by default; the seed list is worked
  through in batches, and the listing is checked every 30 days.
- Output: Report containers with the PDF attached (no entities, observables or relationships).
- A standalone connector. It does not use the shared kit, the `pdf-renderer` or a classifier.

## Expected utility

- **Coverage:** the unclassified issues and extracts of *Studies in Intelligence* from the seed
  list (mostly issues from about 2006 to 2025) plus every PDF found on the listing:
  intelligence history, tradecraft, analysis methods and book reviews by practitioners.
- **Analyst use:** a searchable library of professional writing on intelligence practice, for
  methodology, historical cases and citations.
- **Why the original PDF:** the journal is published as PDF; the connector stores the publisher's
  own file, not a re-render.
- **What it is not:** not threat reporting, no indicators and no entities. Each Report is a
  container for one journal PDF.

## Design philosophy

- **Seed once, then follow the listing.** The back catalogue is a fixed list of URLs, imported in
  small batches so a first start does not flood the platform. After that, the listing page is
  checked once a month and every PDF on it that is not yet imported is queued.
- **Dedup by URL.** A PDF counts as imported when a Report carries an External Reference with
  its URL, so restarts and re-runs do not duplicate. A reference with no Report (left by a
  failed Report step) does not count, so that PDF is tried again.
- **Failures are retried.** A failed seed item goes to a pending queue and is retried in later
  loops; the monthly check queues again every seed or listing URL still missing.
- **Durable progress.** A small state file records the seed position, whether the seed is done,
  the pending queue and the time of the last monthly check, so a restart continues where it
  stopped.
- **Polite and bounded.** At most `CIS_MAX_INGEST_PER_CYCLE` seed items and
  `CIS_MAX_INGEST_PER_CYCLE` queued items per loop, and one listing request per month.

## What it does

At startup the connector looks up (or creates) the author Organization and resolves the
TLP:CLEAR marking. Then, on each loop:

1. **Seed (until done).** Reads the seed file, takes the next `CIS_MAX_INGEST_PER_CYCLE` URLs
   after the saved cursor, and for each:
   - skips it when a Report carries an External Reference with that URL;
   - downloads the PDF to `CIS_DOWNLOAD_DIR` (a file already there is reused);
   - reuses or creates the External Reference, creates the Report, then attaches the PDF;
   - moves the cursor forward and saves the state; a failed item is added to the pending queue.
   When the cursor reaches the end, the seed is marked complete.
2. **Monthly check (every `CIS_MONTHLY_CHECK_DAYS`).** Fetches the listing page and collects all
   PDF links on it in page order. Every listing URL, and once the seed is complete every seed
   URL, that no Report carries yet is added to the pending queue.
3. **Pending queue.** Imports up to `CIS_MAX_INGEST_PER_CYCLE` queued URLs. A URL leaves the queue
   when it is imported, or after 3 failed attempts; the next monthly check queues it again
   while it is still missing.
4. Logs a heartbeat and sleeps `CONNECTOR_RUN_INTERVAL` seconds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | From the file name: `Studies in Intelligence Vol. <V>, No. <N> (<Month> <YYYY>)`, plus `, Unclassified Extracts` for extracts editions (for example `Studies in Intelligence Vol. 60, No. 3 (September 2016)`). Without a volume and number, the file name with separators turned into spaces. |
| Description | `Imported from CIA CSI Studies in Intelligence. Source URL: <url>` |
| Published | The issue date, the 1st of the month: the month and year in the file name, else the volume and number (volume N is year 1956 + N; numbers 1 to 4 are March, June, September, December), else a year alone (1 January), else the PDF's creation date; the import time only when none of these exists |
| Report type | `CIS_REPORT_TYPE`, default `open-source-reporting` |
| Author | Organization `CIS_AUTHOR_NAME`, default "CIA Center for Intelligence Studies" |
| Marking | TLP:CLEAR on the Report, when it resolves |
| Confidence | Not set (platform default) |
| External reference | The PDF URL, source name "CIA CSI Studies in Intelligence" |
| File | The original PDF, under its own file name |
| Id | Generated by the platform (not derived from the URL) |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Seed file missing | Logged as an error; the seed step does nothing until the file is there. |
| A seed PDF fails to download | Logged; the cursor moves on and the URL goes to the pending queue, which retries it in later loops (3 attempts), then at each monthly check. |
| External Reference or Report step fails | Logged; the URL is queued and retried as above. A reference without its Report does not count as imported. |
| File step fails | Logged; the Report exists, so the URL counts as imported and the PDF is not attached again. |
| Report lookup during dedup fails | A warning; an existing External Reference then counts as imported (no write). |
| Listing page unreachable | Logged; the check time is still saved, so the next listing check is a month later. Missing seed URLs are still queued. |
| Author identity cannot be created | The connector logs heartbeats forever and imports nothing until restarted. |
| TLP:CLEAR not found | A warning; Reports are written without a marking. |
| State file unreadable | A warning; defaults are used (the seed restarts from the top, and dedup skips what exists). |

## Settings

All settings are environment variables. `config.yml` lists the defaults for reference only; the
connector does not load it. The OpenCTI helper also reads its standard variables from the
environment.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_TYPE` | - | Set to `EXTERNAL_IMPORT` |
| `CONNECTOR_NAME` | `cis_pdf_connector` | |
| `CONNECTOR_RUN_INTERVAL` | `60` | Seconds between loops (minimum 5) |
| `CIS_SEED_FILE` | `/opt/connector/seeds_urls.txt` | Seed URL list, one per line; `#` lines ignored. The image ships the list at this path. |
| `CIS_STATE_DIR` | `/opt/connector/state` | Folder for `state.json` |
| `CIS_DOWNLOAD_DIR` | `/opt/connector/downloads` | Folder for downloaded PDFs |
| `CIS_DOWNLOAD_TIMEOUT_SECONDS` | `60` | Download and listing timeout (minimum 10) |
| `CIS_AUTHOR_NAME` | `CIA Center for Intelligence Studies` | Author Organization |
| `CIS_REPORT_TYPE` | `open-source-reporting` | Report type |
| `CIS_LISTING_URL` | the cia.gov Studies in Intelligence listing, all items on one page | Listing page for the monthly check |
| `CIS_MONTHLY_CHECK_DAYS` | `30` | Days between listing checks |
| `CIS_MAX_INGEST_PER_CYCLE` | `10` | Seed URLs per loop, and queued URLs per loop; 0 = no cap |

## Deploying

1. Use the template `docker-compose.yml`: it builds this folder and mounts `state/` and
   `downloads/`, so the seed progress, the pending queue and the PDF cache survive restarts.
2. The image ships the seed list at `/opt/connector/seeds_urls.txt`, the default
   `CIS_SEED_FILE`.
3. Put `OPENCTI_URL`, `OPENCTI_TOKEN` and `CONNECTOR_ID` in a `docker-compose.override.yml` that
   is never committed, on the OpenCTI Docker network.
4. For a first test, set `CIS_MAX_INGEST_PER_CYCLE=3` and stop the container after one loop.

## Expected volume

- **Seed:** 81 PDFs, 10 per loop by default, so the seed finishes in about 9 loops (minutes at
  the 60-second interval, plus download time).
- **After the seed:** every listing PDF not yet imported, queued once a month and imported 10 per
  loop. The first monthly check after this version can queue the listing's back catalogue
  (every PDF on the listing page, not only issues in the seed list).
- **Disk:** every downloaded PDF stays in `CIS_DOWNLOAD_DIR`; journal issues are often several
  MB each.
- **Load on cia.gov:** 81 downloads during the seed, then one listing request a month plus one
  download per new or retried PDF.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > the `CONNECTOR_NAME` you set.
   - *Expect:* active.
2. **Log.** Read the container log.
   - *Expect:* "Loaded seed URLs" with `parsed_urls: 81`, "Seed ingestion batch finished" lines,
     then "Seed ingestion complete." and regular "Heartbeat" lines.
   - *Problems:* "Seed file missing or not a file", "Cannot proceed without author identity ID",
     repeated download errors.
3. **State.** Read `state.json` in the state folder.
   - *Expect:* `seed_cursor` rising to 81, `seed_complete: true`, and `pending` emptying after
     each monthly check.

### The data is right

4. **Count.** Filter Reports by the author "CIA Center for Intelligence Studies".
   - *Expect:* about 81 Reports after the seed; failed downloads arrive later from the queue.
5. **Report fields.** Open one Report imported by this version.
   - *Expect:* a title like `Studies in Intelligence Vol. 60, No. 3 (September 2016)`, published
     on the issue month, type `open-source-reporting`, the external reference to the cia.gov
     PDF, TLP:CLEAR, and the PDF attached and readable.
6. **Monthly check.** After a month, or with `CIS_MONTHLY_CHECK_DAYS=1`, look for the issues
   on the listing.
   - *Expect:* one Report for each listing PDF, arriving over the following loops.

### Nothing is duplicated

7. **Re-run.** Delete `state.json` and restart.
   - *Expect:* the seed runs again but every URL is "already_ingested"; no new Reports.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Nothing imported, "Seed file missing" | `CIS_SEED_FILE` not pointing at the list inside the image |
| Heartbeats only, no imports | The author identity could not be created at startup |
| Fewer Reports than seed URLs | Failed downloads (moved or removed PDFs); retried from the queue and at each monthly check |
| Non-journal PDFs imported | The listing page links PDFs other than journal issues; every listing PDF is imported |
| "No issue date found; using the import time" | Neither the file name nor the PDF metadata gives a date |

## Known limitations

- Reports imported before this version keep their import-time `published` date, file-name
  title and `threat-report` type; only new Reports get the issue date, readable title and new
  type.
- The issue date is read from the file name (day always the 1st) or the PDF metadata, not from
  the listing page; a file name with a misleading date gives a wrong date.
- The monthly check imports every PDF on the listing page, journal issue or not.
- If the file step fails after the Report is created, the PDF is never attached.
- If the author cannot be created at startup, the connector never recovers without a restart.
- Reports have no confidence value and no deterministic id; the PDF file has no marking of its
  own.
- Downloaded PDFs are never deleted from the download folder.

## Tests

`tests/test_cis_pdf.py` holds offline unit tests (OpenCTI, downloads and the listing mocked):
issue dates and titles from file names, the PDF creation-date fallback, dedup needing a Report,
the default seed path and report type, failed seed items queued and retried, the queue limit,
and the monthly check queueing every new listing URL and missing seed URL.

```
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider tests
```

Check a deployment with `CIS_MAX_INGEST_PER_CYCLE=3` and the Analyst checks above.
