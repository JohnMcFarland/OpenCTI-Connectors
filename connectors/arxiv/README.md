# arXiv connector

Imports preprints from [arXiv](https://arxiv.org), the open-access preprint server, into
OpenCTI. Each paper becomes one Report with the paper's own PDF attached. By default it reads
the whole corpus, all subjects, from the earliest record, and then keeps up with new papers.

- Source: the arXiv OAI-PMH metadata API (`https://oaipmh.arxiv.org/oai`, `ListRecords`,
  metadata format `arXiv`) and the paper PDFs (`https://arxiv.org/pdf/<id>`). Public, no
  account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default; a run continues until the
  harvest is drained or the per-run cap is reached.
- Output: Report containers only (no entities, observables or relationships).
- A standalone connector. It uses the shared `microservices/` package only for the optional
  report-type classifier.

## Expected utility

- **Coverage:** every arXiv subject: computer science (including cryptography and security,
  `cs.CR`), physics, mathematics, quantitative biology, quantitative finance, statistics,
  electrical engineering and economics. Most of the corpus is not security research.
- **Analyst use:**
  - find the research behind a technique, attack class or defense (for example adversarial
    machine learning, side channels, post-quantum cryptography);
  - track what is being published in a field over time;
  - cite the primary source, with a link to the published journal version when one exists.
- **Why the real PDF:** arXiv serves the paper itself, so the attachment is the genuine
  document, not a rendering of a web page.
- **What it is not:** preprints are not peer-reviewed. No entities, CVEs, malware or actors
  are extracted from abstracts. It is a searchable library of papers, not threat data.

## Design philosophy

- **Use the API arXiv offers.** arXiv has a real metadata API (OAI-PMH), so there is no
  sitemap scraping, no page parsing and no browser. One `ListRecords` page returns fully
  structured records: id, dates, authors, title, categories, DOI, journal reference and
  abstract. No per-paper metadata request is needed.
- **Whole corpus by default, scoped by settings.** The breadth is intentional: arXiv is a
  multi-discipline source, and research outside security can matter too. To narrow it
  without code changes, set `ARXIV_OAI_SET` (for example `cs`, or `cs:cs:CR` for cryptography
  and security only) and/or `ARXIV_FROM_DATE`.
- **The genuine paper.** The PDF is fetched directly from `arxiv.org/pdf/<id>` and checked
  (the `%PDF-` signature or an `application/pdf` type, at least 1 KB). `ARXIV_FETCH_PDF=false`
  makes metadata-only Reports instead.
- **Direct fetch, no cloud dependency.** arXiv steers bulk full-text users to a requester-pays
  S3 bucket. That path needs cloud credentials and paid transfer, so it is not used. The cost
  of the direct path is accepted: a full backfill is a slow, polite crawl that honors HTTP 503
  and `Retry-After`.
- **Container-only.** One Report and one PDF per paper. A preprint has no reliably
  extractable threat entities, and a container-only design means the connector can only add
  documents, never pollute the graph, at any scale.
- **arXiv is the primary source.** The abstract page is the main External Reference, keyed by
  the arXiv id. When the record names a published version, its DOI is added as a second
  reference, so the chain from preprint to journal paper is kept.
- **Medium confidence.** Confidence is 50: arXiv is the primary source, but preprints are not
  peer-reviewed.
- **Resumable cursor, graph backstop.** The OAI cursor `{resumption_token, last_datestamp}`
  is saved in the connector state after each fully processed page, so an interrupted backfill
  resumes at the next page. The graph check on the abstract-page URL is the safety net: a
  re-scan after lost state imports nothing twice.
- **Identify the client.** A descriptive User-Agent is sent on every request, as arXiv's API
  terms ask.

## What it does

At start the connector resolves the "arXiv" author and the TLP marking, registers the report
type, and checks that the OAI endpoint answers `Identify` with a repository name. Then, on
every run:

1. Reads the saved cursor. With a saved resumption token it resumes there; otherwise it starts
   a `ListRecords` harvest `from=<last_datestamp>`, or from `ARXIV_FROM_DATE`, or from the
   beginning.
2. Pages through the records. arXiv resumption tokens expire daily; a rejected token
   (`badResumptionToken`) restarts the harvest from the last datestamp.
3. For each record:
   - deleted or empty records are counted and skipped;
   - if the per-run cap is reached, the cursor is saved and the run ends;
   - if an External Reference with the paper's abstract URL already exists, it is skipped;
   - otherwise the PDF is fetched (up to `ARXIV_PDF_RETRIES` tries). A paper whose PDF
     cannot be fetched is skipped and logged, never written without its PDF;
   - the Report is written and the PDF attached, then the connector waits
     `ARXIV_REQUEST_DELAY` seconds.
4. After each fully processed page, saves `{resumption_token, last_datestamp}` and waits
   `ARXIV_REQUEST_DELAY` seconds before the next page.
5. When no token is left, the harvest is drained. The run closes its work record with the
   counts and sleeps `ARXIV_POLL_INTERVAL` seconds. Later runs harvest from the last
   datestamp forward, which picks up new and updated papers.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The paper title (the arXiv id if there is none) |
| Published | The `created` date (first submission), else the OAI datestamp, at midnight UTC. With neither, the import time (logged as a warning). |
| Description | The abstract |
| Author | Organization "arXiv" |
| Marking | TLP:CLEAR, on the Report |
| Confidence | 50 |
| External reference 1 | `https://arxiv.org/abs/<id>`, source "arXiv", external id = the arXiv id. Its description lists the authors (cut at 1,500 characters, then "et al."), the categories, the journal reference and the comments. |
| External references 2..n | One per DOI: `https://doi.org/<doi>`, external id = the DOI, source name = the journal reference (or "Published version (DOI)") |
| File | `arxiv-<id>.pdf` (a `/` in old-style ids becomes `_`) |
| Report type | `open-source-reporting`, or the classifier's answer when one is configured (`CRUCIBLE_COLLECTOR_URL`). The classifier gets the title and abstract. |
| Id | Not set by the connector; the Report is written with `update=True` |

No labels are applied: arXiv categories are recorded in the reference description, not as
labels. No entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| OAI endpoint unreachable at start, or no repository name | The connector refuses to start. |
| The TLP marking cannot be found | The connector refuses to start. |
| OAI HTTP 503 | Waits for `Retry-After` (or the backoff) and tries again, up to `ARXIV_OAI_RETRIES` attempts. |
| Other OAI request error | Retried with doubling backoff, starting at the request delay. After the last attempt the run ends with an error in the log; the cursor stays at the last fully processed page. |
| Saved resumption token expired | The harvest restarts from the last datestamp. |
| OAI `noRecordsMatch` | Nothing new; the run ends cleanly. |
| Any other OAI error code | The run ends with an error in the log. |
| PDF HTTP 503 | Waits for `Retry-After` (or the backoff) and tries again. |
| PDF missing, not a PDF, or under 1 KB after `ARXIV_PDF_RETRIES` tries | The paper is skipped and counted as failed. It is not retried later (see Known limitations). |
| Classifier down or slow | The Report gets `open-source-reporting`; the failure is not logged. |

The work record is closed as processed even when the run ended on an error; the error is in
the log.

## Settings

Environment variables override `config.yml` (keys under `arxiv:`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `arXiv` | |
| `CONNECTOR_SCOPE` | `arxiv` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `ARXIV_OAI_BASE_URL` | `https://oaipmh.arxiv.org/oai` | OAI-PMH endpoint |
| `ARXIV_SITE_BASE_URL` | `https://arxiv.org` | Root for `/abs/<id>` and `/pdf/<id>` |
| `ARXIV_METADATA_PREFIX` | `arXiv` | OAI metadata format. The parser expects `arXiv`; other formats lose authors, DOI and journal reference. |
| `ARXIV_OAI_SET` | empty (all of arXiv) | OAI set, for example `cs` or `cs:cs:CR` |
| `ARXIV_FROM_DATE` | empty (the beginning) | Earliest datestamp (`YYYY-MM-DD`) for the first harvest |
| `ARXIV_POLL_INTERVAL` | `86400` | Seconds between runs |
| `ARXIV_REQUEST_DELAY` | `3` | Seconds between OAI pages and after each paper; also the first retry wait. Keep it at 3 or more. |
| `ARXIV_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `ARXIV_FETCH_PDF` | `true` | `false` = metadata-only Reports |
| `ARXIV_OAI_RETRIES` | `5` | Attempts per OAI request |
| `ARXIV_PDF_RETRIES` | `3` | Attempts per PDF |
| `ARXIV_CONFIDENCE` | `50` | |
| `ARXIV_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `ARXIV_TLP` | `TLP:CLEAR` | |
| `ARXIV_USER_AGENT` | `OpenCTI-arXiv-connector/1.0 (...)` | User-Agent for OAI and PDF requests |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Make the shared `microservices/` folder available at `/microservices` in the container.
   `main.py` imports the classifier client from it and does not start without it. The
   committed `docker-compose.yml` does not mount it and the image does not copy it, so add a
   read-only volume `../microservices:/microservices:ro` (see Known limitations).
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Decide the scope before the first run: `ARXIV_OAI_SET` and `ARXIV_FROM_DATE`. Check that the
   platform's object storage can hold the PDFs (see Expected volume).
4. Build and start: `docker compose up -d --build`. Run first with `ARXIV_MAX_REPORTS=3`, watch
   the `token=` and `from=` cursor lines in the log, then set it to `0`.

## Expected volume

- **Full corpus:** about 2.5 million papers and roughly 6.5 TB of PDFs when the connector was
  built, growing by about 20,000 papers a month. Every paper becomes a Report and a stored PDF.
- **Rate:** the connector waits `ARXIV_REQUEST_DELAY` (3 s) after every paper, plus the PDF
  download time, so it writes at most about 1,200 papers an hour. A full-corpus backfill takes
  months.
- **Scoped:** `ARXIV_OAI_SET=cs:cs:CR` or a recent `ARXIV_FROM_DATE` cuts this to a small
  fraction.
- **Steady state:** each daily run harvests the records whose datestamp is on or after the
  last one seen: new papers plus updated ones. Updated papers that are already imported are
  skipped by the reference check.
- **Metadata only:** with `ARXIV_FETCH_PDF=false` there are no PDF downloads and no stored
  files.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > arXiv.
   - *Expect:* active, with "last seen" recent. During a backfill a run can last many hours.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "arXiv OAI harvest run" work per run, closed with `Run complete: N created,
     M already present, K failed (PDF), D deleted/empty`.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, `OAI endpoint reachable: repository '...'` with the set and from
     date. Each run: `Starting harvest: token=yes|no, from=..., set=...`.
   - *Problems:* `Harvest error`, repeated `OAI 503 flow control`, many `PDF fetch attempt`
     warnings.

### The data is right

4. **A known paper.** Pick a recent paper in scope on arxiv.org. Search its title under
   Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the description is the abstract, the published date is the
     first submission date, the author is "arXiv", the marking is TLP:CLEAR, and the first
     external reference is the `arxiv.org/abs/<id>` page with the authors and categories in
     its description.
6. **Published version.** Pick a paper whose arXiv page shows a DOI.
   - *Expect:* a second external reference to `https://doi.org/<doi>`.
7. **PDF.** Open the attached file.
   - *Expect:* the paper as on arxiv.org (not a web page rendering).
8. **Cursor moves.** Compare the `token=` / `from=` lines of two runs.
   - *Expect:* the from date moves forward; during a backfill the token changes each page.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next run counts papers already present and creates none for them.
10. **One reference per paper.** Search `arxiv.org/abs/<id>` under Analyses > External
    references.
    - *Expect:* one reference, cited by one Report.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start with an import error | `microservices/` not mounted at `/microservices` |
| Container exits at start with "OAI endpoint unreachable" | arXiv down, or `ARXIV_OAI_BASE_URL` moved |
| Many "failed (PDF)" papers | arXiv throttling PDF downloads; raise `ARXIV_REQUEST_DELAY` |
| Runs start from the beginning again | Connector state was reset; the reference check prevents duplicates but the scan is slow |
| No new Reports while arXiv publishes | Scope set (`ARXIV_OAI_SET`) excludes them, or the cursor is stuck on a failing page (see the log) |

## Known limitations

- The committed compose file and image do not provide `microservices/`, which `main.py`
  imports unconditionally. Without a volume added in the override, the container fails at
  start.
- A paper whose PDF fetch fails is skipped and the cursor moves past it, so it is never
  retried unless the harvest is run again over that date range.
- When the per-run cap is reached in the middle of a page, the cursor saved is the token of
  the next page. The rest of the current page is never processed.
- Dedup checks only that the abstract-page External Reference exists. If the Report write
  fails after that reference is created, the paper is never retried.
- The Report has no deterministic id and is written with `update=True`. OpenCTI's own Report
  key (name and published date) decides matches, so two papers with the same title on the same
  day would merge.
- The attached PDF has no marking of its own.
- A paper with no usable date is stamped with the import time.
- Classifier failures are not logged, and the classifier sees only the abstract.
- A harvest that ends on an error still closes its work as processed; only the log shows the
  error.
- Bulk download through arXiv's S3 bucket is not implemented.
- No category labels: arXiv categories are only in the reference description.

## Tests

There are no automated tests for this connector. To check it by hand:

```
python -m py_compile main.py
```

then run it with `ARXIV_MAX_REPORTS=3` against a test platform and go through the Analyst
checks.
