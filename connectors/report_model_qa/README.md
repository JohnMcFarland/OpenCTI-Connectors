# Report Model QA connector

A quality-assurance check for Report containers in OpenCTI. When run on a Report, it reads the
Report, everything it contains and its attached documents, checks them against a set of
data-model rules, and writes the result as a Note on the Report with a PASS or FAIL verdict.
It never creates, changes or deletes any other object.

- Source: the OpenCTI platform itself (the Report, its contained objects and relationships, its
  attached files, and a catalogue of named entities already in the platform).
- Connector type: `INTERNAL_ENRICHMENT`, scope `Report`. Runs when a Report is enriched.
- Output: one Note per run, attached to the Report, titled `QA [PASS]: <report name>` or
  `QA [FAIL]: <report name>` (with a check or cross mark), note type `QA`.

## Expected utility

- **Who uses it:** analysts and reviewers who build or curate Reports by hand or through
  extraction, and want a second pair of eyes before a Report is relied on.
- **What it catches:**
  - empty Reports and references that cannot be read;
  - missing name, description, author or marking on the Report;
  - entities with no relationship, relationships without a useful description, and
    observables not linked to any named actor or identity;
  - relationships missing required fields, with bad dates, or not allowed by the
    relationship policy;
  - relationships whose author or marking differs from the Report's;
  - duplicate entities and vendor-named Intrusion Sets without an author suffix;
  - labels that are not collection requirements, misused sightings and placeholder threat
    actors;
  - named entities and indicators found in the attached PDF that are missing from the
    Report.
- **Analyst use:** open the Note, work through the findings table section by section, and fix
  the Report. Re-run the enrichment to get a new Note.
- **What it is not:** not an auto-fixer and not an extractor. Document-derived items are
  suggestions for an analyst to validate; nothing is written to the graph except the Note.

## Design philosophy

- **Non-destructive.** The connector only reads, and writes one Note. A QA tool that edits
  what it is checking would hide the very problems it is meant to show.
- **One Note, one verdict.** The verdict is in the Note title, so a list of Notes shows which
  Reports passed without opening each one. The body is plain text, with one section per rule
  and four-column finding tables.
- **Severities that mean something.** Findings are BLOCKER, ERROR, WARN or INFO. Any ERROR,
  or any BLOCKER while `QA_FAIL_ON_BLOCKERS` is on, makes the verdict FAIL. Warnings are advice
  and do not fail a Report.
- **Read the source document, not only the graph.** Reports usually carry the source PDF. The
  connector extracts its text (pdftotext, then PyPDF2, then OCR of the first pages) and
  compares what the document names with what the Report contains. Gaps are the most common
  modeling error.
- **Know the platform's vocabulary.** A catalogue of names and aliases already in OpenCTI
  (malware, tools, intrusion sets, threat actors, campaigns, attack patterns, vulnerabilities,
  infrastructure, channels, courses of action) is built in memory and refreshed every
  `QA_KB_TTL_HOURS`. Document text is matched against it, so known entities are recognized by
  name and alias, not only by pattern.
- **Respect shared objects.** Author and marking provenance is checked only for relationships
  created around the Report's publication date (within `QA_PROVENANCE_GRACE_HOURS`). Older
  relationships are shared objects from earlier imports and are not held to this Report's
  provenance.
- **Encode the house modeling rules.** Labels are reserved for collection requirements
  (`CR-`, `REQ-` or `COLREQ-` prefixes). Sightings belong to observables and to System,
  Individual or Organization targets. Intrusion Sets defined by an outside vendor are named
  "Cluster (Vendor)". Relationships must fit a fixed allowlist of source type and relationship
  type.

## What it does

The connector listens for enrichment requests on Reports. For each request it:

1. Builds or refreshes the entity catalogue (up to 5,000 entries per type, 500 per page).
2. Reads the Report with its files.
3. Resolves every contained id as a relationship or an object. Ids that resolve as neither are
   recorded as unreadable.
4. Runs the checks:

   | Section | Code | What is checked | Severity |
   |---|---|---|---|
   | Containment | `QA.CONTAINMENT.001` | The Report contains nothing | BLOCKER |
   | Containment | `QA.CONTAINMENT.002` | Contained ids that cannot be read | WARN |
   | Contextualization | `QA.CONTEXT.002` | Entities with no relationship; relationships with no description; observables with no `related-to` link to an actor, campaign, organization, individual, system or incident | per finding |
   | Completeness | `QA.COMPLETENESS.001` | Report name, description, author and marking present | ERROR |
   | Completeness | `QA.COMPLETENESS.002` | Relationship required fields; description quality (at least 8 words, not just the relationship type or an endpoint name); date coherence (last seen before first seen, first seen before both endpoints) | WARN, or ERROR when more than `QA_REL_DESC_FAIL_THRESHOLD` of relationships have poor descriptions |
   | Completeness | `QA.COMPLETENESS.003` | Entities of the same type with the same normalized name | WARN |
   | Completeness | `QA.COMPLETENESS.004` | Intrusion Sets authored by someone other than the Report author, without a "(Author)" suffix | WARN |
   | Document Extraction | `QA.DOC.010`, `QA.DOC.020` | Text extracted from attached PDF, Markdown and text files; candidates found (see below); or no text could be extracted | INFO |
   | Reconciliation | `QA.RECONCILIATION.001` | Document candidates that are missing from the Report | by candidate type and confidence |
   | Categorization | `QA.CATEGORIZATION.002` | Report-scoped relationships whose author or marking differs from the Report's | WARN |
   | Relationships | `QA.RELATIONSHIPS.001` | Relationships not allowed by the built-in policy | per finding |
   | Marking | `QA.MARKING.001` | The Report has no marking | BLOCKER |
   | Sightings | `QA.SIGHTINGS.001` | Sightings from non-observables or to invalid targets | WARN |
   | Threat Actor | `QA.THREATACTOR.001` | Threat actors whose name suggests a placeholder ("unknown", "test", "sample" and similar) | WARN |
   | Labels | `QA.LABELS.001` | Labels without a collection-requirement prefix | WARN |

5. Document candidates come from three passes over the extracted text:
   - **deterministic patterns:** ATT&CK technique and mitigation ids, CAPEC ids, CVEs, IPv4 and
     IPv6 addresses, domains, emails, URLs, MD5, SHA-1 and SHA-256 hashes, ASNs, UNC cluster
     names, registry keys and mutexes (each capped), plus co-occurrence suggestions (UNC +
     technique, UNC + CVE);
   - **catalogue matches:** names and aliases of entities already in OpenCTI;
   - **contextual phrases** (when `QA_DOC_SMART_PARSE` is on): actor names after cues such as
     "tracked as", "also known as", "attributed to", and malware names after type words, each
     with a confidence; candidates under `QA_DOC_SMART_PARSE_MIN_CONFIDENCE` are dropped and at
     most `QA_DOC_SMART_PARSE_MAX_CANDIDATES` are kept.
6. Works out the verdict and severity counts.
7. Writes the Note: a disposition summary, then each section with its finding table (at most
   `QA_NOTE_MAX_FINDINGS` rows each), machine-readable evidence, and a snapshot of the settings
   and catalogue size.
8. Logs one line: verdict, entity and relationship counts, reconciliation gaps, duplicates and
   catalogue size.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Object | One Note per enrichment run |
| Title | `QA [<mark> PASS]: <report name>` or `QA [<mark> FAIL]: <report name>` |
| Content | The plain-text QA report (see What it does) |
| Note type | `QA` |
| Linked to | The Report |

Nothing else is created, changed or deleted. Each run adds a new Note; earlier Notes are kept.

## Errors and retries

| Situation | What happens |
|---|---|
| The Report cannot be read | Logged; the run returns "Report not found"; no Note. |
| A contained object or relationship cannot be read | Listed as unreadable (`QA.CONTAINMENT.002`); the run goes on. |
| A file cannot be downloaded or has no extractable text | Reported as `QA.DOC.020`; the other checks still run. |
| The catalogue cannot be fetched for a type | A warning; that type is left out of the catalogue. |
| OCR tools missing | OCR is skipped; pdftotext and PyPDF2 are still tried. |

There is no automatic retry. Run the enrichment again to repeat the check.

## Settings

All settings are environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token (also used to download files) |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Report Model QA (Non-Destructive)` | |
| `CONNECTOR_TYPE`, `CONNECTOR_SCOPE` | `INTERNAL_ENRICHMENT`, `Report` | |
| `CONNECTOR_AUTO` | pycti default (off) | When on, every new Report is checked automatically |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `QA_WRITE_NOTE` | `true` | `false` runs the checks and logs the verdict without writing a Note |
| `QA_NOTE_MAX_FINDINGS` | `50` | Rows shown per finding table |
| `QA_FAIL_ON_BLOCKERS` | `true` | BLOCKER findings make the verdict FAIL |
| `QA_ENFORCE_LABEL_POLICY` | `true` | Run the label check |
| `QA_ENFORCE_SIGHTINGS_POLICY` | `true` | Run the sightings check |
| `QA_THREATACTOR_REALWORLD_ONLY` | `true` | Run the placeholder threat-actor check |
| `QA_KB_TTL_HOURS` | `24` | Hours before the entity catalogue is rebuilt |
| `QA_DOC_OCR_MAX_PAGES` | `6` | Pages to OCR when text extraction fails |
| `QA_DOC_SMART_PARSE` | `true` | Run the contextual actor and malware pass |
| `QA_DOC_SMART_PARSE_MIN_CONFIDENCE` | `0.70` | Minimum confidence for contextual candidates |
| `QA_DOC_SMART_PARSE_MAX_CANDIDATES` | `80` | Maximum contextual candidates per Report |
| `QA_PROVENANCE_GRACE_HOURS` | `24` | Relationships created within this many hours before the Report's publication date (or later) are checked for provenance |
| `QA_REL_DESC_FAIL_THRESHOLD` | `0.50` | Share of relationships with poor descriptions above which the finding becomes ERROR |

The code also reads `QA_ATTACH_JSON`, `QA_MAX_FINDINGS_PER_RULE`, `QA_EMIT_VERDICT`,
`QA_REQUIRE_REL_EVIDENCE`, `QA_REQUIRE_REL_CONFIDENCE`, `QA_MIN_REL_CONFIDENCE`,
`QA_ENFORCE_REL_DATES`, `QA_MAX_TOTAL_FINDINGS` and `QA_FAIL_IF_GRAPH_INCOMPLETE`, but none of
them changes behavior (see Known limitations).

## Deploying

1. Copy `.env.example` to `.env` (never committed) and set `OPENCTI_URL`, `OPENCTI_TOKEN` and
   `CONNECTOR_ID`. Use a dedicated connector account that can read Reports, their files and
   contained objects, and create Notes.
2. Start it with `docker compose up -d`. The compose file joins an external Docker network
   named by `OPENCTI_NETWORK`; set that to the network your OpenCTI stack uses.
3. The image installs `poppler-utils` (pdftotext) and `tesseract-ocr` with English, so all
   three extraction steps work inside the container.
4. In OpenCTI, open a Report and run the enrichment "Report Model QA (Non-Destructive)".

## Expected volume

- **Per run:** one Note. The API cost grows with the Report: each contained id is read as a
  relationship and, if that fails, as an object, and relationships are read again by several
  checks. Large Reports with many relationships take noticeably longer.
- **Catalogue rebuild:** up to 5,000 entries per type across 10 types, once per
  `QA_KB_TTL_HOURS`, on the first run after the time has passed.
- **Idle:** nothing; the connector only works when asked.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Report Model QA (Non-Destructive).
   - *Expect:* active, type internal enrichment, scope Report.
2. **Enrichment available.** Open any Report and open its enrichment menu.
   - *Expect:* the connector is listed.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, the version and config; after a run, "QA complete: PASS" or "FAIL"
     with counts, and the catalogue health check.

### The output is right

4. **A Note appears.** Run it on a Report.
   - *Expect:* one new Note linked to the Report, titled with the verdict.
5. **A known bad Report fails.** Run it on a Report with no marking, or with no contained
   objects.
   - *Expect:* FAIL, with `QA.MARKING.001` or `QA.CONTAINMENT.001` as BLOCKER.
6. **Document reconciliation.** Run it on a Report whose attached PDF names a malware family
   or CVE that the Report does not contain.
   - *Expect:* the item listed under Document Extraction and as a gap under Reconciliation.
7. **No side effects.** Compare the Report's objects and relationships before and after.
   - *Expect:* unchanged.

### Nothing is duplicated

8. **One Note per run.** Run it twice on the same Report.
   - *Expect:* two Notes, one per run, and no other new objects.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No Note after a run | `QA_WRITE_NOTE=false`, or the account cannot create Notes (check the log) |
| Every Report FAILs on Completeness | Reports are missing descriptions or authors, or the description threshold is too strict |
| Document Extraction always says no text | Files not attached to the Report, or the download is refused for the account |
| Catalogue health check fails | The account cannot list entities, or the platform API changed |
| Runs are very slow | Very large Reports; each object and relationship is read several times |

## Known limitations

- `pycti` is pinned to 6.3.2, older than the platform version other connectors target; the
  client and platform versions may need to match.
- `QA_NOTE_MAX_ROWS` in `docker-compose.yml` and `.env.example` is not read; the code reads
  `QA_NOTE_MAX_FINDINGS`. `CONNECTOR_INTERVAL` is also not read.
- `QA_ATTACH_JSON` and the other settings listed above are read but unused. No JSON file is
  attached, and the relationship-evidence, confidence and date options do nothing: the rule
  that would use them (`rules/relationship_completeness.py`) is never called.
  `util/object_probe.py` is also unused.
- Sightings are read through the core-relationship API, which may not return them, so the
  sightings check may never see a sighting. This is unverified.
- The placeholder threat-actor check is a short keyword list, not a curated allowlist.
- Deterministic extraction is pattern-based: domain-like tokens in prose (file names, version
  strings) appear as candidates.
- OCR reads only the first `QA_DOC_OCR_MAX_PAGES` pages and only English.
- The Note title carries non-ASCII check and cross marks.
- The entity catalogue is in memory, so each restart rebuilds it on the first run.

## Tests

There are no tests in this folder. To check it by hand, run the enrichment on a Report you
know to be clean and on one you know to be broken (see Analyst checks).
