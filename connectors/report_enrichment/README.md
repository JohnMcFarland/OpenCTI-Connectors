# Report Enrichment connector

An enrichment connector that reads the text of one OpenCTI Report (its attached PDF, Markdown or
text files, its description and content, and its notes) and turns what it finds into graph
objects: it links known entities, creates missing ones, draws relationships, and writes
Assessment Notes and a summary Note on the Report.

- Source: the Report itself, and the platform's existing entities (as a lookup catalogue).
- Connector type: `INTERNAL_ENRICHMENT`, scope `Report`. Runs when an analyst triggers it on a
  Report; it has no schedule.
- Output: links to existing entities, new SDOs and observables, relationships, Assessment Notes
  and one summary Note, all added to the Report.
- Reuses the text extraction, entity catalogue and relationship policy of the `report_model_qa`
  folder, which must sit next to this one when the image is built.

## Expected utility

- **Coverage:** any Report with readable text: vendor threat reports, imported articles with a
  PDF, or analyst-written content.
- **Analyst use:** a first structuring pass on a long report. In one click it:
  - links the actors, malware, tools, campaigns and vulnerabilities already in the platform that
    the text names;
  - adds missing CVEs, ATT&CK techniques, indicators (IPs, domains, URLs, hashes, ASNs, registry
    keys, mutexes) and named organizations;
  - proposes relationships from cue phrases ("attributed to", "uses", "targeted") and from
    entities named in the same paragraph;
  - records the report's own assessment sentences ("assesses with high confidence that ...") as
    Assessment Notes.
- **Reviewable:** every object it creates says how it was found, and the summary Note lists what
  was created, linked and skipped, and why.
- **What it is not:** not a replacement for analyst judgement. Contextual extractions and
  co-occurrence relationships are candidates and are labelled as needing validation.

## Design philosophy

- **Analyst-triggered.** Enrichment writes many objects, so it runs only when an analyst asks for
  it on a Report, not on every new Report.
- **Reuse before create.** Every candidate is first matched against a catalogue of existing
  entities and their aliases (Malware, Tool, Intrusion Set, Threat Actor, Campaign, Attack
  Pattern, Vulnerability, Infrastructure, Channel, Course of Action). A match is linked, not
  duplicated.
- **Deterministic tokens are trusted, context is gated.** Structured ids (CVE, ATT&CK technique
  and mitigation ids, CAPEC, UNC cluster names) are always accepted. Names found from context
  must reach `ENRICHMENT_SMART_CONFIDENCE_THRESHOLD` before an entity is created.
- **ATT&CK only from real ids.** An Attack Pattern is linked or created only when a MITRE
  technique id backs it, so generic phrases are never turned into fake techniques.
- **Citations are not infrastructure.** News-site domains and article URLs, URL path fragments,
  file names that look like domains, and bare TLD fragments are dropped from the observable
  candidates, because in reports they are references, not adversary infrastructure.
- **Policy-gated relationships.** Every relationship must pass the data-model relationship
  policy, is drawn once per run, and is skipped when the same relationship already exists.
- **Inherit the Report's context.** New objects and relationships carry the Report's markings and
  its author, so access and attribution follow the source document.
- **Vendor names stay separate.** When a cue phrase marks a vendor-specific name, it is created as
  its own entity with the author in parentheses (for example `Name(Vendor)`) and linked
  `related-to` the canonical entity, rather than added as an alias.
- **No fake dates.** Relationship start and stop times are set only from dates found near the
  entity in the text; otherwise they are left empty.
- **Try it safely.** A dry-run mode writes only a preview Note listing everything that would be
  created, linked or drawn.

## What it does

When an analyst runs the connector on a Report:

1. Loads (or refreshes, after `QA_KB_TTL_HOURS`) the catalogue of existing entities.
2. Reads the Report with its files and builds one text from, in order:
   - the first attached PDF that yields text (`pdftotext`, then PyPDF2);
   - attached `.md` and `.txt` files;
   - the Report's description and content fields;
   - up to 5 notes on the Report (QA notes excluded).
   HTML is stripped and defanged indicators are re-fanged before extraction. With no text, it
   writes a "No text extracted" Note and stops.
3. Runs the extractors:
   - deterministic tokens (ids and indicators), minus citation domains and URL fragments;
   - catalogue matches against existing entities;
   - contextual name candidates (smart parse);
   - victim organizations after cue words such as "targeted", "compromised", "breached";
   - cue-phrase relationships (both sides of "attributed to", "uses", "exploits" and similar);
   - observable chains (domain `resolves-to` IP, IP `belongs-to` ASN);
   - paragraph co-occurrence relationships;
   - assessment sentences;
   - dates near entity mentions.
4. Compares the candidates with the Report's current contents to find what is missing.
5. In dry-run mode, writes a preview Note and stops. Otherwise:
   - **A.** links catalogue matches to the Report (Attack Patterns only with a MITRE id);
   - **B.** creates the missing entities and observables, subject to the type switches and the
     confidence threshold;
   - **C.** creates victim Organizations;
   - **D.** draws cue-phrase relationships, plus the vendor-name `related-to` link;
   - **E.** draws observable chains;
   - **F.** draws paragraph co-occurrence relationships;
   - **G.** writes one Assessment Note per assessment sentence;
   - **H.** writes the summary Note.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Links | Existing entities named in the text, added to the Report |
| SDOs | Intrusion Set, Threat Actor, Campaign, Malware, Tool, Attack Pattern, Vulnerability, Infrastructure, Channel, Organization, Sector. Confidence 75 for deterministic ids, else the smart-parse score (x100), else 50. Description says it was auto-created, with the basis and the reason. |
| Observables | IPv4, IPv6, Domain, URL, Email, File (by hash type: SHA-256, SHA-1 or MD5), Autonomous System, Registry Key, Mutex, User Account |
| Relationships | From the cue-phrase, observable-chain and co-occurrence passes. Confidence from the extractor (0-100). Description quotes the evidence sentence; co-occurrence ones say "Analyst validation recommended". Start time only from a nearby date. |
| Assessment Notes | Type `Assessment`: subject, claim, confidence, likelihood and the source sentence |
| Summary Note | Type `Enrichment`: the settings used, what was created, linked and skipped (with reasons), relationship counts, and the run time |
| Preview Note | Type `Enrichment`, dry-run only |

New SDOs, observables and relationships carry the Report's markings and author (`createdBy`).
Every created object and relationship is added to the Report.

## Errors and retries

| Situation | What happens |
|---|---|
| Report not found | Returns "Report not found"; nothing is written. |
| No text from files, fields or notes | A "No text extracted" Note lists what was tried (when the summary Note is on). |
| An entity, observable or link fails | Logged and listed as skipped in the summary Note; the run goes on. |
| A relationship fails the policy, already exists, or errors | Skipped, with the reason, in the summary Note. |
| An Assessment Note fails | Logged; the run goes on. |
| A crash mid-run | Objects already written stay. A re-run reuses them (catalogue match or the platform's upsert). |

There is no retry queue: to retry, run the enrichment again on the Report.

## Settings

All settings are environment variables; there is no `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_TYPE` | `INTERNAL_ENRICHMENT` | |
| `CONNECTOR_NAME` | `Report Enrichment` | |
| `CONNECTOR_SCOPE` | `Report` | |
| `CONNECTOR_CONFIDENCE_LEVEL` | `50` | Connector confidence level |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `ENRICHMENT_DRY_RUN` | `false` | `true` writes only a preview Note |
| `ENRICHMENT_SMART_CONFIDENCE_THRESHOLD` | `0.85` | Minimum smart-parse score to create an entity from context |
| `ENRICHMENT_CREATE_OBSERVABLES` | `true` | Create observables |
| `ENRICHMENT_CREATE_SDO` | `true` | Create SDOs |
| `ENRICHMENT_PARAGRAPH_COOCCURRENCE` | `true` | Paragraph co-occurrence relationships |
| `ENRICHMENT_ASSESSMENT_NOTES` | `true` | Assessment Notes |
| `ENRICHMENT_TEMPORAL_HINTS` | `true` | Dates near entities as start times |
| `ENRICHMENT_VICTIM_EXTRACTION` | `true` | Victim Organizations from cue phrases |
| `ENRICHMENT_CUE_RELATIONS` | `true` | Cue-phrase relationships |
| `ENRICHMENT_OBSERVABLE_CHAINS` | `true` | `resolves-to` and `belongs-to` chains |
| `ENRICHMENT_WRITE_SUMMARY_NOTE` | `true` | The summary Note (and the "No text extracted" Note) |
| `QA_KB_TTL_HOURS` | `24` | Hours before the entity catalogue is rebuilt |
| `QA_DOC_SMART_PARSE` | `true` | Contextual name extraction |
| `QA_DOC_SMART_PARSE_MIN_CONFIDENCE` | `0.70` | Minimum score for a smart-parse candidate |
| `QA_DOC_SMART_PARSE_MAX_CANDIDATES` | `80` | Most smart-parse candidates per Report |
| `QA_DOC_OCR_MAX_PAGES` | `6` | OCR page limit; no effect in this image (no OCR libraries) |

## Deploying

1. Keep this folder and `report_model_qa/` side by side. The compose file builds with the parent
   folder as context (`context: ..`), and the Dockerfile copies shared modules from
   `report_model_qa/src/`.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`
   and `CONNECTOR_ID`. The account needs rights to create entities, observables, relationships
   and notes, and to update Reports.
3. Make sure the note types `Enrichment` and `Assessment` exist in the note-type vocabulary; the
   connector does not register them.
4. Start with `ENRICHMENT_DRY_RUN=true`, run it on a few Reports and read the preview Notes. Then
   set it to `false`.
5. `docker compose up -d --build`. The compose file sets no memory limit.

## Expected volume

- **Per run:** one Report. Output depends on the text: a short article may give a few links; a
  long vendor report can give dozens of entities and observables, many relationships and several
  Assessment Notes.
- **Caps:** at most 80 smart-parse candidates per Report; preview Notes list at most 20 to 40
  items per section.
- **Catalogue:** built once per `QA_KB_TTL_HOURS` from every entity of the 10 catalogue types.
- **Load:** read-heavy on OpenCTI during the catalogue build; afterwards a few queries per
  candidate.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Report Enrichment.
   - *Expect:* active, scope Report.
2. **Trigger.** Open a Report with an attached PDF and run the enrichment on it.
   - *Expect:* a completed work with a message such as "Enrichment complete: created=N
     linked=M relationships=K assessments=A elapsed=...s".

### The data is right

3. **Dry run first.** With `ENRICHMENT_DRY_RUN=true`, run it on a vendor report.
   - *Expect:* an "Enrichment DRY RUN Preview" Note and no new objects in the Report.
4. **Links.** After a live run, open the Report's entities.
   - *Expect:* actors and malware named in the text that already existed are linked, not
     duplicated.
5. **New objects.** Open a newly created entity.
   - *Expect:* a description starting "Auto-created by Report Enrichment connector", the Report's
     marking and author.
6. **Indicators.** Check the new observables.
   - *Expect:* adversary IPs, domains and hashes from the report; no news-site domains, no article
     URLs, no file names as domains.
7. **ATT&CK.** Check the Attack Patterns in the Report.
   - *Expect:* only techniques with a MITRE id.
8. **Summary.** Read the "Enrichment" summary Note.
   - *Expect:* the created, linked and skipped lists match what is in the Report, with a reason
     for each skip.

### Nothing is duplicated

9. **Re-run.** Run the enrichment again on the same Report.
   - *Expect:* entities found again are linked, not created again; relationships are skipped as
     "already_in_graph" or "already_created_this_run".

### What failure looks like

| Symptom | Likely cause |
|---|---|
| "No text extracted" Note | The PDF is scanned images (no OCR in this image) or has no text layer |
| Nothing linked on a report naming known actors | The catalogue failed to build; check the log for the catalogue health check |
| Notes fail to appear | The `Enrichment` or `Assessment` note type is missing from the vocabulary |
| Many weak relationships | Paragraph co-occurrence on a long, dense report; turn `ENRICHMENT_PARAGRAPH_COOCCURRENCE` off or review them |
| News domains as observables | A source domain missing from the built-in news-domain list |

## Known limitations

- No OCR: the image installs `pdftotext` and PyPDF2 only, so scanned PDFs yield no text.
- Only the first PDF that yields text is read.
- On a re-run, the earlier Assessment and summary Notes are read back as input text, because only
  QA notes are excluded.
- Notes are written without a marking or an author, unlike the other objects.
- The existence searches for entities, observables and relationships use list-style filters. If
  the platform rejects them, the search finds nothing and the connector relies on the platform's
  own upsert by name or value, which may not cover every case.
- Organization and Sector creation passes an identity class but not the identity type that the
  client's `identity.create` normally expects; check that victim Organizations actually appear.
- A context candidate with no smart-parse score passes the confidence threshold.
- An ATT&CK id that does not match an existing technique in the catalogue becomes a new Attack
  Pattern named by the bare id.
- Very verbose INFO logging: each run logs the whole id map and every co-occurrence candidate.
- The built-in news-domain list is short and fixed in code.
- There are no tests in this folder.

## Tests

There are no automated tests in this folder. Check behavior with `ENRICHMENT_DRY_RUN=true` on a
few Reports and the Analyst checks above. The shared extraction modules belong to
`report_model_qa`.
