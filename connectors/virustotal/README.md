# VirusTotal connector

Enriches the observables inside a Request for Information (RFI) case with data from
[VirusTotal](https://www.virustotal.com). For each file, IP, domain, hostname or URL in the
RFI that is new since the last run, it fetches the VirusTotal report and writes an assessment
note, typed entities from the VirusTotal tags, network context (ASN, country, DNS) and, for
files, crowdsourced YARA rules. Everything it creates is added back into the RFI.

- Source: the VirusTotal API v3 (needs a VirusTotal API key).
- Connector type: `INTERNAL_ENRICHMENT`, scope `Case-Rfi`. Runs when an analyst triggers it
  on an RFI (manual by default).
- Output: Notes, Malware, Vulnerability, Attack Pattern, YARA Indicators, Autonomous System,
  Country, IPv4 observables and relationships, all marked TLP:GREEN and authored by
  "VirusTotal".
- Derived from the OpenCTI community VirusTotal connector, rebuilt around a container-level
  trigger.

## Expected utility

- **Coverage:** VirusTotal's multi-engine verdicts and metadata for:
  - files and artifacts (by hash): detection stats, names, size, tags, YARA matches;
  - IPv4 addresses: detection stats, ASN, owner, registry and country;
  - domains and hostnames: detection stats and current A records;
  - URLs: detection stats.
- **Analyst use:**
  - triage every observable of an RFI in one action and read the verdicts in one place;
  - pivot from a file to the malware families, CVEs and ATT&CK techniques VirusTotal tags it
    with;
  - pivot from an IP to its hosting network and country, or from a domain to the IPs it
    resolves to;
  - reuse the crowdsourced YARA rules that matched a file.
- **What it is not:** no automatic enrichment of every observable, no score changes on the
  observables, and no Indicators from detection counts. It records what VirusTotal says, as
  notes and linked objects.

## Design philosophy

- **Triggered on the case, not per observable.** The analyst runs it on an RFI and it works
  through the RFI's observables, so one action covers a whole request.
- **Only what is new.** A state file remembers when each RFI was last enriched. A later run
  enriches only observables created after that time, so re-running an RFI does not spend API
  quota on observables already done.
- **TLP:RED never leaves the platform.** Each observable's TLP is checked before its value is
  sent to VirusTotal. TLP:RED observables are skipped one by one; they do not stop the run.
- **Notes, not scores.** The detection score (malicious / (malicious + harmless +
  undetected) x 100) is written into the assessment note, not onto the observable. Scores
  stay under the platform's control.
- **Indicators only for real detection content.** The only Indicators created are YARA
  rules (`pattern_type: yara`). A detection-count threshold does not turn an observable into
  an Indicator.
- **Tags become typed entities, or nothing.** CVE tags become Vulnerabilities, ATT&CK ids
  (`T1059`, `T1059.003`) become Attack Patterns, and other tags become Malware families.
  Generic tags (platforms, file types, verdict words, sandbox behavior words) are dropped as
  entities but still listed in the note.
- **Every derived object is traceable.** Each is authored by the "VirusTotal" Organization,
  marked TLP:GREEN, and its relationship carries the VirusTotal permalink.
- **Everything stays in the case.** Created objects are added to the RFI after the bundle is
  sent, with retries while the workers catch up.
- **Free-tier safe by default.** A 15-second pause between observables keeps within the
  free API's 4 requests per minute.

## What it does

When triggered on an RFI, the connector:

1. Records the start time and reads the RFI's last-run time from the state file. A first run
   on an RFI processes all its observables.
2. Lists up to 500 objects of the RFI and keeps the supported observables (File, Artifact,
   IPv4-Addr, Domain-Name, Hostname, Url) created after the last run.
3. For each one, in order:
   - skips it when its TLP is not CLEAR, GREEN, AMBER or AMBER+STRICT (so TLP:RED);
   - files and artifacts: looks up the best hash (SHA-256, then SHA-1, then MD5). An unknown
     Artifact can be uploaded first when `VIRUSTOTAL_FILE_UPLOAD_UNSEEN_ARTIFACTS` is on
     (32 MB limit). Then it creates entities from the tags, YARA Indicators (when
     `VIRUSTOTAL_FILE_IMPORT_YARA` is on), the assessment note and, when
     `VIRUSTOTAL_FILE_CREATE_NOTE_FULL_REPORT` is on, a per-engine results note;
   - IPs: creates the Autonomous System (`belongs-to`) and Country (`located-at`) when
     `VIRUSTOTAL_IP_ADD_RELATIONSHIPS` is on, and the assessment note;
   - domains and hostnames: creates an IPv4 observable per A record (`resolves-to`) when
     `VIRUSTOTAL_DOMAIN_ADD_RELATIONSHIPS` is on, and the assessment note;
   - URLs: submits an unknown URL first when `VIRUSTOTAL_URL_UPLOAD_UNSEEN` is on, then writes
     the assessment note;
   - an observable VirusTotal does not know gets a "VirusTotal - No Record Found" note;
   - sends the STIX bundle, then adds every new object to the RFI;
   - waits `VIRUSTOTAL_REQUEST_DELAY_SECONDS` before the next observable.
4. Writes the start time to the state file for this RFI, even when nothing was new.
5. Returns a summary: enriched, skipped for TLP and skipped for errors.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Note "VirusTotal Enrichment Assessment" | Type `assessment`, on the observable: the observable's own fields, scan date, detection stats table, detection score, all VirusTotal tags and the permalink |
| Note "VirusTotal Full Engine Report" | Files only, optional: totals and one row per engine (version, method, category, result) |
| Note "VirusTotal - No Record Found" | Type `assessment`, when VirusTotal has no record |
| Malware | From non-generic tags, `is_family: true`, linked `related-to` |
| Vulnerability | From CVE tags, with a `cve` external id, linked `related-to` |
| Attack Pattern | From ATT&CK id tags, with a `mitre-attack` external reference, linked `related-to` |
| Indicator | One per matching crowdsourced YARA rule (`pattern_type: yara`, the rule rebuilt from its ruleset; the description holds the rule author, source and ruleset), linked `related-to` from the file |
| Autonomous System | IPs: number, owner name and registry; IP `belongs-to` AS |
| Location (Country) | IPs: full country name, alpha-2 code as alias; IP `located-at` Country |
| IPv4-Addr | Domains and hostnames: one per A record; domain `resolves-to` IP |
| Identity | Organization "VirusTotal", the author of all of the above |

All of these carry TLP:GREEN and the connector's confidence. Relationships carry the
VirusTotal permalink in their description and external references, and have deterministic
ids, so the same link is not duplicated. Not created: Reports, Sightings, Indicators from
detection counts, score changes.

## Errors and retries

| Situation | What happens |
|---|---|
| VirusTotal HTTP 429 or 5xx | Retried by the HTTP client (3 tries with backoff). |
| An observable fails (API error, unexpected response, upload failure) | Logged as a warning and counted; the run moves to the next observable. |
| Observable not in VirusTotal | A "No Record Found" note is written. |
| Upload or URL submission | Polled for the analysis result up to 10 times with growing waits (longer for files). |
| Artifact over 32 MB, or no file attached | Not uploaded; that observable fails or ends with a message. |
| Adding an object to the RFI fails because the workers have not stored it yet | Retried up to 5 times (2, 4, 8, 16 seconds); then a warning says to add it by hand. |
| RFI objects cannot be listed | The run ends with nothing to enrich (and the last-run time still moves forward). |
| State file unreadable or unwritable | Warning; the run proceeds as a first run, or state is not kept. |
| TLP:GREEN marking not found at startup | The connector refuses to start. |
| Connector crashes during a run | The state is not updated, so the next run repeats the same observables. |

## Settings

Environment variables override `src/config.yml` (not shipped; see Known limitations).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_TYPE` | `INTERNAL_ENRICHMENT` | |
| `CONNECTOR_NAME` | `VirusTotal` | |
| `CONNECTOR_SCOPE` | `Case-Rfi` (compose file) | The entity type it is triggered on |
| `CONNECTOR_AUTO` | `false` | `true` runs it automatically on RFIs |
| `CONNECTOR_ONLY_CONTEXTUAL` | `false` | Standard OpenCTI enrichment setting |
| `CONNECTOR_CONFIDENCE_LEVEL` | `50` (compose file) | Confidence on created objects |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `VIRUSTOTAL_TOKEN` | - | VirusTotal API key |
| `VIRUSTOTAL_REPLACE_WITH_LOWER_SCORE` | `false` | When `false`, the note shows the observable's existing score if it is higher than VirusTotal's |
| `VIRUSTOTAL_REQUEST_DELAY_SECONDS` | `15` | Seconds between observables; 15 suits the free API, 1 a premium key |
| `VIRUSTOTAL_STATE_PATH` | `/opt/connector/state/virustotal_state.json` | Per-RFI last-run times; needs a volume |
| `VIRUSTOTAL_FILE_CREATE_NOTE_FULL_REPORT` | `true` | Add the per-engine note for files |
| `VIRUSTOTAL_FILE_IMPORT_YARA` | `true` | Import matching crowdsourced YARA rules as Indicators |
| `VIRUSTOTAL_FILE_UPLOAD_UNSEEN_ARTIFACTS` | `false` | Upload Artifacts VirusTotal has not seen |
| `VIRUSTOTAL_IP_ADD_RELATIONSHIPS` | `true` | Add ASN and country for IPs |
| `VIRUSTOTAL_DOMAIN_ADD_RELATIONSHIPS` | `true` | Add A-record IPs for domains |
| `VIRUSTOTAL_URL_UPLOAD_UNSEEN` | `false` | Submit URLs VirusTotal has not seen |

## Deploying

1. Get a VirusTotal API key. With a premium key, lower `VIRUSTOTAL_REQUEST_DELAY_SECONDS`.
2. Create the `./state` folder on the host; `docker-compose.yml` mounts it at
   `/opt/connector/state` so the last-run times survive restarts.
3. Replace the `ChangeMe` placeholders in `docker-compose.yml` through an uncommitted override
   file (`OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID`, `VIRUSTOTAL_TOKEN`).
4. Build and start: `docker compose up -d --build`.
5. Open a test RFI with a few observables and run VirusTotal from its enrichment menu.
6. Leave upload settings off unless sending samples or URLs to a third party is acceptable
   for the case.

## Expected volume

- **Per trigger:** one VirusTotal lookup per new supported observable in the RFI (plus one
  per YARA ruleset for files, cached within the run), at most 500 RFI objects.
- **Time:** with the default delay, about 15 seconds per observable; an RFI with 40 new
  observables takes about 10 minutes.
- **Writes per observable:** one or two notes, plus one object and one relationship per
  non-generic tag, YARA match, ASN, country or A record, each also added to the RFI.
- **Nothing runs** unless an analyst triggers it (with the default `CONNECTOR_AUTO=false`).

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > VirusTotal.
   - *Expect:* active, type internal enrichment, scope Case-Rfi.
2. **Trigger.** Run VirusTotal from a test RFI's enrichment menu.
   - *Expect:* a completed work ending "RFI '...': N enriched, M skipped (TLP:RED), K skipped
     (error)."
3. **Log.** Read the container log.
   - *Expect:* "First run for RFI" or "Last run for RFI ... Processing new observables only",
     then one "Enriching" line per observable.

### The data is right

4. **Assessment note.** Open an enriched file hash with known detections.
   - *Expect:* a "VirusTotal Enrichment Assessment" note with the stats table, the score and
     the tags, authored by VirusTotal, TLP:GREEN.
5. **Typed tags.** For a file VirusTotal tags with a family name or CVE:
   - *Expect:* a `related-to` link to that Malware or Vulnerability. Generic tags such as
     `peexe` or `trojan` produce no entity.
6. **Network context.** For an IP: an Autonomous System (`belongs-to`) and a Country
   (`located-at`). For a domain: IPv4 observables linked `resolves-to`.
7. **YARA.** For a file with crowdsourced YARA matches (and import on):
   - *Expect:* YARA Indicators linked from the file.
8. **In the case.** Open the RFI's contents.
   - *Expect:* the notes' targets, the new entities and relationships are listed.
9. **TLP:RED.** Add a TLP:RED observable and run again.
   - *Expect:* "skipped (TLP:RED)" counts it, and it has no VirusTotal note.

### Nothing is duplicated

10. **Re-run.** Run the enrichment again on the same RFI with nothing added.
    - *Expect:* "No new observables to enrich", and no new notes.
11. **New observable only.** Add one new observable and run again.
    - *Expect:* only that observable is enriched.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start | TLP:GREEN marking missing, or a bad token |
| Every observable "skipped (error)" with quota messages | API key over its quota; raise the delay |
| Re-runs enrich everything again | The state file is not on a volume, or not writable |
| An observable added to the RFI is never enriched | It was created before the RFI's last run (see Known limitations) |
| Objects created but missing from the RFI | Workers slower than the add-to-RFI retries; add them by hand |
| Many odd Malware names | A VirusTotal tag word that is not in the generic list |

## Known limitations

- **"New" means created after the last run, not added to the RFI after it.** An older
  observable added to an RFI that was already enriched is never picked up. Clearing that
  RFI's entry in the state file forces a full re-run.
- **Updates to the observable itself appear not to be sent.** Hash, size, name and
  external-reference updates are made on a STIX copy of the observable that is not put in the
  bundle, so they likely never reach OpenCTI. Notes and linked objects are sent.
- Every non-generic tag becomes a Malware family, including descriptive tags missing from
  the generic list.
- Only the first 500 objects of an RFI are read.
- Notes get a new id each run, so a forced re-run writes new notes beside the old ones.
- An observable without a TLP marking is treated as TLP:CLEAR. Only TLP markings are checked,
  not PAP or other marking types.
- The RFI's own bundle is re-sent with every observable's bundle.
- `src/config.yml.sample` is the upstream sample and does not match this code: its scope,
  `max_tlp` and indicator-threshold settings are ignored.
- The tests in `tests/test_builder.py` are from the upstream connector. They call the builder
  without the RFI and marking arguments it now requires, and a note method that no longer
  exists, so they fail.

## Tests

```
cd src
pip install -r test-requirements.txt
python -m pytest virustotal/tests
```

The tests cover:

- the builder: start-up, score computation, ASN, DNS and country objects, notes, YARA
  Indicators and permalink conversion (these are stale and fail; see Known limitations);
- the client: URL-safe base64 encoding for URL lookups.
