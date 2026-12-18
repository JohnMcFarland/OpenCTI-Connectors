# CrowdStrike True Positive Detections connector

Imports CrowdStrike Falcon endpoint detections that analysts have marked **true positive** into
OpenCTI. Each detection becomes an Incident (alert) linked to the affected host, its network
details, the files, processes and user involved, and the ATT&CK tactic and technique. Each run
collects everything it touched in one Report, with the raw detection data attached.

- Source: the CrowdStrike Falcon Detects API (`QueryDetects`, then `GetDetectSummaries`), through
  the `crowdstrike-falconpy` library. Needs a Falcon API client id and secret.
- Connector type: `EXTERNAL_IMPORT`. Checks every 15 minutes and runs once the interval has
  passed (1 hour by default).
- Output: Incident, System and Organization identities, observables, Infrastructure, Position,
  Attack Pattern, relationships, sightings, and one Report per run.

## Expected utility

- **Coverage:** confirmed malicious activity on your own Falcon-protected endpoints: which host,
  which user, which file and command line, which ATT&CK technique, and when.
- **Analyst use:**
  - pivot from an IOC in threat reporting to "have we seen this on our own hosts?";
  - see every confirmed detection on one host, user or file over time;
  - tie internal detections to ATT&CK techniques for coverage and trend work;
  - keep the raw detection record next to the graph for audit.
- **Only confirmed detections.** The query asks for status `true_positive`, so the graph holds
  only what an analyst has triaged as real.
- **What it is not:** not a SIEM feed of every alert, and not threat intelligence about the
  outside world. It is a record of your own confirmed incidents, so it needs restrictive
  markings.

## Design philosophy

- **Model the detection as an incident on a system.** The detection is an Incident of type
  `Alert`. The host is a System identity that `belongs-to` the tenant Organization. Everything
  else (files, processes, user, network, hardware, site) hangs off the alert and the system, so
  an analyst can walk from any of them to the others.
- **Sightings for "seen here".** Files, processes, the parent process, the user and the IOC are
  sighted at the system, the Organization, the user and the directory. Sightings carry the first
  and last behavior times, so "where and when was this seen" is a sighting query.
- **One tenant.** All detections are attributed to a single Organization
  (`CROWDSTRIKE_TRUE_DETECTIONS_ORGANIZATION_NAME`), created on first use. Private internal IP
  addresses go into an "<Organization> Internal Network" Infrastructure.
- **Look up before create.** Most objects are read by their natural key (name, value, hash,
  ATT&CK id) and created only when missing, so repeated runs reuse the same objects. Existing
  relationships have their start and stop times widened rather than duplicated.
- **Separate markings for shareable and internal data.** The Organization and the Attack
  Patterns can carry a lighter marking than everything else, which describes your own hosts and
  users.
- **One Report per run.** Each run's objects are listed in a Report named after the run time,
  with the raw API answer attached as JSON, so every object can be traced to the run that
  brought it in.
- **Shared code for true and false positives.** The logic is in a base class
  (`crowdstrike_detections.py`) that can also import false positives (marked as negative
  sightings). This connector is the true-positive instance.

## What it does

The loop wakes every 900 seconds. When `CROWDSTRIKE_TRUE_DETECTIONS_INTERVAL` hours have passed
since the last successful run (or on the first run), it:

1. Opens a work item, "CrowdStrikeTrueDetectionsConnector run @ <time>".
2. Queries detections with status `true_positive` updated since the last run minus 60 seconds
   (the first run looks back one interval), up to 9,999 ids, then fetches their summaries in
   batches of 1,000.
3. For each detection, creates or reuses:
   - the Incident `A-<detection_id>-CSED-<year>` (type `Alert`, severity from the detection,
     first and last behavior times);
   - the System (host name, with the device id in the description), `belongs-to` the
     Organization, targeted by the Incident;
   - the external and local IPv4 addresses, the MAC address and the machine domain, all
     `related-to` the System; a private local address `consists-of` the internal network
     Infrastructure;
   - Infrastructure objects for the hardware model (`Physical System`) and the product type;
     Software observables for the BIOS and the OS version; a Position for the site name;
   - for each behavior: the File (hashes and names), its Directory, the Process and the parent
     Process (command lines), the User-Account, the tactic and technique Attack Patterns
     (by ATT&CK id), and the IOC (hash, domain, file name, registry key or command line), with
     their sightings and `related-to` or `uses` relationships.
4. If anything was touched, creates one Report "CrowdStrike True Positive Detections Report:
   <time>" listing every object, and attaches the raw detection summaries as
   `<report name>_raw_data.json`.
5. Saves the run time as state and closes the work item.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Incident | Name `A-<detection_id>-CSED-<year>`, type `Alert`, severity (critical/high/medium/low; informational becomes low), first and last seen |
| Identity | One Organization (the tenant); one System per host name |
| Observables | IPv4-Addr, Mac-Addr, Domain-Name, File (SHA-256, MD5, names), Directory, Process (command line), User-Account, Software, Windows-Registry-Key |
| Infrastructure | "<Organization> Internal Network" (`Network`), hardware model (`Physical System`), product type (`Infrastructure Type`) |
| Location | Position, named after the Falcon site name |
| Attack Pattern | Tactic and technique, looked up or created by ATT&CK id (`x_mitre_id`) |
| Relationships | `targets`, `belongs-to`, `related-to`, `consists-of`, `hosts`, `located-at`, `uses` (alert uses tactic and technique) |
| Sightings | `x_opencti_negative: false`, `count: 1`, first and last behavior times |
| Report | One per run with objects; type from the classifier, else `Processed Alert`; published = the run time; raw JSON attached |
| Authors | Existing identities "Crowdstrike" (author of the Organization) and "Crowdstrike Endpoint Detection" (author of everything else) |
| Markings | `..._ORGANIZATIONS_MARKING_DEFINITIONS` on the Organization; `..._ATTACK_PATTERNS_MARKING_DEFINITIONS` on new Attack Patterns; `..._DEFAULT_MARKING_DEFINITIONS` on everything else |
| Confidence | The connector's confidence level (`CONNECTOR_CONFIDENCE_LEVEL`) |

## Errors and retries

| Situation | What happens |
|---|---|
| Author identity "Crowdstrike" or "Crowdstrike Endpoint Detection" missing | The connector stops at startup with an error. They must exist before the first start. |
| A configured marking not found | The connector stops at startup with an error. |
| An exception during a run | The work item is closed in error and the state is not advanced, so the next check (15 minutes later) runs the same window again. |
| A single object or relationship cannot be built | A warning is logged and that object is left out; the run continues. |
| The Falcon query returns an error body with no ids | Treated as "0 detections". The state is still advanced, so that window is not queried again. See Known limitations. |
| More than 9,999 matching detections | A warning is logged; the extra detections are not processed. |
| Classifier error or timeout | The Report gets `Processed Alert`. |

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | see `docker-compose.yml` | |
| `CONNECTOR_CONFIDENCE_LEVEL` | `100` in the sample files | Confidence on every object |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CROWDSTRIKE_TRUE_DETECTIONS_INTERVAL` | `1` | **Hours** between runs |
| `CROWDSTRIKE_TRUE_DETECTIONS_CLIENT_ID` | - | Falcon API client id |
| `CROWDSTRIKE_TRUE_DETECTIONS_CLIENT_SECRET` | - | Falcon API client secret |
| `CROWDSTRIKE_TRUE_DETECTIONS_ORGANIZATION_NAME` | - | The tenant Organization every detection is attributed to |
| `CROWDSTRIKE_TRUE_DETECTIONS_ORGANIZATIONS_MARKING_DEFINITIONS` | empty | Markings for the Organization, comma-separated, no spaces; empty = none |
| `CROWDSTRIKE_TRUE_DETECTIONS_ATTACK_PATTERNS_MARKING_DEFINITIONS` | empty | Markings for new Attack Patterns; same format |
| `CROWDSTRIKE_TRUE_DETECTIONS_DEFAULT_MARKING_DEFINITIONS` | empty | Markings for everything else; same format |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = `Processed Alert` |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

The same keys can be set in `src/config.yml` (under `opencti:`, `connector:` and
`crowdstrike_true_detections:`); environment variables win. The compose file also sets
`CONNECTOR_AUTO`, `CONNECTOR_UPDATE_EXISTING_DATA` and `CONNECTOR_VALIDATE_BEFORE_IMPORT`; this
code does not read them.

## Deploying

1. Create a Falcon API client with read access to detections.
2. In OpenCTI, create the two author identities "Crowdstrike" and "Crowdstrike Endpoint
   Detection", and make sure every marking you configure exists.
3. Build the image from this folder (`docker build -t connector-crowdstrike-true-detections .`);
   the compose file uses that image name.
4. Mount the shared `microservices/` folder at `/microservices` in the container. The code
   imports the classifier helper from there at startup; the provided compose file does not
   mount it yet.
5. Set the variables in an uncommitted override or `.env`. Use restrictive markings
   (for example TLP:RED) for `..._DEFAULT_MARKING_DEFINITIONS`: these objects describe your own
   hosts and users.
6. Start the container and check the first run (see Analyst checks).

## Expected volume

- **Per run:** every true-positive detection updated since the previous run, up to 9,999.
- **Per detection:** dozens of objects and relationships. The device part alone touches about 13
  objects and 24 relationships; each behavior adds about 8 objects and 30 relationships and
  sightings.
- **API calls:** each object is read and, if missing, created one at a time, so a run with many
  detections makes many OpenCTI calls and can take a long time.
- **Growth:** sightings are created again each time a detection is updated (see Known
  limitations).

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > the connector name.
   - *Expect:* active, with "last seen" within 15 minutes.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "CrowdStrikeTrueDetectionsConnector run @ ..." work per interval,
     completed, with "Last_run stored, next run in: ...".
3. **Log.** Read the container log.
   - *Expect:* the search filter, "'N' true_positive detections since: '<time>'" and the Report
     description when there were detections.

### The data is right

4. **One detection end to end.** Pick a recent true-positive detection in the Falcon console.
   Search OpenCTI for `A-<detection_id>-CSED-<year>`.
   - *Expect:* one Incident of type Alert with the Falcon severity, `targets` the System named
     after the host.
5. **Host context.**
   - *Expect:* the System `belongs-to` the tenant Organization and is `related-to` its IP, MAC
     and domain observables.
6. **Behavior.**
   - *Expect:* the File with the detection's hash, the Process with its command line, and the
     tactic and technique Attack Patterns with the right ATT&CK ids, linked to the Incident.
7. **Report.** Search Reports for "CrowdStrike True Positive Detections Report".
   - *Expect:* one per run with detections; it lists the objects and has the raw JSON attached.
8. **Markings.** Open a System, a File and an Attack Pattern.
   - *Expect:* the markings configured for each group.

### Nothing is duplicated

9. **Same detection, one Incident.** After a detection is updated in Falcon and picked up
   again:
   - *Expect:* still one Incident and one System. Sightings may be added again (see Known
     limitations).
10. **Shared observables.** Search an IP or hash that appears in two detections.
    - *Expect:* one observable with links to both incidents.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start with "No Author definition exists" | The "Crowdstrike" or "Crowdstrike Endpoint Detection" identity is missing |
| Exits with "No marking definition exists" | A configured marking name is wrong |
| Exits with `ModuleNotFoundError: microservices` | The shared folder is not mounted at `/microservices` |
| Works complete with 0 detections while Falcon shows new ones | Wrong or expired API credentials, missing API scope, or the Detects API not available for the tenant (the error is not surfaced) |
| Exits at start with a `ValueError` about `1,` | The interval came from the sample `src/config.yml`, whose value `1,` is not a number; set `CROWDSTRIKE_TRUE_DETECTIONS_INTERVAL` in the environment |

## Known limitations

- **API errors look like "no detections".** The code reads only the `resources` list of the
  Falcon answer. An authentication or permission error returns no ids, the run counts as a
  success, and the state moves forward, so that time window is never queried again.
- **Duplicate sightings.** A sighting is created every time a detection is processed, with
  `count: 1`, without looking for an existing one. A detection updated several times gets
  several identical sightings.
- **Some observables are always created, not looked up** (Directory, Process, User-Account,
  Software, Windows-Registry-Key). Whether they deduplicate depends on the platform's id rules;
  Process observables with only a command line may be duplicated.
- **Legacy API.** The connector uses the Falcon Detects API. If that API is not available for a
  tenant, the connector needs to move to the Falcon Alerts API.
- **No pagination.** At most 9,999 detection ids are read per run.
- **The raw JSON file is not marked.** The attached `_raw_data.json` is uploaded without a file
  marking of its own, although it holds the full detection data.
- **Startup dependencies.** The two author identities must exist beforehand, and the shared
  `microservices/` folder must be mounted; neither is set up by the provided files.
- The sample `src/config.yml` has `interval:  1,`, which YAML reads as the text `1,`, not a
  number. Set the interval in the environment.
- The Dockerfile uses Python 3.9 on Alpine; the pinned versions are `pycti==6.2.7` and
  `crowdstrike-falconpy==1.2.16`.
- The Report has no deterministic id, and its published date is the run time, not the detection
  time.

## Tests

There are no tests for this connector. To check it, run it against a Falcon tenant with at least
one true-positive detection in the last interval and follow the Analyst checks above.
