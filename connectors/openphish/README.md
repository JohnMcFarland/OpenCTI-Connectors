# OpenPhish connector

Imports the OpenPhish premium phishing feed into OpenCTI: phishing URLs with their domains,
hosting IP addresses, targeted sectors and phishing campaigns, linked to the MITRE ATT&CK
spearphishing-link techniques and collected in one Report per run.

- Source: an OpenPhish premium feed file (default `premium/gov/feed.json`), downloaded from
  OpenPhish's S3 bucket with an access key pair issued by OpenPhish. A paid subscription is
  needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 3 hours by default.
- Output: URL, Domain-Name and IPv4-Addr observables, Sector identities, Campaigns,
  relationships, and one Report per run.

This is an older connector with its own code base. It does not use the shared connector kit,
targets pycti 6.2.7 (the other connectors use 6.9.13), and has no tests. See Known
limitations before deploying it.

## Expected utility

- **Coverage:** live phishing pages detected by OpenPhish's automated classifier: the
  phishing URL, its host, the IP it resolved to, the brand's sector, and OpenPhish's phishing
  kit family id.
- **Analyst use:**
  - check a URL, domain or IP from an investigation against current phishing activity;
  - pivot from a phishing kit family (Campaign) to the infrastructure using it;
  - see which sectors are being impersonated.
- **Detection:** OpenCTI can turn the observables into Indicators through its own rules.
- **What it is not:** no attribution and no victim data. A Campaign here is an OpenPhish kit
  family id, not an analyst-defined campaign.

## Design philosophy

- **Observables plus a light structure.** Each feed entry becomes the raw facts (URL, domain,
  IP) and two context objects: the targeted sector and a Campaign per kit family. Both
  phishing techniques are linked so the data can be found from ATT&CK.
- **ATT&CK from the platform.** The two techniques (T1566.002 and T1598.003, "Spearphishing
  Link") are read from OpenCTI and re-sent, not created. The connector refuses to start when
  they are missing, so links never point at a home-made copy.
- **Markings per object kind.** Separate settings give the markings for organizations
  (author and sectors), observables (and Campaigns), and relationships (and the Report). Each
  marking must already exist; a missing one stops the connector at start.
- **One Report per run.** The feed covers a 4-hour window. Each run's objects are listed in a
  Report named for the run time, so every object can be traced to the run that brought it.
  The interval (3 hours) is shorter than the feed window so nothing is missed; overlapping
  entries are deduplicated by OpenCTI.

## What it does

The connector checks every 60 seconds whether `OPENPHISH_INTERVAL_HOURS` have passed since the
last successful run (saved in connector state). When they have, it:

1. Opens a work, "OpenPhish Feed connector run @ <time>".
2. Downloads the feed file from the `opfeeds` bucket with boto3 and parses it as JSON (a list
   of entries with `url`, `host`, `ip`, `sector`, `family_id` and `isotime`).
3. For each entry builds:
   - a URL, a Domain-Name (from `host`) and an IPv4-Addr (from `ip`);
   - a Sector identity (from `sector`);
   - a Campaign `C-<family_id>-OP`, first and last seen at the entry's time;
   - the relationships listed below, valid from the entry's time to one minute later.
4. Asks the classifier for the Report type when `CRUCIBLE_COLLECTOR_URL` is set (default
   `OpenPhish Report`).
5. Sends everything, plus the Report, as one bundle (`update=True`).
6. Saves the run time as state and closes the work.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| URL, Domain-Name, IPv4-Addr | From each entry. Author "OpenPhish Feed". Observables marking. No score. |
| Sector | Identity class `class`, named from the entry's sector. Organizations marking. |
| Campaign | `C-<family_id>-OP`, first and last seen = the entry's time. Observables marking. |
| Attack Pattern | T1566.002 and T1598.003, the existing platform objects, re-sent. |
| Organization | "OpenPhish Feed", the author (looked up by name, created if missing). |
| Report | `OpenPhish Premium Gov Report: <run time>`, published at the run time, listing every object of the run. Type from the classifier, else `OpenPhish Report`. Four fixed labels of the form `tasked crX.YY`. Relationships marking. |

| Edge | Verb |
|---|---|
| URL -> each Attack Pattern | `related-to` |
| Campaign -> each Attack Pattern | `uses` |
| URL -> IPv4-Addr | `related-to` |
| Domain-Name -> IPv4-Addr | `resolves-to` |
| URL -> Domain-Name | `related-to` |
| URL -> Campaign | `related-to` |
| Campaign -> Sector | `targets` |

Relationships get the relationships marking, start at the entry's time and stop one minute
later. Not created: Indicators, Incidents.

## Errors and retries

| Situation | What happens |
|---|---|
| A configured marking or one of the two Attack Patterns is missing | The connector stops at start. |
| Feed download or parse fails, or any error during the run | Logged. The work is left open, no state is saved, and the run is tried again 60 seconds later. |
| An entry with a missing or malformed `isotime` | The whole run fails (see above). |
| An entry with an empty field | That object and its edges are left out; the rest of the entry is kept. |
| OpenCTI rejects part of the bundle | Shows as errors on the work item. |

## Settings

Environment variables override `src/config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_TYPE` | `EXTERNAL_IMPORT` | |
| `CONNECTOR_NAME` | `OpenPhish` | |
| `CONNECTOR_SCOPE` | see `docker-compose.yml` | |
| `CONNECTOR_UPDATE_EXISTING_DATA` | `true` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `OPENPHISH_INTERVAL_HOURS` | `3` | Hours between runs |
| `OPENPHISH_FEED_NAME` | `premium/gov/feed.json` | Feed object name in the bucket |
| `OPENPHISH_ACCESS_KEY_ID`, `OPENPHISH_ACCESS_KEY_SECRET` | - | Access key pair from OpenPhish |
| `OPENPHISH_ORGANIZATIONS_MARKING_DEFINITIONS` | empty | Comma-separated marking definitions for the author and Sectors; empty = none |
| `OPENPHISH_OBSERVABLES_MARKING_DEFINITIONS` | empty | Markings for observables and Campaigns (config key `attack_patterns_marking_definitions`) |
| `OPENPHISH_RELATIONSHIPS_MARKING_DEFINITIONS` | empty | Markings for relationships and the Report (config key `relationships_marking_definitions`) |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = `OpenPhish Report` |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

Marking values are definitions such as `TLP:AMBER`, separated by commas with no spaces. With
all three empty, nothing is marked.

## Deploying

1. Get an access key pair from OpenPhish for a premium feed.
2. Make sure the two Attack Patterns (T1566.002, T1598.003) and every marking you configure
   exist in OpenCTI.
3. Build the image from this folder (`docker build -t connector-openphish .`); the compose
   file only references the image.
4. Provide the shared `microservices/` package where `main.py` looks for it (two folders above
   `src/`, which is `/home/microservices` in the image). The Dockerfile does not copy it and
   the compose file does not mount it; without it the connector stops at import.
5. Set the variables (never commit the key pair) and start the container.

The folder also holds Cloud Build and Kubernetes deployment files for one hosted deployment.
They name that deployment's project, cluster and secrets and are not usable elsewhere as they
stand.

## Expected volume

- **Per entry:** up to 5 objects (URL, domain, IP, sector, campaign) and 9 relationships.
- **Per run:** the whole feed file, every 3 hours. The feed covers 4 hours, so about a quarter
  of each run repeats the previous run's entries; OpenCTI deduplicates them.
- The feed's size depends on the subscription and on phishing activity; the code sets no cap.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > OpenPhish.
   - *Expect:* active, with "last seen" within a few minutes.
2. **Runs complete.** Open the works.
   - *Expect:* one "OpenPhish Feed connector run @ ..." work every 3 hours, completed.
   - A burst of open works a minute apart means runs are failing and retrying.
3. **Log.** Read the container log.
   - *Expect:* "Connector successfully run, storing last_run as ..." and "Last_run stored,
     next run in: 3:00:00".
   - *Problems:* "Error occurred", "No existing Marking definition found", "No existing
     Attack Pattern definition found".

### The data is right

4. **The run's Report.** Search Reports for `OpenPhish Premium Gov Report` and the last run
   time.
   - *Expect:* one Report, author "OpenPhish Feed", holding URLs, domains, IPs, Campaigns and
     relationships.
5. **Spot-check a URL.** Take a URL from the downloaded feed and search it in OpenCTI.
   - *Expect:* the URL linked to its domain, IP and Campaign and to both Attack Patterns; the
     domain `resolves-to` the IP.
6. **Markings.** Open one object of each kind.
   - *Expect:* the markings configured for its kind.

### Nothing is duplicated

7. **Overlapping runs.** Take a URL that appears in two consecutive runs.
   - *Expect:* one URL observable, listed in both Reports.
8. **Campaigns.** Search Campaigns for `C-` and `-OP`.
   - *Expect:* one Campaign per kit family id, not one per run.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container stops at start with an import error | The `microservices/` package is not where `main.py` looks for it |
| Container stops at start with a marking or Attack Pattern error | The object is missing in OpenCTI, or a marking value has quotes or spaces |
| Open works a minute apart | Every run fails: bad key pair, wrong feed name, or a malformed entry |
| Feed download fails with "not found" | `OPENPHISH_FEED_NAME` includes literal quote marks (see Known limitations) |

## Known limitations

- The shared `microservices/` package is imported unconditionally, but the image neither
  copies nor mounts it, so the container as built does not start.
- In `docker-compose.yml`, `OPENPHISH_FEED_NAME="premium/gov/feed.json"` and the empty marking
  values `""` are written in list syntax, so the quote marks become part of the value. The
  feed name is then wrong, and `""` is read as a marking definition that does not exist.
- `src/config.yml` has a `default_marking_definitions` key that the code never reads, and no
  `relationships_marking_definitions` key.
- A failed run leaves its work open and is retried every 60 seconds until it succeeds.
- One malformed `isotime` fails the whole run.
- The access key id is written to the log at start (the secret is not).
- The Report labels (`tasked cr2.05`, `tasked cr2.07`, `tasked cr2.08`, `tasked cr3.02`) are
  hard-coded and carry one deployment's tasking codes. The Report name says "Premium Gov"
  whatever feed is read.
- Each run re-sends Campaigns with `update=True`, so a Campaign's first and last seen are
  overwritten with the latest entry's time instead of spanning its activity.
- Only IPv4 addresses are handled.
- `entrypoint.sh` points at a path that does not exist and is not used; the Dockerfile runs
  `src/main.py` directly. The Dockerfile also installs Chromium, which the code does not use.
- There are no tests.

## Tests

There are no tests for this connector.
