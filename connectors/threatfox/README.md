# ThreatFox connector

Imports indicators of compromise (IOCs) from [ThreatFox](https://threatfox.abuse.ch/), the
abuse.ch community IOC database, into OpenCTI. It imports them as STIX 2.1 observables linked
to malware families, reporters and autonomous systems, and collects each day's data in a
dated Report.

- Source: ThreatFox API `get_iocs` (needs a free abuse.ch Auth-Key).
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: observables, Malware/Tool, Identity, Autonomous System, relationships, and one Report
  per day.

## Expected utility

- **Coverage:** fresh, community-submitted IOCs tied to named malware families:
  - botnet command-and-control (C2) servers (IP:port);
  - payload and dropper URLs;
  - domains;
  - file hashes.

  The data is broad commodity-malware coverage, updated continuously.
- **Analyst use:**
  - pivot from an IP, domain, URL or hash to the malware family it was reported with;
  - see which hosting networks (ASNs) carry C2;
  - track which families are active this week;
  - check an artifact from an investigation against current community reporting.
- **Detection:** OpenCTI turns the imported observables into Indicators through its own
  rules. Scores, decay and indicator lifecycle are then managed in one place.
- **What it is not:** no attribution, no finished analysis, and no ATT&CK technique mapping.
  ThreatFox data is unvetted community reporting, and the import says so through its scores
  and report type.

## Design philosophy

- **Observables, not Indicators.** The connector writes the raw facts: an address, a domain,
  a hash. It leaves pattern-based Indicators to the platform, so detection content is not
  duplicated or forked by every feed.
- **Every object traceable to its source day.** Each object from a run is listed in that day's
  Report, `Threat Fox Feed YYYY-MM-DD`. A run later the same day adds to the same Report.
- **Feed containers are typed as feeds.** The Report type defaults to `observable-feed`, not
  `threat-report`. Automated feed data stays separable from analyst-written reporting in
  filters, dashboards and access rules.
- **Deterministic ids.** Every object id is a UUIDv5 of its natural key, such as the IP value
  or the malware name. The same IP from ThreatFox and from another feed becomes one object,
  and re-runs never duplicate.
- **Conservative confidence.** A ThreatFox confidence level is multiplied by 0.8 to give the
  observable score. Community reports start below the ceiling, leaving room for better
  sources to outrank them.
- **Only verifiable structure is modelled.**
  - Malware families come from ThreatFox's own `malware_printable` field.
  - Tags become Malware/Tool only when they match a MITRE ATT&CK software entry.
  - Generic tags such as `RAT`, `C2` or `EXECUTION` are dropped, not turned into Attack
    Patterns.
  - No Infrastructure objects are made, because ThreatFox has no real infrastructure
    clusters.
- **Reporters are sources, not people.** A ThreatFox reporter is mostly a handle, scanner or
  research team. It is imported as an Organization and set as the author of the observables
  it reported. Anonymous submissions get no identity.
- **Platform markings only.** Everything is TLP:CLEAR, the feed's public policy, using the
  platform's built-in TLP:CLEAR marking.

## What it does

On every run the connector:

1. Works out how many days to fetch: the days since the last successful run plus one, capped
   at 7 (the API maximum). The first run uses `THREATFOX_DAYS`.
2. Calls `get_iocs`.
3. Converts each IOC:

   | ThreatFox `ioc_type` | Becomes |
   |---|---|
   | `domain` | `domain-name` |
   | `ip:port` | `ipv4-addr` or `ipv6-addr`, plus a port-only `network-traffic` linked to it |
   | `url` | `url` |
   | `sha256_hash`, `sha1_hash`, `md5_hash` | `file` with that hash |

   Other types are skipped.
4. Adds the malware family, the reporter, ASN tags (IP IOCs only) and MITRE software tags,
   with their relationships.
5. Sends the objects in self-contained bundles of about 1,000. An observable always travels
   with its relationships. Each bundle carries its own copy of the day's Report listing that
   bundle's objects, and OpenCTI merges them into one Report.
6. Saves the run time as state, then sleeps `CONNECTOR_INTERVAL` minutes.

Each run is an OpenCTI work item, "ThreatFox run @ <time>".

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Observables | Value as above. Score = ThreatFox confidence x 0.8. External reference to the ThreatFox IOC page (and the submitter's reference URL). Author = the reporter. First and last seen are copied into the created and updated dates. |
| Malware | Name = `malware_printable`, aliases from `malware_alias`, `is_family: true`. Type from the threat type: C2 -> remote-access-trojan/bot, payload delivery -> dropper/downloader, payload -> trojan. |
| Malware / Tool (ATT&CK) | Tags matching MITRE ATT&CK software, with the ATT&CK external id. An existing Malware of the same name is reused, not duplicated. |
| Identity | One Organization per named reporter, plus "ThreatFox" as author of the Reports |
| Autonomous System | From `AS<number>` tags on IP IOCs |
| Relationships | Observable `related-to` Malware; Observable `related-to` ATT&CK Malware/Tool; Observable `related-to` reporter; IP `belongs-to` AS; IP `related-to` network-traffic |
| Report | `Threat Fox Feed YYYY-MM-DD`, one per UTC day, holding every object of that day's runs. Type `observable-feed` (or the classifier's answer when one is configured). Author ThreatFox, TLP:CLEAR. |

Not created: Indicators, Infrastructure, Attack Patterns, Sightings.

## Errors and retries

| Situation | What happens |
|---|---|
| ThreatFox unreachable, HTTP error, or `query_status` not ok | The run is logged as an error and its work item is left open (not closed in error). The state is not advanced, so the next run fetches the missed days (up to 7). |
| `no_result` | Logged; state advanced (nothing to fetch). |
| A bundle refused by OpenCTI | Shows as errors on the work item; other bundles still go through. |
| Unknown IOC type | That IOC is skipped (debug log). |
| Down for more than 7 days | Days beyond the 7-day API window are lost; see Known limitations. |

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once (`CONNECTOR_THREATFOX_ID` in the compose file) |
| `CONNECTOR_NAME` | `ThreatFox` | |
| `CONNECTOR_SCOPE` | `threatfox` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_INTERVAL` | `360` | **Minutes** between runs; `0` = run once and exit |
| `THREATFOX_AUTH_KEY` | - | abuse.ch Auth-Key (free at auth.abuse.ch) |
| `THREATFOX_DAYS` | `7` | Days fetched on the first run (1-7) |
| `CRUCIBLE_COLLECTOR_URL` | empty | Optional report-type classifier service; empty = `observable-feed` |

## Deploying

1. Get an Auth-Key at https://auth.abuse.ch/.
2. Build the ATT&CK software lookup once: `python3 build_mitre_cache.py`. It writes
   `data/mitre_attack_software.json`, which is baked into the image. Re-run it and rebuild to
   pick up new ATT&CK releases.
3. Set the variables (env or `.env`, never committed), then run
   `docker compose up -d --build`.
4. The folder needs the shared `microservices/` folder next to it, for the report-type
   classifier client. The compose file mounts it read-only at `/opt/microservices`, which is
   where `src/connector.py` looks for it in the image.

## Expected volume

- **Per day:** about 8,500 objects (observables, their relationships and shared entities),
  depending on ThreatFox activity. A shorter interval splits this across more, smaller runs.
- **First run:** 7 days of IOCs, several times a normal run.
- **Growth:** the graph keeps accumulating reporter identities and malware families. Both are
  long-tailed.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > ThreatFox.
   - *Expect:* active, with "last seen" within the interval.
2. **Runs complete.** Open the works.
   - *Expect:* one "ThreatFox run @ ..." work per interval, completed.
   - A few errors per run can be normal: objects OpenCTI rejects. Hundreds, or a rising
     count, need a look at the error messages.
3. **Log.** Read the container log.
   - *Expect:* "Fetching ThreatFox IOCs for the last N day(s)", "Generated N STIX objects" and
     "Sent N objects in M chunk(s)".

### The data is right

4. **Today's Report.** Search Reports for `Threat Fox Feed <today's date>`.
   - *Expect:* exactly one Report, type `observable-feed` (or a classified type), author
     ThreatFox, TLP:CLEAR.
   - It should hold observables, malware and relationships.
5. **Spot-check an IOC.** Pick a recent IOC on threatfox.abuse.ch and search its value in
   OpenCTI.
   - *Expect:* the observable exists, with the score at 80% of the ThreatFox confidence.
   - It should be linked `related-to` the same malware family, carry an external reference to
     that IOC, and be authored by the same reporter (unless the submission was anonymous).
6. **IP:port IOC.**
   - *Expect:* an IPv4/IPv6 observable linked to a network-traffic object with the port, and
     `belongs-to` its AS when ThreatFox tagged an ASN.
7. **ATT&CK tag.** Pick an IOC tagged with an ATT&CK software name, such as `Cobalt Strike`.
   - *Expect:* a link to that Malware/Tool, which carries the ATT&CK `S` id.
8. **Indicators.** If indicator creation from observables is on in the platform:
   - *Expect:* the platform has made Indicators for new observables. The connector itself
     makes none.

### Nothing is duplicated

9. **Same value, one object.** Search a common C2 IP that also appears in another feed.
   - *Expect:* one observable with several sources, not two copies.
10. **Same day, one Report.** After two runs on the same UTC day:
    - *Expect:* still one `Threat Fox Feed <date>` Report, holding both runs' objects.
11. **Dry run, offline:**
    `python3 -m src.main --dry-run --input <saved ThreatFox JSON> --output bundle.json`.
    - *Expect:* writes the bundle to a file and touches nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Works fail at once | Missing or revoked Auth-Key (ThreatFox returns an error status) |
| No Report for today, but works complete | Nothing new from ThreatFox, or every bundle refused (check work errors) |
| Observables without malware links | ThreatFox rows without `malware_printable` (normal for some) |
| ATT&CK tags never resolve | The ATT&CK cache in the image is missing or stale: rebuild it |

## Known limitations

- The ThreatFox API returns at most 7 days, so an outage longer than that loses data.
  Backfill would need the ThreatFox export files, which this connector does not read.
- `network-traffic` objects carry only the port. They link to the IP by a relationship
  instead of `dst_ref`, because of an OpenCTI validation constraint.
- The ATT&CK software lookup is fixed when the image is built.
- Every named reporter becomes an Organization, including one-off handles.
- Everything is TLP:CLEAR. There is no per-IOC marking.
- Tests cover the bundling only (`tests/test_bundler.py`). Conversion and tag handling have no
  unit tests.

## Tests

```
python -m pytest tests            # offline
```

The tests check:

- the Report's shape;
- that bundles are self-contained and cover every object;
- that an observable is never split from its relationships;
- that unreferenced shared objects are still sent;
- that an empty run sends no Report.
