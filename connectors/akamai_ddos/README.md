# Akamai DDoS connector

Imports DDoS attacks detected by Akamai against your own assets into OpenCTI, as first-hand
observation. It reads two Akamai APIs: Prolexic Analytics for network-layer (L3/L4) attacks and
the SIEM Integration API for application-layer (L7) DoS, rate-control and Slow-POST events.
Each attack episode becomes one Incident Response case holding an Incident, the matching
MITRE ATT&CK technique, the targeted systems and, for L7 attacks, the source IPs and their
Sightings.

- Source: Akamai Prolexic Analytics API (`/prolexic-analytics/v2`) and SIEM Integration API
  (`/siem/v1/configs/<id>`), with Akamai EdgeGrid credentials.
- Connector type: `EXTERNAL_IMPORT`. Runs every hour by default (`CONNECTOR_DURATION_PERIOD`).
- Output: Incident Response cases (`case-incident`), Incidents, Attack Patterns, Systems,
  Organizations, observables, Sightings, Notes and relationships.
- Status: implemented, not yet run against a live platform. See Known limitations before the
  first run.

## Expected utility

- **Coverage:** DDoS activity Akamai detected and mitigated for your contract:
  - Prolexic: attack vectors, target prefixes, destination port, peak bandwidth and packet rate,
    scrubbing centers and the Akamai ticket;
  - SIEM: L7 attack events grouped into episodes per security configuration, policy and host,
    with the real client IPs, their ASN and country, the targeted URLs and the rule tags.
- **Analyst use:**
  - a record of every attack episode against your assets, with times from the source;
  - which systems are targeted, how often and with which techniques;
  - for L7 attacks, which source IPs and networks hit which hosts, as Sightings;
  - pivots from a source IP to other incidents and to external threat data.
- **What it is not:** not third-party threat reporting, and not a feed of attacker IPs for
  L3/L4 attacks. Prolexic attack reports carry no attacker source IPs (only the target), and
  L3/L4 sources are usually spoofed anyway.

## Design philosophy

- **Incident Response, not Report.** Reports hold what others say. Akamai is your own edge
  sensor detecting attacks on your own assets, so each episode is an Incident Response case
  ("what we saw"). Sightings of source IPs on your systems are only valid inside such a case.
- **One case per attack episode.** A Prolexic attack id, or an L7 episode, is one case. Its
  members are sent in one bundle, so every reference resolves together.
- **Observables, not Indicators.** No Indicators are created. Source IPs are observables; the
  platform promotes them if configured.
- **Restricted by default.** The default marking is TLP:AMBER+STRICT, because this is internal
  detection telemetry. If the marking cannot be found, the connector refuses to start rather
  than send unmarked first-party data.
- **Source times only.** Incident first and last seen, Sighting first and last seen, and
  relationship start and stop times all come from the attack data, never from the import time.
- **A port is a port.** A Network-Traffic object carries a single destination port and nothing
  else, with a deterministic id, so one port is one object across all incidents.
- **Victims through membership and Sightings.** The allow list has no `incident targets system`
  edge. The targeted systems are case members, each `belongs-to` the asset-owner
  Organization, and source IPs are sighted on them.
- **Allow-listed edges.** Every relationship is checked against an allow list in the code
  (`ALLOWED_EDGES`). An edge outside it is logged and downgraded to `related-to`. Each
  relationship has a description, confidence and start and stop times.
- **Countries are looked up, never created.** A source IP is `located-at` a Country only when an
  existing Country carries the ISO code as an alias.
- **Top sources only.** L7 episodes keep the `AKAMAI_SOURCE_IP_TOP_N` (1,000) busiest source IPs
  as observables. The total count goes into the episode's Note.
- **Binary DDoS classification.** Prolexic reports only DDoS. An L7 event counts as DDoS when it
  has a Slow-POST action or a decoded rule tag containing one of the hints (configurable). A
  DDoS episode gets the matching ATT&CK technique from its vectors.
- **Scheduled by the platform helper.** Runs use the helper's scheduler, state and work items,
  not a hand-made loop.

## What it does

At start, the connector resolves the marking (fatal if missing). Then, every
`CONNECTOR_DURATION_PERIOD`:

1. Reads the state and opens a work item "Akamai DDoS run @ <time>".
2. **Prolexic** (if enabled):
   - lists the attack reports for the contract from the last run's end (first run:
     `AKAMAI_INITIAL_LOOKBACK_DAYS` back) to now;
   - skips attack ids already seen (the last 5,000 are kept in state);
   - turns each into an episode: vectors, destination port, target prefixes (`ip/netmask`),
     peak bandwidth and packet rate, scrubbing centers, ticket. No source IPs.
3. **SIEM** (if enabled), for each configuration id:
   - reads the NDJSON event stream from the stored offset (first run, or a lost offset: from
     the last run's end or the lookback), up to 10,000 events per request;
   - keeps the DDoS events (Slow-POST, or a matching rule tag) and decodes the rule facets
     (URL-encoded, `;`-separated, base64 per element);
   - groups them into episodes by configuration, policy and host, and ranks the client IPs by
     request count;
   - stores the new offset.
4. Builds and sends one bundle per episode:

   | Object | From |
   |---|---|
   | Incident Response case (`case-incident`) | Name `Akamai <source> DDoS: <vectors> vs <target> (<date>)`, description summarizing the attack; holds every object below |
   | Incident | `incident_type` `ddos`, source `Akamai prolexic` or `Akamai siem`, first and last seen from the attack |
   | Attack Pattern | ATT&CK DDoS techniques mapped from the vectors (T1498 and sub-techniques for network floods, T1499 and sub-techniques for endpoint and application exhaustion), with the ATT&CK external id |
   | Network-Traffic | One per destination port, the port only |
   | System | One per target hostname (SIEM) or target prefix (Prolexic) |
   | Organization | The asset owner (`AKAMAI_TARGET_ORG_NAME`), and "Akamai" as author |
   | IPv4 / IPv6 observable | SIEM source IPs, top N |
   | Autonomous System | From the source IP's ASN |
   | Domain-Name and URL | SIEM targeted host and request paths |
   | Sighting | Each source IP sighted on each target System, with the request count |
   | Note | The attack summary, and the total source IP count when above top N |

5. Saves the state and closes the work item.

## What it creates in OpenCTI

| Relationship | Meaning |
|---|---|
| Incident `uses` Attack Pattern | Akamai classified the activity as this technique |
| Network-Traffic `related-to` Incident | Destination port seen in the attack |
| System `belongs-to` Organization | The targeted asset and its owner |
| IP `belongs-to` Autonomous System | The source network |
| IP `located-at` Country | Source geolocation, only for an existing Country |
| URL `related-to` Domain-Name | Request URL on the targeted host |
| Sighting: IP sighted at System | The source IP hit this target, with first and last seen and count |

All objects carry the configured marking and, except the author Organization, `created_by`
"Akamai". Relationships and Sightings carry `AKAMAI_CONFIDENCE` (80). Ids are deterministic
(pycti id generators and STIX observable ids), so re-sending an episode does not duplicate it.

Not created: Indicators, Reports.

## Errors and retries

| Situation | What happens |
|---|---|
| TLP marking not found at start | The connector refuses to start. |
| Akamai API HTTP 429 or 5xx | Retried up to 5 times with backoff, honoring `Retry-After`. |
| Other API errors, or retries exhausted | The run raises and is logged as failed. State is not saved, so the next run repeats the window. |
| A Prolexic row cannot be parsed | That attack is skipped with a warning; the run goes on. |
| Prolexic answers with a non-OK status | A warning is logged; the rows returned are still used. |
| An episode has more objects than `AKAMAI_MAX_BUNDLE_OBJECTS` | A warning is logged; the bundle is still sent whole. |
| An edge outside the allow list | Logged and sent as `related-to`. |
| Country lookup fails | Logged; the IP gets no country edge. |

## Settings

Environment variables override `config.yml` (copy it from `config.yml.sample`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once (`AKAMAI_DDOS_CONNECTOR_ID` in the compose file) |
| `CONNECTOR_NAME` | `Akamai DDoS` | |
| `CONNECTOR_SCOPE` | `incident` | |
| `CONNECTOR_DURATION_PERIOD` | `PT1H` | ISO 8601 period between runs |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `AKAMAI_EDGERC_PATH` | empty | Path to an `.edgerc` file (its `default` section); otherwise the four values below |
| `AKAMAI_HOST`, `AKAMAI_CLIENT_TOKEN`, `AKAMAI_CLIENT_SECRET`, `AKAMAI_ACCESS_TOKEN` | empty | EdgeGrid credentials |
| `AKAMAI_PROLEXIC_ENABLED` | `true` | Read Prolexic attack reports |
| `AKAMAI_PROLEXIC_CONTRACT` | empty | Prolexic contract id |
| `AKAMAI_SIEM_ENABLED` | `true` | Read SIEM events |
| `AKAMAI_SIEM_CONFIG_IDS` | empty | Comma-separated security configuration ids |
| `AKAMAI_SIEM_DDOS_RULE_TAGS` | empty | Comma-separated rule-tag substrings that count as DDoS; empty = built-in hints (DOS, DDOS, RATE, FLOOD, SLOW_POST, SLOWLORIS) |
| `AKAMAI_INITIAL_LOOKBACK_DAYS` | `7` | First-run backfill |
| `AKAMAI_SOURCE_IP_TOP_N` | `1000` | Source IPs kept per L7 episode |
| `AKAMAI_MAX_BUNDLE_OBJECTS` | `2000` | Warn when an episode's bundle is larger than this |
| `AKAMAI_TARGET_ORG_NAME` | empty | Organization that owns the targeted assets |
| `AKAMAI_TLP` | `TLP:AMBER+STRICT` | Marking for everything sent |
| `AKAMAI_CONFIDENCE` | `80` | |

State kept in the connector state: Prolexic `last_end` and the last 5,000 attack ids; per SIEM
configuration, the stream `offset` and `last_end`.

## Deploying

1. Create Akamai API credentials with read access to Prolexic Analytics and SIEM Integration.
   Put them in `.env` or an `.edgerc` file (both ignored by git).
2. Set `AKAMAI_TARGET_ORG_NAME` to your organization's name (see Known limitations).
3. For the first run, read Prolexic only with a one-day lookback
   (`AKAMAI_SIEM_ENABLED=false`, `AKAMAI_INITIAL_LOOKBACK_DAYS=1`), so the bundles are small
   enough to inspect by hand.
4. Build and start: `docker compose up -d --build`. Locally: `pip install -r requirements.txt`
   and `python -m src.main`.
5. Before enabling SIEM at scale, check the bundle size warnings (see Expected volume).

## Expected volume

- **Prolexic episode:** about 10 to 20 objects: the case, Incident, one or more Attack Patterns,
  a port, one System per target prefix, the owner Organization, a Note and their relationships.
- **SIEM episode:** about four to five objects per source IP (observable, Autonomous System, two
  relationships, one Sighting per target System), so up to about 5,000 objects with the default
  top 1,000. That is above the default 2,000-object warning.
- **Episodes per run:** one per Prolexic attack in the window, and one per (configuration, policy,
  host) with DDoS events per SIEM fetch.
- **First run:** up to 7 days of attacks.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Akamai DDoS.
   - *Expect:* active, with "last seen" within the period.
2. **Runs.** Open the works.
   - *Expect:* one "Akamai DDoS run @ <time>" work per period. Note that a failed run is also
     closed as complete (see Known limitations), so read the log too.
3. **Log.** Read `docker logs connector-akamai-ddos`.
   - *Expect:* "Prolexic attacks" and "SIEM episodes" lines with counts, and no "Run failed".

### The data is right

4. **A known attack.** Pick an attack from the Prolexic portal in the window. Search Cases >
   Incident Responses for `Akamai prolexic DDoS`.
   - *Expect:* one case for it, with the Incident, the ATT&CK technique for its vector, the
     target prefix as a System and the peak values in the description.
5. **Marking.** Open any object of the case.
   - *Expect:* TLP:AMBER+STRICT (or the configured marking).
6. **L7 Sightings.** For a SIEM episode:
   - *Expect:* source IP observables, each sighted on the targeted host's System, with the
     request count, and the URL and domain of the target.
7. **Owner.** Open a targeted System.
   - *Expect:* `belongs-to` your organization, not "Akamai".
8. **No Indicators.**
   - *Expect:* the connector creates none.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* no second case for a Prolexic attack already imported.
10. **Same port, one object.** Search Network-Traffic objects for port 443.
    - *Expect:* one object, linked to several incidents.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start | Marking not found, or missing settings (pydantic validation) |
| "Run failed" with HTTP 401/403 | EdgeGrid credentials wrong or lacking API access |
| No SIEM episodes although attacks happened | Rule tags do not match the DDoS hints; set `AKAMAI_SIEM_DDOS_RULE_TAGS` |
| "Bundle object count exceeds threshold" warnings | Large L7 episodes; lower `AKAMAI_SOURCE_IP_TOP_N` |
| Cases with missing members | A bundle too large for the platform was truncated |
| Systems belong to "Akamai" | `AKAMAI_TARGET_ORG_NAME` is empty |

## Known limitations

- **Not yet run live.** Before the first live run, check against your platform: the helper's
  `connect_id`, the `case-incident` id prefix, the `stix2` version pulled in by pycti, and the
  marking (`definition`) and Country (`x_opencti_aliases`) filter keys.
- **Failed runs look complete.** The work item is always closed without the error flag, even
  when the run raised. Only the log shows the failure.
- **No bundle chunking.** Each episode is one bundle. A large L7 episode can exceed what the
  platform accepts and be truncated without an error; the size warning is the only guard.
- **Empty owner name.** With `AKAMAI_TARGET_ORG_NAME` empty, the owner Organization is named
  "Akamai", the same as the author, so targeted systems appear to belong to Akamai.
- **Note text.** On large L7 episodes, the Note's source IP count line ends with a leftover
  internal design reference in brackets.
- **Shared objects get the marking.** Attack Patterns (same ids as the ATT&CK dataset),
  Autonomous Systems and ports are sent with the restricted marking and Akamai as author. On
  upsert this can add the marking to shared platform objects.
- **Episodes split across runs.** An L7 attack that spans two fetches becomes two episodes,
  because the episode id includes the earliest event time in each fetch.
- **SIEM backlog.** One request of up to 10,000 events is read per configuration per run; a
  larger backlog drains over several runs.
- **Prolexic has no sources.** Prolexic cases have no source IPs and therefore no Sightings.
- **Broad DDoS hints.** The default hints are substrings (for example `RATE`, `DOS`), so they
  can match rule tags that are not DDoS. Tune them to your rule set.
- **Country links** need the ISO code as an alias on the platform's Country.
- **EdgeGrid file:** only the `default` section of an `.edgerc` file is read.
- **Tests** cover only the seen-id cap. The fixtures in `tests/fixtures/` (Prolexic and SIEM
  samples) are not used by any test; the normalizers and the STIX builder have no unit tests.

## Tests

```
python -m pytest tests            # offline; needs no pycti or stix2
```

The tests check the seen-attack-id state:

- the oldest ids are evicted first and the last 5,000 are kept in order;
- ids accumulate across runs in order;
- a re-seen id is not moved or duplicated;
- the cap counts from the end after dedup.
