# UDM connector

Imports first-hand network telemetry from a UniFi Dream Machine Pro (UDM) gateway into
OpenCTI: blocked traffic flows, security log events, external admin logins and device
firmware. Each event that involves an external address becomes a Sighting of that address on
the internal System it touched, collected in one Incident Response container per stream and
UTC day.

- Source: the UDM's local UniFi Network API (`/proxy/network/...`), with a local API key.
- Connector type: `EXTERNAL_IMPORT`. Runs every hour by default (`CONNECTOR_DURATION_PERIOD`,
  ISO 8601).
- Output: Incident Response containers (`case-incident`), Sightings, IPv4/IPv6 and
  Network-Traffic observables, Systems, Software (firmware), and relationships to existing
  Countries and Vulnerabilities.

## Expected utility

- **Coverage:** what the gateway itself saw on your network:
  - blocked flows: firewall policy, IPS signature, region and other blocks;
  - security log entries the gateway detected (by default only those it did not already
    block as a flow);
  - logins to UniFi Network from an external address;
  - the firmware version of each UniFi device.
- **Analyst use:**
  - check whether an address from a report or a feed has touched your network, and which
    host it touched;
  - see which external addresses hit which internal Systems, on which ports, and when;
  - spot traffic to a forwarded port (exposed service) and external admin logins;
  - tie a signature's CVE to the existing Vulnerability in OpenCTI;
  - keep a firmware inventory of the network devices.
- **What it is not:**
  - no Incidents and no Indicators;
  - no internal addresses as observables;
  - no proof that a signature's CVE affected the target: the CVE is what the rule detects.

## Design philosophy

- **Internal source, internal model.** The UDM reports what was seen on your own network, so
  every event is a Sighting inside an Incident Response container, not a Report of external
  reporting.
- **Sightings, not Incidents.** One Incident per event was far too noisy (hundreds a day on a
  small network). Each event instead becomes a Sighting of the external address on the System
  it involved, and the Sighting text carries the event's details. An event with no external
  address (internal-to-internal or internal-to-gateway blocks, honeypot hits) has nothing to
  sight and is not imported.
- **Never your own addresses as observables.** Only globally routable addresses that are not
  the gateway's WAN address become IP observables. Private, CGNAT, loopback, link-local and
  multicast space, any `UDM_INTERNAL_SUBNETS`, and every WAN address ever seen stay out of the
  graph. Otherwise OpenCTI could promote them to Indicators and block your own hosts.
- **Fail closed on the WAN address.** If no WAN address is known (from the gateway in
  `stat/device`, plus `UDM_WAN_IPS`), the run is skipped. Only gateway devices are read,
  because switches and access points report their own LAN address as an uplink. Every WAN
  address seen is remembered (up to 50), so an ISP address change does not turn the old one
  into an observable.
- **Fail closed on the marking.** Internal telemetry is `TLP:AMBER+STRICT` by default. If the
  marking cannot be resolved, the connector refuses to start: unmarked internal telemetry is
  worse than none.
- **Stable Systems.** OpenCTI dedups Systems by name, so names must not drift. A host's name
  is chosen once per MAC (the UniFi alias, else the hostname) and pinned in connector state;
  later renames do not create a second System. Two devices with the same name are kept apart
  by adding the MAC. UniFi devices are Systems under their UniFi name, and the gateway is
  `UDM_GATEWAY_NAME`.
- **Deterministic ids, bundles, no searches.** Every id is derived from stable fields (the
  UniFi record id for a Sighting; the pair of ends for a relationship), not from counts or
  last-seen times. A record read again with later activity updates the same objects. Objects
  go out as STIX bundles, with no per-object OpenCTI search before writing.
- **Look up, never create, reference data.** Countries (by ISO alias, then English name) and
  Vulnerabilities (by CVE name) must already exist in OpenCTI. They are looked up and cached;
  when missing, the edge is simply skipped.
- **A saved cursor per stream.** Each stream reads from its last imported event time minus an
  overlap (`UDM_OVERLAP_MINUTES`, 30), or `UDM_INITIAL_LOOKBACK_DAYS` on its first run. Records
  already imported unchanged are skipped. The cursor is saved after every bundle, so a run
  that fails part-way resumes where it stopped.
- **Errors fail loudly.** Every API error raises. A failed page fails its stream (the cursor
  stays put) rather than being read as "no more data". A failing stream does not stop the
  others. When `UDM_MAX_PAGES` cuts a read short, the newest records are imported and the
  work is marked in error, naming the time range that was not read.
- **Allowed relationship verbs only.** The only specific verb used is IPv4 `located-at`
  Country, the one edge here that the data model lists. Every other edge is `related-to` with
  a description saying what it means.
- **Single-port Network-Traffic.** A Network-Traffic object carries only the destination port,
  with the same id scheme as other connectors, so a port dedups across sources. The protocol
  is text on the IP-to-port edge, not an object.

## What it does

At start the connector checks the UDM (host, key, site and TLS) and resolves the marking; a
failure stops it. Then, on every scheduled run, it:

1. Reads the network context: the UniFi devices and the gateway's WAN addresses, the
   port-forward rules (if enabled), and every client the controller remembers (offline ones
   included), merged with the live client list.
2. Reads each enabled stream from its cursor minus the overlap:
   - **flows:** `POST /v2/api/site/{site}/traffic-flows` with `action=blocked`, page by page.
     The endpoint has no usable time filter, so paging stops at the first page wholly older
     than the window, as long as pages come back newest-first (otherwise it reads to the
     end);
   - **security:** `POST /v2/api/site/{site}/system-log/all` with the `SECURITY` category,
     time-bounded server-side. With `UDM_SECURITY_SKIP_BLOCKED=true`, blocked threats are
     dropped, because each one already arrives as a signature flow with more detail;
   - **admin:** the same log with the `AUDIT` category, `ADMIN_ACCESS` entries only.
3. Keeps the newest copy of each record, drops records dated more than an hour in the future
   (bad clock), and drops records already imported unchanged.
4. For each event with an external address:
   - names the internal System (or the gateway, for traffic to the WAN address or with no
     internal side);
   - adds the external IP, the destination port, the Sighting, and the edges listed below;
   - when the destination matches an enabled port-forward rule, links the port to the
     forward's target System and notes the forward in the Sighting text.
5. Sends the events, oldest first, in bundles of `UDM_EVENTS_PER_BUNDLE`, split by UTC day.
   Each bundle carries that day's container; OpenCTI merges the containers' contents. The
   cursor and the pinned System names are saved after each bundle.
6. Sends the firmware of every UniFi device whose version changed since it was last sent
   (all devices on the first run).
7. Closes the work; it is in error if any stream or the inventory failed.

## What it creates in OpenCTI

Per UTC day and stream, one Incident Response container:

| Stream | Container name |
|---|---|
| flows | `UDM Blocked Flows - YYYY-MM-DD` |
| security | `UDM Security Events - YYYY-MM-DD` |
| admin | `UDM Admin Access - YYYY-MM-DD` |
| inventory | `UDM Inventory - YYYY-MM-DD` |

The separator in the real names is a long dash character, not a hyphen; search on the prefix
or the date.

| Object | Details |
|---|---|
| Sighting | The external IP sighted on the System. First and last seen and the count come from UniFi. The description is the full event: policy, type, severity, signature, IPS rule set (flagging the CINS Army, DShield and compromised-host reputation lists), service, zone and network of each side, CVE, traffic bytes, the port forward it hit, and the UniFi record id. |
| IPv4-Addr / IPv6-Addr | The external side only. No description, no labels. |
| Network-Traffic | The destination port only (`dst_port`). |
| System | An internal host (name pinned per MAC), a UniFi device under its UniFi name, or the gateway (`UDM_GATEWAY_NAME`, default `UDM-WAN`). The description holds the MAC and vendor, or the device model. |
| Software | `UniFi <model> firmware`, with the version and vendor Ubiquiti (inventory only). |
| Organization | `UDM_ORGANIZATION_NAME`, the owner of the Systems; and `UDM_AUTHOR_NAME` (default "UDM Alert") as the author of everything. |

| Edge | Verb |
|---|---|
| IPv4 -> Country | `located-at` |
| IPv6 -> Country | `related-to` |
| IP -> Network-Traffic (port) | `related-to`; the protocol is in the description |
| IP -> System | `related-to` |
| IP -> existing Vulnerability (signature CVE) | `related-to`; the description says the CVE is signature metadata |
| Network-Traffic -> System | `related-to` |
| Network-Traffic -> port-forward target System | `related-to`, "exposed to the internet by UniFi port forward ..." |
| System -> Organization | `related-to` |
| Software -> device System | `related-to` (inventory only) |

All objects carry the configured marking (`TLP:AMBER+STRICT` by default). Sightings and
relationships carry the configured confidence (85). Relationships are undated: one per pair,
however many events repeat it.

Not created: Incidents, Indicators, labels, MAC observables, vendor Organizations, Countries
or Vulnerabilities.

## Errors and retries

| Situation | What happens |
|---|---|
| UDM unreachable, bad key, bad site or TLS at start | The connector exits with the error. |
| Marking cannot be resolved at start | The connector refuses to start. |
| Network context (clients) cannot be read, or no WAN address is known | The run is skipped and its work closed in error. Nothing is imported. |
| Device or port-forward lookup fails | Logged. Without devices the WAN fallback (`UDM_WAN_IPS`) and history are used; without forwards only the port-forward note is lost. |
| A stream's API call fails (HTTP error, bad JSON, wrong shape) | That stream stops; its cursor keeps the last bundle sent. The other streams still run. The work is closed in error. |
| `UDM_MAX_PAGES` reached | The records read are imported, then the stream is failed with the time range that was not read. |
| Pages not newest-first | Paging reads to the end (or the page cap) instead of stopping early. |
| Records dated more than an hour ahead | Skipped with a warning, so the cursor cannot jump into the future. |
| Inventory fails | Logged; firmware state is not updated, so it is retried next run. |
| OpenCTI rejects part of a bundle | Shows as errors on the work item. |

## Settings

Environment variables override `config.yml` (see `config.yml.sample`; `config.yml` is never
committed).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | required | Platform address and the connector account's token |
| `CONNECTOR_ID` | required | A UUID, generated once |
| `CONNECTOR_NAME` | `UDM` | |
| `CONNECTOR_SCOPE` | `incident` | |
| `CONNECTOR_DURATION_PERIOD` | `PT1H` | Time between runs (ISO 8601 duration, not seconds) |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `UDM_HOST` | required | The gateway's address |
| `UDM_API_KEY` | required | Local API key (UniFi OS > Settings > Control Plane > Integrations) |
| `UDM_SITE` | `default` | UniFi site |
| `UDM_VERIFY_SSL` | `false` | The UDM ships a self-signed certificate |
| `UDM_CA_BUNDLE` | empty | Path to a CA bundle; when set it is used instead of `UDM_VERIFY_SSL` |
| `UDM_REQUEST_TIMEOUT` | `30` | Seconds per API call |
| `UDM_FLOWS_ENABLED` | `true` | Blocked flows stream |
| `UDM_SECURITY_ENABLED` | `true` | Security log stream |
| `UDM_SECURITY_SKIP_BLOCKED` | `true` | Drop blocked threats from the security log (they arrive as flows) |
| `UDM_ADMIN_ENABLED` | `true` | External admin logins |
| `UDM_INVENTORY_ENABLED` | `true` | Device firmware, sent on change |
| `UDM_PORT_FORWARDS_ENABLED` | `true` | Match events against port-forward rules |
| `UDM_INITIAL_LOOKBACK_DAYS` | `30` | First run of each stream only |
| `UDM_OVERLAP_MINUTES` | `30` | Re-read window for late or extended records |
| `UDM_PAGE_SIZE` | `500` | Records per page (1-500), all streams |
| `UDM_MAX_PAGES` | `200` | Page cap per stream read |
| `UDM_WAN_IPS` | empty | Fallback WAN addresses, comma-separated |
| `UDM_INTERNAL_SUBNETS` | empty | Extra internal ranges (CIDR, comma-separated) on top of all non-global space |
| `UDM_ORGANIZATION_NAME` | required | Owner of the Systems (your organization) |
| `UDM_AUTHOR_NAME` | `UDM Alert` | Author Organization |
| `UDM_GATEWAY_NAME` | `UDM-WAN` | System name of the gateway |
| `UDM_EVENTS_PER_BUNDLE` | `200` | Events per bundle and per cursor save (1-2000) |
| `UDM_TLP` | `TLP:AMBER+STRICT` | Marking on every object |
| `UDM_CONFIDENCE` | `85` | Confidence of Sightings and relationships (0-100) |
| `UDM_DRY_RUN` | `false` | Build and count bundles, send nothing, save no state |

Booleans are parsed strictly (`false` really means false). An invalid CIDR in
`UDM_INTERNAL_SUBNETS` or an invalid address in `UDM_WAN_IPS` stops the connector at start.

## Deploying

1. In UniFi OS, create a local API key (Settings > Control Plane > Integrations). A read-only
   key is enough; the connector only reads.
2. Set the variables in `.env` or the environment (never committed): at least
   `OPENCTI_TOKEN`, `UDM_CONNECTOR_ID` (passed as `CONNECTOR_ID`), `UDM_HOST`, `UDM_API_KEY`,
   `UDM_ORGANIZATION_NAME`, and `UDM_WAN_IPS` if the gateway may not report its WAN address.
   `docker-compose.yml` points `OPENCTI_URL` at `http://opencti:8080`; change it if your
   platform is elsewhere.
3. Make sure the `TLP:AMBER+STRICT` marking (or your `UDM_TLP`) exists in OpenCTI. For the
   Country edges, load a location dataset whose Countries carry ISO codes as aliases.
4. For a first look, set `UDM_DRY_RUN=true`: the log shows each bundle's object counts and
   containers, nothing is sent and no state is saved.
5. Start it: `docker compose up -d --build connector-udm`.

## Expected volume

- **Per run:** at most `UDM_PAGE_SIZE` x `UDM_MAX_PAGES` records per stream (100,000 by
  default), sent in bundles of 200 events.
- **First run:** each stream reads back `UDM_INITIAL_LOOKBACK_DAYS` (30). The gateway keeps
  only a short flow history (about two days on the device this was tested against), so the
  first flows run imports what the UDM still holds. Run at least daily so no flows age out
  between runs; the hourly default is well inside that.
- **Growth:** OpenCTI merges Sightings with the same IP and System whose dates fall inside its
  sighting dedup window (default +/-30 days). In practice there is one Sighting per IP ->
  System pair, so Sightings grow with distinct pairs, not with events.
- **Inventory:** one Software object per device, re-sent only when the firmware changes.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > UDM.
   - *Expect:* active, with "last seen" within the run period.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "UDM run @ <time>" work per hour, "UDM run complete", not in error.
   - "failed: flows" (or security, admin, inventory) names the stream that failed.
3. **Log.** Read the container log.
   - *Expect:* "traffic-flows read" with pages, the stop reason and records; "Stream
     complete" per stream.
   - *Problems:* "UDM_MAX_PAGES reached", "no WAN address", "Skipped records dated in the
     future".

### The data is right

4. **Today's container.** Search Cases > Incident Responses for `UDM Blocked Flows` and today's
   date.
   - *Expect:* exactly one container for today, marked `TLP:AMBER+STRICT`, holding Sightings,
     IPs, ports and Systems.
5. **Spot-check a block.** Pick a recent blocked flow in the UniFi Traffic view with an
   external address. Search that address in OpenCTI.
   - *Expect:* an IP observable with a Sighting on the right System (or the gateway), and a
     link to the destination port.
   - The Sighting description should show the same policy, ports and UniFi record id.
6. **No internal addresses.** Search a private address of your network, and your WAN address.
   - *Expect:* no IP observable for either.
7. **Stable Systems.** Rename a client in UniFi, then wait for a run that sees it.
   - *Expect:* still one System for that host, under its first name.
8. **Port forwards.** Find traffic to a forwarded port.
   - *Expect:* the port is linked to the forward's target System, and the Sighting text names
     the forward.
9. **Inventory.** Search Systems for a switch or access point.
   - *Expect:* a related Software `UniFi <model> firmware` with the current version.

### Nothing is duplicated

10. **Overlap.** Compare two consecutive runs' logs.
    - *Expect:* the second run sends only records newer than the first, even though it
      re-reads 30 minutes of overlap.
11. **Same address, one object.** Search an external address that hit the network on several
    days.
    - *Expect:* one IP observable, one Sighting per System it touched, and one container per
      day it was active.
12. **Dry run.** Set `UDM_DRY_RUN=true` and restart.
    - *Expect:* "DRY RUN: bundle not sent" lines, and nothing new in OpenCTI. Turn it off
      again; the next live run reads the same window, because no state was saved.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Connector exits at start | Wrong host, key, site or TLS setting; marking missing; invalid `UDM_WAN_IPS` or `UDM_INTERNAL_SUBNETS` |
| Every work in error, "no WAN address" | The gateway does not report its WAN address and `UDM_WAN_IPS` is empty |
| Works in error with "UDM_MAX_PAGES reached" | Too much history for the cap; raise `UDM_MAX_PAGES` or shorten `UDM_INITIAL_LOOKBACK_DAYS` |
| Security container empty or missing | Normal when the IPS runs in prevention mode: blocked threats come through the flows stream |
| IPs without Country edges | No location dataset loaded, or its Countries lack ISO aliases |
| Your WAN address appears as an observable | It was never seen in `stat/device` or `UDM_WAN_IPS`; add it |

## Known limitations

- Events with no external address are not imported at all. On a typical network that is a
  large share of blocked flows (internal-to-internal and internal-to-gateway), plus every
  honeypot hit.
- Because OpenCTI merges Sightings per IP -> System pair, a Sighting's `count` is not an
  event total, and its description shows the latest event merged. The day containers record
  which days a pair was active.
- A legitimate remote admin login (yours, from a phone) also becomes an observable of that
  address.
- A client with no UniFi alias or hostname when first seen is pinned as `Client <mac>` and
  keeps that name.
- At most 5,000 pinned names and 50 WAN addresses are kept in state; the oldest go first.
- The gateway's flow history is short. If the connector is down for longer than that, the
  missed flows are gone.
- Several UniFi fields (signature CVE and class on some firmware) can be empty, in which case
  the CVE edge never fires.
- Container names contain a non-ASCII dash, which makes exact-name search awkward.

## Tests

```
python -m pytest -q      # offline; no UDM or OpenCTI needed (pycti and stix2 must be installed)
```

The tests cover:

- parsing flows, security entries and admin logins, including nulls, missing ids or times,
  seconds versus milliseconds, and signature CVEs;
- the stream cursor: skipping unchanged records, re-importing extended ones, pruning, never
  moving backwards;
- address classification and System naming: pinned per MAC, alias over hostname, two devices
  with the same name, a hostname without a MAC, UniFi devices and the gateway's own MAC;
- port-forward rules and matching, on the WAN side and after translation;
- the STIX shape: inbound and outbound flows, events without an external address, honeypot
  hits, security threats, admin logins, the CVE edge, stable ids when a record is extended,
  two events in the same second, the edge allow-list, the inventory bundle, and clean
  splitting by pycti's bundle splitter;
- the API client: the API key header and TLS setting, early stop on old pages, unordered
  pages, the page cap, errors that raise, legacy error codes, the security log paging, the
  client merge, gateway-only WAN addresses, and strict boolean parsing;
- the run loop: a long simulation against a fake UDM with a moving clock (new, late and
  extended records), a failed send that resumes from the cursor, failing closed without a WAN
  address, old WAN addresses kept out, a failing stream that does not stop the others, future
  records, the page cap, admin and inventory sent once then only on change, and the stream
  switches.
