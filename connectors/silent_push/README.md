# Silent Push connector

Imports two kinds of [Silent Push](https://www.silentpush.com) data into OpenCTI as STIX 2.1
observables. Each kind is a separate stream with its own Reports and work items. The IOFA
stream brings in Silent Push's own Indicators of Future Attack: domains and IPv4 addresses it
judges to be attacker infrastructure, often before they are used, read from the two IOFA
export files and enriched in bulk. The OSINT stream brings in the open-source threat feeds that
Silent Push collects and enriches (for example CINS Army, Green Snow, Rutgers, blocklist.de and
TweetFeed), read through Silent Push Feed Scan.

- Source: the Silent Push API (`api.silentpush.com`, `app.silentpush.com`) and the signed S3
  links it redirects to for the export files. Needs a Silent Push Enterprise subscription with
  API access, IOFA Exports and Feed Scan.
- Connector type: `EXTERNAL_IMPORT`. Runs every 12 hours, at 00:00 and 12:00 UTC, plus once at
  start by default. Both streams run in each slot, IOFA first.
- Output: Domain-Name, IPv4-Addr, IPv6-Addr and URL observables; Autonomous Systems and
  Countries; for attributed IOFA feeds, Intrusion Sets, Malware and Tools with Assessment
  Notes; relationships; and one `observable-feed` Report per source feed per stream per run.
- Not built on the shared connector kit, and it does not use the `microservices/` package.

## Expected utility

- **Coverage:**
  - IOFA: predictive domains and IPv4 addresses across Silent Push's global IOFA feeds, such as
    threat-actor and APT infrastructure, C2 frameworks, botnets, bulletproof hosting,
    phishing and infostealer infrastructure.
  - OSINT: IPs, domains and URLs newly listed in public blocklists and threat feeds, with
    Silent Push's score, ASN and country added.
- **Analyst use:**
  - check a domain or IP from an investigation against infrastructure Silent Push flags
    before it is used;
  - pivot from an observable to the actor, malware or tool its IOFA feed is attributed to, and
    to its hosting network (AS) and country;
  - see which feeds list a value and when it was first and last listed (in the observable
    description);
  - feed detection: OpenCTI's own rules can promote the observables to Indicators, so scoring
    and decay stay in one place.
- **What it is not:** no finished analysis and no Indicators of its own. IOFA attribution is
  Silent Push's assessment from feed names, not verified by the import, and IOFA entries may
  not yet have been used in an attack. The Assessment Notes and Report descriptions say so.

## Design philosophy

- **Observables, not Indicators.** The connector writes the raw values with
  `x_opencti_create_indicator` off. Promotion to Indicators is left to the platform's own
  rules, so detection content is not forked by every feed.
- **Two independent streams.** IOFA and OSINT have different sources, state and failure modes.
  Each has its own work item, state and Reports, so one failing never stops the other, and
  either can be switched off.
- **Only what is new.** IOFA exports carry no dates and Feed Scan ignores exact timestamps, so
  "new" means "not handled before". Each stream keeps an append-only file of every value it
  has handled. A value that leaves a feed and later returns is not ingested again and costs no
  second enrichment call.
- **Nothing is lost on failure.** Values are recorded as handled only after the bundle that
  carries them is sent. The OSINT window moves forward only after every bundle is sent. A
  failed run is simply repeated by the next one.
- **No IOFA backlog.** The IOFA exports hold about two million undated values. Ingesting them
  all would flood the platform with old data and spend the shared API quota, so the first run
  records the current exports as a baseline and ingests nothing. OSINT works from time, so its
  first run takes a short lookback (24 hours) instead.
- **A budget for the shared quota.** Silent Push allows 15,000 API requests a month for the
  whole organization. IOFA enrichment is capped per run (`SILENT_PUSH_ENRICH_BATCH_BUDGET`);
  values that do not fit wait for the next run. Domain and IP batches alternate and are
  shuffled, so neither type, nor a value the API cannot answer, holds the others back.
- **One Report per source feed.** Each run's observables are grouped by the feed that listed
  them, so a Report reads as "what this feed added in this slot". A Report also holds each
  IP's Autonomous System and Country with their edges and, for an attributed IOFA feed, the
  entity and the edges to it, so the container graph is connected. Numbered parts of one feed
  (for example "Bulletproof Hosting IPs Part 3") share their base feed's Report.
- **Reports named for the slot.** `published` is the start of the 12-hour UTC slot, so a run
  restarted within the same slot adds to the same Report instead of making a second one.
- **The author is the source.** IOFA objects are authored by the Organization "Silent Push".
  An OSINT observable is authored by the original feed's publisher (the vendor of its
  earliest listing), because that is the source of the information; Silent Push still
  authors the enrichment it adds and the Report. Publishers that are people are
  Individuals. Authorship is `createdBy` only: no relationship links an observable to its
  author, and authors are not Report members.
- **Attribution kept apart from your own.** Intrusion Sets from IOFA feeds are named
  `<name> (SilentPush)`, so the vendor's attribution never merges silently with intrusion
  sets you curate. Each attributed entity gets an Assessment Note saying the link is Silent
  Push's assessment, not independently verified.
- **Platform markings, fail-closed.** Everything carries the configured TLP, looked up on the
  platform; the connector will not start if it is missing. The default is TLP:AMBER, because
  this is a paid feed.
- **Fail loudly on a changed API.** A truncated or tiny export, a catalog with no feeds,
  enrichment rows that match nothing sent, or Feed Scan rows out of order stop the stream's
  run instead of ingesting data without context or marking values handled by mistake.
- **The API key never leaves Silent Push.** The export links are followed only when they are
  HTTPS on `silentpush-feeds.s3.amazonaws.com`, and the download is made without the key.
  Error messages never quote the signed link.

## What it does

At each slot (and at start, with `SILENT_PUSH_RUN_ON_STARTUP=true`) the IOFA stream runs, then
the OSINT stream. Each stream opens a work item named `Silent Push <stream> <slot> UTC`.

### IOFA stream

1. **First run only:** downloads both exports, saves them as the baseline in `seen_iofa.txt`
   and stops, ingesting nothing.
2. **Downloads the exports.** `GET /api/v1/export/iofa-exports/all_iofas_domains.txt/` and
   `.../all_iofas_ips.txt/`. Each answers with a redirect to a signed S3 link, which is checked
   and downloaded without the API key. A truncated download or a file under 1,000 lines fails
   the run.
3. **Finds what is new.** Values already in `seen_iofa.txt` are dropped.
4. **Loads the feed catalog** (`GET /api/v1/feeds/`, every page), keeping feeds of category
   `iofa`. Skipped when nothing is new.
5. **Enriches the new values** in batches of up to 100 domains
   (`POST /api/v1/enrich/domain/bulk/`) or 200 IPs (`POST /api/v1/enrich/ipv4/bulk/`),
   alternating and shuffled, at most `SILENT_PUSH_ENRICH_BATCH_BUDGET` calls per run.
6. **Builds STIX** for each value: the observable with its score, feed names and listing
   dates; for IPs, the AS and Country; for values in attributed feeds, the Intrusion Set,
   Malware or Tool, its Assessment Note and a `related-to` edge.
7. **Sends and records:** bundles of up to 1,000 objects, then appends the values to
   `seen_iofa.txt`.

### OSINT stream

1. **Lists the open-source vendors** from the feed catalog (category `open_source`),
   leaving out vendors whose every feed is excluded.
2. **Works out the window.** The first run starts `SILENT_PUSH_OSINT_INITIAL_LOOKBACK_HOURS`
   ago. Later runs start at the previous successful run's start, less a one-hour overlap for
   clock skew and late timestamps. The start of each successful run is kept in the connector's
   platform state (`osint_last_run`).
3. **Pulls the window through Feed Scan** (`POST /app/v1/feed-scan/query-data/`), with
   `datasource = ["FEED"] AND feed_scope = ["GLOBAL"] AND vendor = [...] AND first_seen_on >= "now-<N>d"`,
   newest first, 1,000 rows a page. Feed Scan only accepts whole-day windows, so the
   connector pages until it passes the exact start time and stops (at most 500 pages).
4. **Filters:** rows outside category `open_source`, rows from `SILENT_PUSH_OSINT_EXCLUDE_FEEDS`
   and unusable values are dropped. A value listed in several feeds becomes one observable that
   names every feed.
5. **Drops repeats** already in `seen_osint.txt`, so the overlap and values a feed re-adds with
   a fresh timestamp are never ingested twice.
6. **Builds STIX:** the observable with its highest score, feeds and vendors, authored by the
   earliest-listing vendor; for IPv4, the AS and Country.
7. **Sends and records** as for IOFA, then moves the window start forward. An empty window
   does not move it.

### Then

The connector sleeps until the next UTC slot (a multiple of `SILENT_PUSH_INTERVAL_HOURS`).

## What it creates in OpenCTI

### IOFA stream

| Silent Push data | OpenCTI |
|---|---|
| Export value (domain) | Domain-Name observable |
| Export value (IPv4) | IPv4-Addr observable |
| `sp_risk_score` | Observable score (`x_opencti_score`, clamped to 0-100) |
| Feed names, feed tags, first and last listed dates | Observable description |
| `asn`, `asname` (IPv4 only) | Autonomous System, `belongs-to` from the IP |
| `ip_location.country_code` (IPv4 only) | Country, `located-at` from the IP |
| Feeds named `Threat Actor - <name>` or `APT - <name>` | Intrusion Set `<name> (SilentPush)`, `related-to` from the observable |
| Feeds named `<name> C2` for Cobalt Strike, Sliver, Havoc, Adaptix, and the ScreenConnect RMM feed | Tool (no suffix), `related-to` from the observable |
| Feeds named `Botnet - <name>`, `Botnet API - <name>` or other `<name> C2` feeds (for example zTDS, Keitaro) | Malware family (no suffix), `related-to` from the observable |
| Each attributed entity | One Assessment Note, written once and reused |
| Each run | One `observable-feed` Report per source feed |

- The trailing "Domains" or "IPs" of a feed name is dropped, so both feeds of a pair map to one
  entity. New feeds that follow these name patterns are picked up without a code change. Names
  are kept as Silent Push writes them, apart from "Fin7" -> "FIN7" and "Cobaltstrike" ->
  "Cobalt Strike".
- Relationships start at the date the value was first listed in that feed. A value in both
  feeds of a pair gets one edge, from the earlier listing.
- Every other IOFA feed (bulletproof hosting, phishing, infostealers, and so on) gives
  observables with no entity; the feed names are still in the description.

### OSINT stream

| Feed Scan data | OpenCTI |
|---|---|
| `indicator` with `type` `domain` | Domain-Name observable |
| `indicator` with `type` `ip` | IPv4-Addr or IPv6-Addr observable |
| `indicator` with `type` `url` (http or https, up to 2,048 characters) | URL observable |
| `sp_risk_score`, highest across its feeds | Observable score |
| `feed`, `vendor`, `first_seen_on`, `last_seen_on`, tags | Observable description, such as `Listed in open-source feeds collected by Silent Push: CINS Army List IP (CINS)` |
| Earliest-listing `vendor` | Author of the observable (Organization, or Individual for a known person) |
| `asn`, `asname` (IPv4 only) | Autonomous System, `belongs-to` from the IP |
| `ip_location.country_code` (IPv4 only) | Country, `located-at` from the IP |
| Each run | One `observable-feed` Report per source feed |

OSINT values are never linked to Intrusion Sets, Malware or Tools: these feeds carry no
attribution.

### Reports

| Field | Value |
|---|---|
| Name | `Silent Push <IOFA or OSINT> \| <feed> \| <YYYY-MM-DD HH:MM> UTC`; `unattributed` for values with no named feed. Feed names are folded to ASCII. |
| Published | The start of the slot |
| Type | `observable-feed` |
| Contents | The feed's observables, each IP's AS and Country with their edges, and for attributed IOFA feeds the entity and the `related-to` edges. Notes and author identities are sent in the bundle but are not Report members. |
| Author | Organization "Silent Push" |
| Id | Derived from the name and the slot |

A value listed in several feeds is in each of their Reports. A stream that finds nothing new
creates no Report.

### Common fields

- Marking: `SILENT_PUSH_TLP` on everything.
- Confidence: `SILENT_PUSH_CONFIDENCE` (70) on Reports, entities, Notes and relationships.
- All ids are deterministic, so re-sending the same data updates the same objects.
- No Labels: feed names are not collection requirements.

### What is skipped

- Values Silent Push marks benign (`benign_info.known_benign`) or sinkholed
  (`sinkhole_info.known_sinkhole_ip`, `ns_reputation.is_sinkholed`, `ip_flags.is_sinkhole`).
- Values that are not a valid domain, IP address or http(s) URL, or whose type does not match
  what the source says.
- OSINT rows from excluded feeds or outside the `open_source` category.
- Listings in your organization's own feeds: only catalog feeds of category `iofa` are used
  for IOFA attribution.

Skipped benign, sinkholed and unusable values are recorded as handled and not looked at again.

## Errors and retries

| Situation | What happens |
|---|---|
| Silent Push returns 429 or 5xx, or the connection fails | Retried up to 3 times with growing waits, honoring `Retry-After` |
| Other 4xx, such as an invalid key or exhausted quota | That stream's run fails and its work item closes in error. Nothing is recorded as handled. |
| One stream fails | The other stream still runs in the same slot. |
| Export redirect is not HTTPS on the expected S3 host | The IOFA run fails; the link is never followed. |
| Export is truncated or has fewer than 1,000 lines | The IOFA run fails, so a broken file cannot become a baseline or hide additions. |
| Feed catalog has no IOFA, or no open-source, feeds | That stream fails rather than ingesting without attribution. |
| Every open-source feed is excluded | The OSINT run fails. |
| Feed Scan rows are not newest first, or a row has no date | The OSINT run fails, because stopping at the window start would no longer be safe. |
| Feed Scan runs past 500 pages | The OSINT run fails. |
| Feed Scan returns no rows for the window | A warning; the window start does not move, so the next run reads it again. |
| An IOFA enrichment batch comes back empty (after 3 tries) | That batch waits for the next run. After 3 empty batches in a row, the run stops early. |
| Enrichment answers, but no row matches any value sent | The IOFA run fails; this points to a change in the response format. |
| Enrichment answers some values but not others | The missing ones are ingested bare, with no score or feed context, so a value the API never answers cannot block every run. |
| One value is rejected when building STIX | That value is skipped with a warning; the run goes on. |
| Sending a bundle to OpenCTI fails | That stream's run fails. Values in that bundle are not recorded and are retried next run. |
| `SILENT_PUSH_API_KEY` missing, or the TLP marking not found | The connector refuses to start. |

## Settings

Each setting can be an environment variable or a key in `src/config.yml` (see
`config.yml.sample`). Environment variables win.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once (`CONNECTOR_SILENT_PUSH_ID` in the compose file's `.env`) |
| `CONNECTOR_NAME` | `Silent Push` | |
| `CONNECTOR_SCOPE` | `silent-push` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `SILENT_PUSH_API_KEY` | - | Required. Sent as `x-api-key` to Silent Push only, never to S3 |
| `SILENT_PUSH_TLP` | `TLP:AMBER` | Marking on everything; must exist on the platform |
| `SILENT_PUSH_CONFIDENCE` | `70` | Confidence on Reports, entities, Notes and relationships |
| `SILENT_PUSH_INTERVAL_HOURS` | `12` | Run spacing; runs land on UTC multiples of it, so use a divisor of 24 |
| `SILENT_PUSH_RUN_ON_STARTUP` | `true` | Also run at start instead of waiting for the next slot |
| `SILENT_PUSH_IOFA_ENABLED` | `true` | Run the IOFA stream |
| `SILENT_PUSH_OSINT_ENABLED` | `true` | Run the OSINT stream |
| `SILENT_PUSH_ENRICH_BATCH_BUDGET` | `60` | Most IOFA enrichment calls per run |
| `SILENT_PUSH_OSINT_INITIAL_LOOKBACK_HOURS` | `24` | How far back the first OSINT run reaches |
| `SILENT_PUSH_OSINT_EXCLUDE_FEEDS` | see below | Comma-separated open-source feed names to leave out; empty = take every feed |
| `SILENT_PUSH_STATE_DIR` | `/data` | Where the seen-value files live; must be persistent |

The default exclusions are the feeds usually ingested by their own connectors:
`UrlHaus,FeodoTracker,ThreatFox Official Recent Domains,ThreatFox Recent IPs,ThreatFox Recent URLs,OpenPhish,AlienVault Domain,AlienVault IP`.

## Deploying

1. In the Silent Push console, create an API key under Organization > API Keys.
2. In OpenCTI, create a user for the connector with the Connector role and copy its token.
   Generate a UUID for the connector. Make sure the chosen TLP marking exists.
3. Put `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_SILENT_PUSH_ID` and `SILENT_PUSH_API_KEY` in a
   `.env` file next to `docker-compose.yml`. Never commit it.
4. Run `docker compose up -d --build`. The compose file attaches the named volume
   `silent-push-state` at `/data`. Keep it: losing it forces a new IOFA baseline.
5. If OpenCTI runs in another compose project, join that project's network so `OPENCTI_URL`
   resolves.
6. Outbound HTTPS is needed to `api.silentpush.com`, `app.silentpush.com` and
   `silentpush-feeds.s3.amazonaws.com`. Allow a few hundred MB of memory during a run (the
   seen-value sets are held in memory while a stream runs).

To run without Docker: `cd src`, `pip install -r requirements.txt`, copy `config.yml.sample` to
`config.yml`, fill it in, set `state_dir` to a folder that survives restarts, and run
`python main.py`.

### State

| Where | Stream | Holds |
|---|---|---|
| `seen_iofa.txt` in `SILENT_PUSH_STATE_DIR` | IOFA | Every value handled, starting with the baseline of about two million values |
| `seen_osint.txt` in `SILENT_PUSH_STATE_DIR` | OSINT | Every value handled |
| Platform state `osint_last_run` | OSINT | When the last successful OSINT run started |

The value files are append-only, flushed after each bundle, and survive a partial line left by
a crash. The baseline is written atomically. To start a stream over on purpose, stop the
connector and delete that stream's state.

## Expected volume

- **API quota:** 15,000 requests a month, shared across the whole organization.
  - IOFA export downloads: 2 per run, 4 a day.
  - Feed catalog: one request per catalog page, once per run.
  - IOFA enrichment: at most `SILENT_PUSH_ENRICH_BATCH_BUDGET` per run, 60 x 2 = 120 a day at
    the defaults, about 3,600 a month. An empty answer is retried twice, so a bad run can use
    up to three times the budget.
  - OSINT Feed Scan: one request per 1,000-row page of the window.
- **IOFA ingestion per run:** at most 60 batches of 100 domains or 200 IPs. At the defaults
  that is at most 6,000 to 12,000 values per run (9,000 when both types are waiting). Additions beyond that are carried over;
  watch the `carried_over` count.
- **OSINT per run:** every new value in the window, from all non-excluded open-source feeds,
  sent in bundles of 1,000 objects.
- **First run:** IOFA ingests nothing (baseline); OSINT takes 24 hours.
- **Growth:** `seen_iofa.txt` grows by what each run handles; `seen_osint.txt` by the number
  of new OSINT values.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Silent Push.
   - *Expect:* active, with "last seen" recent.
2. **Two works per slot.** Open the connector's works.
   - *Expect:* `Silent Push IOFA <slot> UTC` and `Silent Push OSINT <slot> UTC` about every 12
     hours, each completed with "Run complete: {...}".
3. **Log.** Read the container log.
   - *Expect:* one "Silent Push run complete" line per stream per run, with `new`, `ingested`,
     `benign_or_sinkhole_skipped` and `unusable_skipped`. IOFA adds `no_enrichment_row`,
     `batches_deferred` and `carried_over`; OSINT adds `since`, `rows`, `values`,
     `excluded_feed_rows` and `unusable_rows`.
   - *Problems:* "Silent Push run failed", or a baseline or cursor warning on any run after the
     first.

### The data is right

4. **First run.** After the first IOFA run:
   - *Expect:* the warning "No state file: saved a baseline and ingested nothing" and no IOFA
     Report. This is normal once.
5. **Reports.** Search Reports for `Silent Push IOFA |` and `Silent Push OSINT |`.
   - *Expect:* one Report per feed per slot, type `observable-feed`, marked with your TLP,
     holding that feed's observables.
6. **An attributed IOFA value.** Open an observable from a `Threat Actor - ...` feed Report.
   - *Expect:* a `related-to` edge to `<name> (SilentPush)`, which carries an Assessment Note,
     and for an IP, `belongs-to` an AS and `located-at` a Country.
7. **An OSINT value.** Open an observable from an OSINT Report.
   - *Expect:* a description naming the feed and vendor, an author that is the feed's
     publisher (not Silent Push), and a score.
8. **No Indicators.** Check the connector's objects.
   - *Expect:* observables only; any Indicators come from the platform's own rules.

### Nothing is duplicated

9. **Same slot, one Report.** Restart the connector within a slot (with run on startup).
   - *Expect:* the same `... | <feed> | <slot> UTC` Reports, not copies.
10. **No repeats.** Pick a value from yesterday's OSINT Report.
    - *Expect:* it is not in today's Reports even if its feed re-listed it.
11. **Same value, one object.** Search a value that appears in two feeds.
    - *Expect:* one observable, listed in both feed Reports.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Exits at start with "marking definition not found" | `SILENT_PUSH_TLP` does not exist on the platform |
| Exits at start with "SILENT_PUSH_API_KEY is required" | The key is not set |
| Every run fails with HTTP 401 or 403 | Key invalid or rotated, or the subscription lacks IOFA Exports or Feed Scan |
| A run created no Report for a stream | Nothing new for that stream since the last run |
| Baseline or cursor warning on a later run | The state volume was lost or not mounted; IOFA additions in the gap are lost |
| IOFA `carried_over` keeps growing | The budget is too low for the additions; raise it if the quota allows |
| IOFA fails with "enrichment rows match none of the values sent" | Silent Push changed its enrichment response format |
| OSINT fails with "Feed Scan rows are not newest first" | Feed Scan's sorting changed |
| OSINT fails with "Field ... is not valid" | Silent Push changed Feed Scan's query fields |

## Known limitations

- IOFA and open-source feeds only. The organization's own feeds and the Bulk Data and Archive
  exports are not pulled.
- IOFA exports hold domains and IPv4 only: no URLs, CIDRs or IPv6.
- IOFA has no backlog: if `seen_iofa.txt` is lost, the next run saves a new baseline and
  anything added in between is never ingested.
- OSINT depends on Feed Scan, part of Silent Push's web application API rather than its
  documented public API. If it changes, the OSINT stream fails loudly and IOFA carries on.
- Feed Scan pages are slow (the code notes about 25 seconds a page), so an OSINT run takes
  minutes.
- IOFA attribution comes only from feed names; Silent Push has no field for it. A feed renamed
  outside the patterns above stops producing its entity, and its values arrive without one.
  Two names for one actor (for example a cluster and its suspected alias) become separate
  Intrusion Sets; merge them in OpenCTI if you treat them as one.
- IOFA additions can exceed the default enrichment budget, so ingestion lags behind the
  exports until the carry-over clears.
- AS and Country context is added for IPv4 only, not IPv6.
- Everything carries one TLP; there is no per-feed marking.

## Tests

```
pip install -r src/requirements.txt pytest
python -m pytest tests -q              # offline; no API key or OpenCTI needed
```

The tests cover:

- the client: following the export redirect without the key, refusing other redirects,
  truncated and tiny exports, never quoting the signed link, retrying transient errors only,
  catalog paging, both enrichment response shapes, empty-answer retries, the batch size
  caps, and Feed Scan paging (newest first, stopping at the cutoff, short pages, the page cap,
  out-of-order rows, rows without a date, error payloads);
- the IOFA stream: slots, batch planning, the first-run baseline, ingesting only additions,
  runs with nothing new, values that leave and return, failed sends and enrichment errors
  losing nothing, the budget and carry-over, values the API never answers, repeated empty
  answers, partly answered batches, rows that match nothing, an empty catalog, organization
  feeds never used, benign and unusable values, a week of runs with a moving clock, a crash
  leaving a partial line, and the OSINT cursor in platform state;
- the OSINT stream: the first-run lookback, later windows, the overlap, re-added values,
  failed sends and Feed Scan failures keeping the cursor, empty windows, long outages,
  separate Reports and work items per stream, observable fields, URLs, domains and IPv6, one
  observable for a value in two feeds, feed exclusions, other categories, the vendor query,
  benign and unusable values, one stream failing, a disabled stream, one catalog per run,
  and a week of runs with rotating lists;
- STIX building: feed-to-entity mapping, value checks, dates, score clamping, the benign and
  sinkhole test, AS and Country context, Intrusion Sets with Notes, Tools and Malware without
  a suffix, one entity per feed pair, deterministic output, Report names and contents, feed
  parts sharing one Report, and OSINT authorship (earliest publisher, Individuals, no author
  edges, Silent Push authoring its enrichment).
