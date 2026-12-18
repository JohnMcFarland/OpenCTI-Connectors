# Splunk connector

Runs SPL searches that you define against a self-hosted Splunk deployment and imports what
Splunk saw into OpenCTI. Each group of result rows becomes one Incident Response case, with
an Incident, the observables, the assets they were seen on and Sightings.

- Source: your own Splunk, through its REST management API (port 8089 by default). Every
  search is defined by the operator in `searches.yml`; nothing about an index, app or
  Enterprise Security is hard-coded.
- Connector type: `EXTERNAL_IMPORT`. Runs every 15 minutes by default
  (`CONNECTOR_DURATION_PERIOD=PT15M`).
- Output: Incident Response containers (`case-incident`) holding an Incident, observables,
  Systems, Sightings, relationships and a provenance Note.
- Direction: Splunk to OpenCTI only. Pushing OpenCTI intelligence into Splunk is out of scope.

## Expected utility

- **Coverage:** whatever your searches return: Enterprise Security notables, alerts, proxy or
  firewall blocks, authentication anomalies, or any `stats` summary with an asset and an
  observable column.
- **Analyst use:** brings internal detections next to external intelligence, so that:
  - an IP, domain, URL, hash or account seen in your environment shows Sightings on the asset
    that saw it, with counts and first / last seen times;
  - an Incident carries the MITRE techniques Splunk tagged, linked to the existing Attack
    Patterns;
  - pivots work both ways: from a threat report to "have we seen this?", and from a case to
    the intelligence on its observables.
- **What it is not:** not a SIEM replacement and not a log store. It imports only the columns a
  search maps, never raw events. It creates no Indicators: the data is "what we saw", not
  detection content.

## Design philosophy

- **Internal observation, internal container.** Splunk is an internal source, so each case is
  an Incident Response container, and Sightings are created only inside it. Reports are kept
  for external reporting.
- **The operator defines the sources.** Any SPL query or saved search can be a source, each
  with its own field map. New sources need no code change, only a `searches.yml` entry, and a
  bad entry fails the container at start instead of failing a run.
- **Sightings follow the rows.** An observable is sighted only on the assets named in the rows
  that carry it, with that pairing's own count and times. A group's assets are never crossed
  with its observables, because that would record sightings that never happened. Rows that
  name no asset are sighted on a `Splunk` sensor System.
- **Data-model rules in code.** No Indicators and no Labels (labels are kept for collection
  requirements). A Network-Traffic object carries one port only. Every observable is
  `related-to` at least one named Identity (the System it was seen on). Only
  `incident uses attack-pattern` is emitted as a specific verb; every other edge
  (observable to System, Network-Traffic to Incident, System to owning Organization) is
  `related-to` with a description, because the repository's relationship list has no verb for
  those pairs. Any other verb is refused as a coding error.
- **Attack Patterns are looked up, never created.** MITRE ids are linked only to Attack Patterns
  already in OpenCTI. Unknown ids are listed in the case description. A lookup error fails the
  search so the link is retried, rather than recorded as "not found".
- **Fail closed on marking.** The default marking is TLP:AMBER+STRICT. If it cannot be resolved,
  the connector refuses to start: unmarked internal telemetry is worse than none.
- **Nothing is silently dropped.** A window whose job hits `max_results` or the job timeout is
  split in half and re-run until every part fits. A job Splunk stopped early or reports as
  incomplete counts as failed, so its window is retried.
- **Deterministic ids.** Case, Incident and Note ids come from the case title and its first
  event time, so re-sent cases update in place rather than duplicate. Titles are built so two
  groups can never share one, and values that change as a case grows (`{count}`,
  `{last_seen}`) are refused in titles.
- **One bundle per case.** Each case is sent as its own bundle, so every reference resolves
  together and a failed send loses only that case.
- **Progress is learned.** The connector remembers the window size that worked, so a backlog
  drains over several runs instead of retrying the same oversized window forever.

## What it does

### Startup

1. Loads settings (environment over `config.yml`) and validates `searches.yml`.
2. Checks Splunk (URL, credentials, TLS) and fails fast if it cannot connect.
3. Resolves the marking (fail-closed), then schedules a run every
   `CONNECTOR_DURATION_PERIOD`.

### Each run, for each enabled search

1. Works out the window:
   - **Cursor mode (default):** `[last cursor, now - SPLUNK_INGEST_LAG_SECONDS)`. The first run
     starts at `SPLUNK_INITIAL_LOOKBACK`. Windows never overlap, and the cursor only moves
     forward.
   - **Rolling mode (`lookback: -7d`):** the same relative window every run, for data that
     changes after it is indexed (for example notables dispositioned days later). Requires
     `group_by`.
2. Runs the search as Splunk jobs, fetching only the columns the entry references. In
   `time_mode: index` (default) the window is on `_indextime`, so late-indexed events are not
   missed, with `_time` bounded to the window plus or minus `SPLUNK_INDEX_TIME_SKEW_SECONDS`.
   `time_mode: event` windows on `_time`.
3. Splits any part that is truncated or times out, up to 32 jobs and 3 timeouts per search per
   run. A cursor search that runs out of budget imports the complete, oldest part and resumes
   there next run.
4. Groups rows into cases by `group_by` (no `group_by` = one case per row) and renders the
   title and description templates from the group's earliest row.
5. Validates every mapped value for its type. Invalid values are rejected and counted;
   placeholders such as `-` or `unknown` are skipped.
6. Builds and sends one bundle per case. In rolling mode, unchanged cases are not re-sent, and
   each group keeps the title, start time and highest severity it was first sent with.
7. Saves the search's cursor and learned window size in the connector state in OpenCTI.

A failing search keeps its cursor and is retried next run; the other searches still run.

## What it creates in OpenCTI

For each case:

| Object | Notes |
|---|---|
| Incident Response (`case-incident`) | The container. Name = the case title. Severity = the highest across the rows (from `severity_field`). Description = the case description plus import details: row count, time span, rejected values, unknown MITRE ids, anything dropped by the object cap. |
| Incident | Name and description from the templates; `incident_type` from the entry (default `alert`); `first_seen` / `last_seen` = earliest and latest row; source `Splunk: <search name>`. |
| Observables | From the `observables` field map: IPv4 / IPv6 address, domain, URL, email address, user account, MAC address, file (MD5, SHA-1 or SHA-256 by length), or a single-port Network-Traffic. |
| Systems | One per value in `system_fields` (the asset), plus the `Splunk` sensor System. Each is `related-to` the owning Organization (`SPLUNK_ORGANIZATION_NAME`). |
| Sightings | Each observable on each System it was actually seen on, with that pairing's count, first seen and last seen. |
| Relationships | Observable `related-to` System; Network-Traffic `related-to` Incident; Incident `uses` Attack Pattern (existing ones only). |
| Note | Provenance: search name, app, time mode, group and the SPL. Its content is stable, so it does not change as the case grows; editing a search's SPL adds a second Note. |

Common to every object: author Organization `SPLUNK_AUTHOR_NAME` ("Splunk"), marking
`SPLUNK_TLP` (TLP:AMBER+STRICT), confidence `SPLUNK_CONFIDENCE` (75). Times are Splunk event
times, never import times. Relationships carry start and stop times from the rows they
describe (a single instant gets a one-second span, as STIX requires). The System to
Organization edge has no dates, so it stays one relationship per asset.

A case is capped at `SPLUNK_MAX_OBJECTS_PER_CASE` objects. Past the cap, the least-seen
observables and Sightings, then leftover Systems and technique links, are dropped and listed
in the case description.

## Defining searches

All sources live in `searches.yml`, mounted into the container. Start from
`searches.yml.sample`, which documents every key. A minimal entry:

```yaml
searches:
  - name: Proxy blocks
    spl: index=proxy action=blocked | table _time src_ip dest url user
    group_by: src_ip
    system_fields: src_ip
    observables:
      url: url
      user: user-account
```

| Key | Meaning |
|---|---|
| `name` | Required and unique. Also the state key: renaming a search starts a new cursor. |
| `spl` or `saved_search` | Exactly one. A query that does not start with a command gets `search` in front. |
| `app` | Splunk app namespace for the job (default `search`). |
| `enabled` | Default `true`. A disabled search keeps its state. |
| `time_mode` | `index` (default) or `event`. |
| `lookback` | `-<n><unit>` (unit `s`, `m`, `h`, `d` or `w`), for example `-7d`: rolling mode. Requires `group_by`. |
| `time_field` | Column holding the event time (default `_time`). |
| `group_by` | Columns whose values define one case. |
| `title`, `description` | Templates. `{column}` = that column's value; built-ins `{search_name}`, `{group}`, `{count}`, `{first_seen}`, `{last_seen}`. ` ({group})` is appended to a title that would not tell groups apart. |
| `incident_type` | Default `alert`. |
| `severity_field`, `severity_map` | Column mapped to low / medium / high / critical; the map adds or overrides values. |
| `system_fields` | Columns naming the asset. |
| `observables` | Column to kind: `ip`, `ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `email-addr`, `user-account`, `mac-addr`, `file-hash`, `port`. |
| `attack_pattern_fields` | Columns containing MITRE ids such as `T1059.001`. |
| `max_results` | Rows per Splunk job (default 10000). Bigger windows are split automatically. |

Tips:

- Only the referenced columns are fetched, so a search that forgets `table` does not ship
  `_raw`. Ending the SPL with `table` is still faster.
- Without `group_by`, every row is its own case. That suits notables and alerts; for raw event
  searches, group or `stats` first.
- OpenCTI ignores letter case when it compares names, so two groups whose keys differ only in
  case land in the same case.

## Errors and retries

| Situation | What happens |
|---|---|
| Bad `searches.yml` or settings | The container fails at start with the reason. |
| Splunk unreachable or credentials wrong at start | The connector fails fast at start. |
| Marking cannot be resolved | The connector refuses to start. |
| A search fails during a run | Its cursor is kept and the window is retried next run; other searches still run; the work is marked in error. |
| Job hits `max_results` or the job timeout | The window is split in half and re-run until every part fits (32 jobs and 3 timeouts per search per run). |
| Budget runs out (cursor mode) | The complete oldest part is imported; the next run resumes there. The learned window size makes the next run smaller. |
| Budget runs out (rolling mode), or the first part never fits | The search fails, keeps its cursor and shows as an error. |
| Job reports incomplete or partial results | Counts as failed, so the window is retried. |
| HTTP 429 / 502 / 503 / 504 on a GET | Retried 3 times with backoff. A job-creating POST is never retried, so no duplicate jobs. |
| Attack Pattern lookup errors | The search fails and retries, so the link is not lost. Misses are re-checked every run. |
| Rolling search tracks more than 5,000 groups | A warning is logged; state keeps growing. |

## Settings

Environment variables override `config.yml` (see `config.yml.sample`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Splunk` | |
| `CONNECTOR_SCOPE` | `incident` | |
| `CONNECTOR_DURATION_PERIOD` | `PT15M` | Time between runs (ISO 8601 duration) |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `SPLUNK_BASE_URL` | required | Management API, for example `https://splunk.example.org:8089` |
| `SPLUNK_TOKEN` | empty | Splunk authentication token (preferred) |
| `SPLUNK_USERNAME`, `SPLUNK_PASSWORD` | empty | Basic auth, when no token is set |
| `SPLUNK_VERIFY_SSL` | `true` | |
| `SPLUNK_CA_BUNDLE` | empty | Path to a CA PEM file; overrides `SPLUNK_VERIFY_SSL` |
| `SPLUNK_OWNER` | `nobody` | `servicesNS` owner the jobs run as |
| `SPLUNK_RESULTS_API` | `v2` | `v1` for Splunk older than 9.0.1 |
| `SPLUNK_REQUEST_TIMEOUT` | `60` | Seconds per HTTP request to Splunk |
| `SPLUNK_JOB_TIMEOUT` | `900` | Seconds one search job may run |
| `SPLUNK_PAGE_SIZE` | `10000` | Result rows per request (1 to 50,000) |
| `SPLUNK_SEARCHES_FILE` | `searches.yml` | |
| `SPLUNK_INITIAL_LOOKBACK` | `-24h` | First-run window, `-<n><unit>` (unit `s`, `m`, `h`, `d` or `w`) |
| `SPLUNK_INGEST_LAG_SECONDS` | `300` | Newest data left for the next run |
| `SPLUNK_INDEX_TIME_SKEW_SECONDS` | `86400` | `_time` slack around the window in index mode |
| `SPLUNK_MAX_OBJECTS_PER_CASE` | `2000` | Object cap per case (at least 50) |
| `SPLUNK_ORGANIZATION_NAME` | required | Organization that owns the monitored assets |
| `SPLUNK_AUTHOR_NAME` | `Splunk` | Author Organization |
| `SPLUNK_SENSOR_SYSTEM_NAME` | `Splunk` | Sighting target for rows with no asset |
| `SPLUNK_TLP` | `TLP:AMBER+STRICT` | |
| `SPLUNK_CONFIDENCE` | `75` | 0 to 100 |

## Deploying

1. Splunk side:
   - the management port (8089 by default) reachable from the connector container;
   - a service account whose role can search the indexes used, and an authentication token
     for it (basic auth also works);
   - for a privately signed certificate, mount your CA PEM and set `SPLUNK_CA_BUNDLE`. Avoid
     `SPLUNK_VERIFY_SSL=false` outside testing;
   - for Splunk older than 9.0.1, set `SPLUNK_RESULTS_API=v1`.
2. Copy `searches.yml.sample` to `searches.yml` and write your searches. It is mounted
   read-only at `/opt/connector/searches.yml`. `searches.yml` and `config.yml` are git-ignored.
3. Supply `OPENCTI_TOKEN`, `SPLUNK_CONNECTOR_ID`, `SPLUNK_BASE_URL`, `SPLUNK_TOKEN` and
   `SPLUNK_ORGANIZATION_NAME` through the environment (the compose file reads them as
   variables), then run `docker compose up -d --build`.
4. Start with one search and a short `SPLUNK_INITIAL_LOOKBACK`, check the cases (see Analyst
   checks), then add the rest.

## Expected volume

Volume depends entirely on your searches. The code bounds it:

- **Per search per run:** at most 32 Splunk jobs of up to `max_results` rows (10,000 by
  default) each, and at most 3 job timeouts.
- **Per case:** at most `SPLUNK_MAX_OBJECTS_PER_CASE` objects (2,000 by default).
- **Rolling state:** groups still returned are always kept; at most 5,000 no longer returned
  are kept per search. State grows by roughly 150 to 350 KB per 1,000 groups.
- **Load on Splunk:** one job per window part, results paged `SPLUNK_PAGE_SIZE` rows at a time,
  projected to the referenced columns. Searches run one after another.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Splunk.
   - *Expect:* active, with "last seen" within 15 minutes.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one work per run, "Splunk run complete", not in error.
   - "failed: <search names>" names the searches whose window will be retried.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Connected to Splunk" with the version and search names at start; per search
     "Search complete" with jobs, rows, cases and sent counts.
   - *Problems:* "Search failed; cursor not advanced", "only partly imported", "case
     truncated".

### The data is right

4. **Cases arrive.** Run one search in Splunk over a recent window and note a group. Find its
   case under Cases > Incident Responses.
   - *Expect:* one case with the expected title, containing the Incident, the observables, the
     assets and a provenance Note with the SPL.
5. **Sightings are right.** Open an observable in the case.
   - *Expect:* Sightings only on the assets that appear with it in the Splunk rows, with
     matching counts and first / last seen times.
6. **Techniques.** For a search with `attack_pattern_fields`, open the Incident.
   - *Expect:* `uses` links to the existing Attack Patterns; unknown ids listed in the case
     description.
7. **Marking.** Check any imported object.
   - *Expect:* TLP:AMBER+STRICT (or your `SPLUNK_TLP`), author "Splunk".
8. **Rejected values.** Read the case description.
   - *Expect:* "Values rejected as invalid" lists any column whose values did not fit its
     type. Many rejections mean the field map is wrong.

### Nothing is duplicated

9. **Cursor mode.** Let two runs pass.
   - *Expect:* no new case for groups already imported in an earlier window. A group whose
     rows span two windows becomes two cases; that is by design.
10. **Rolling mode.** Let several runs pass over the same window.
    - *Expect:* each group stays one case; unchanged cases are not re-sent; a changed group
      (new rows, higher severity) updates the same case.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start | Bad `searches.yml`, missing required setting, Splunk unreachable, or marking not found |
| One search fails every run | SPL error, missing index permission, or a window that cannot fit (`inputlookup` and other SPL that ignores time bounds) |
| A timeout then a success, alternating | The normal window outruns `SPLUNK_JOB_TIMEOUT`; raise it |
| Thousands of cases from one search | No `group_by` on a raw event search |
| Observables missing from a big case | The object cap was hit (see the case description) |
| No technique links | The MITRE Attack Patterns are not loaded in OpenCTI yet; they are picked up on a later run |

## Known limitations

- Cursor-mode windows never overlap, so a group whose rows span two runs becomes two cases.
- In index mode, events whose `_time` is further from their index time than
  `SPLUNK_INDEX_TIME_SKEW_SECONDS` are missed. Split windows still scan at least twice the skew
  of `_time`, so on a busy index a smaller skew may be needed.
- `lookback` and `SPLUNK_INITIAL_LOOKBACK` accept only `-<n><unit>`; snapping such as `@d` is
  not supported.
- Searches run one after another, so a slow backlog in one delays the ones after it.
- A rolling window never shrinks. It tries a larger part size only every 16 clean runs; a try
  that is too large fails that one run (nothing is lost).
- Rolling mode re-sends Sightings and relationships with growing end times. Merging them into
  the existing objects relies on OpenCTI's relationship deduplication; this is not verified
  against a live platform.
- Not verified against a live platform: the pycti filter keys `x_mitre_id` (Attack Pattern
  lookup) and `definition` (marking lookup), and that `case-incident` accepts `severity` on
  import.
- Splunk REST behavior is covered by mocked tests only: `index_earliest` / `index_latest`,
  `max_count`, the `f` field projection on the v2 results endpoint, `resultCount` for
  non-transforming searches, and the job fields used to detect partial results.
- Two groups whose keys differ only in letter case land in one case.

## Tests

```
python -m pytest tests
```

Run from this folder. The builder and connector tests need `pycti` installed. The tests cover:

- **Cases:** grouping, counts and templates; titles that do not depend on row order and always
  tell groups apart; placeholders and invalid values; Sightings that follow the rows, not the
  whole group; the sensor fallback for rows with no asset; multivalue columns; rolling pins
  that survive empty runs, failed sends and long outages, and expire a window after a group
  disappears; the rolling cap; severity that never drops; case-insensitive assets.
- **Configuration and lookups:** defaults, `config.yml` filling gaps with the environment
  winning, empty or blank YAML keys, the CA bundle, invalid settings; Attack Pattern hits
  cached, misses retried, API errors propagated.
- **Connector runs:** the cursor advancing and never moving backwards; failures isolated per
  search; rolling re-sends only of changed cases; window splitting on truncation and timeout;
  the job and timeout budgets; partial progress kept; the learned window size shrinking,
  growing back and settling; recovery after Splunk hangs or log storms; state handed over
  after each search.
- **End to end:** the job sent to Splunk, every object field, the pycti bundle splitter keeping
  every object, and a lookup outage failing the search instead of losing a link.
- **Observables:** every kind validated and normalized.
- **Search file:** the sample file parses; defaults; invalid files fail at load; `search`
  prefixing; saved-search quoting; quoted booleans; list fields; the severity map; referenced
  columns, including columns named like built-ins; relative times.
- **Splunk client:** index and event time bounds, paging and projection, truncation detected
  without download, failed / partial / dead jobs, benign messages, the job timeout, HTTP errors,
  auth modes, POSTs never retried, GET retries on throttling and gateway errors, HTTP 204 on a
  status poll.
- **STIX builder:** bundle shape, every observable kind and hash algorithm, a stable Note,
  severity, the sensor System, deterministic ids, the object cap (most-seen kept, Systems and
  technique links counted, assets not crowding out observables), fail-closed marking, and
  refusal of verbs off the allow-list.
