# Indicator Export connector

Creates and maintains Indicators in OpenCTI from qualifying Observables, scores them, and
exports them to one destination with a label for every entity linked to the underlying
observable. It is the only connector in this repository that creates Indicators from
Observables.

- Source: the OpenCTI graph itself: Observables with a `related-to` Attack Pattern
  relationship, and the entities linked to them.
- Connector type: `EXTERNAL_IMPORT` (scheduled). Runs every hour by default
  (`CONNECTOR_DURATION_PERIOD=PT1H`).
- Output: Indicators with `based-on`, `indicates` and inherited relationships in OpenCTI, one
  Grouping per day, and an export: a CSV snapshot (`debug`) or STIX 2.1 bundles POSTed to one
  IP address.

## Expected utility

- **Coverage:** IP addresses, file hashes, domains and URLs that the graph ties to an attacker
  technique (an Attack Pattern), and only those.
- **Analyst use:**
  - one place where detection-ready Indicators are created, scored and retired;
  - a feed for a blocking or detection tool that carries context (actor, malware, technique)
    as labels;
  - a daily Grouping that shows what was created or exported each day.
- **Why scores move:** the score follows the graph. As adversary and victim links are added
  or removed, the score and the indicator type follow on the next cycle.
- **What it is not:** it does not import anything from outside. It does not judge whether an
  observable is malicious beyond the rules below, and it never deletes anything.

## Design philosophy

- **No technique, no Indicator.** An Observable becomes an Indicator only if it has a
  `related-to` Attack Pattern. Other links, however strong, do not qualify it. This keeps
  victims, infrastructure mentions and reference material out of detection content.
- **Only actionable types.** Only IPv4/IPv6 addresses, files (hash-only patterns), domains and
  URLs qualify by default. Other types match too much benign activity to act on.
  Network-Traffic and Persona can never qualify: they have no usable pattern.
- **Out-of-scope values are dropped before promotion.** Article URLs, vendor advisories,
  documentation-range IPs, cloud metadata names, placeholders and legitimate platforms are
  linked to techniques in extracted reporting, but must not become blocking Indicators. A
  deterministic scope filter removes them (see Scope filter).
- **Score from the Diamond Model.** Every Indicator already has infrastructure (the
  observable) and capability (the Attack Pattern), so the score depends on the other two
  vertices, adversary and victim, through direct links to the observable only.
- **One owner.** The connector only maintains Indicators authored by its own identity
  (`INDICATOR_AUTHOR_NAME`). An Indicator with the same pattern from another source is the
  same object in OpenCTI; it is left alone and counted as a collision.
- **Nothing is deleted.** Lapsed Indicators decay and are then revoked. Lapsed edges are
  revoked, and restored if they qualify again. Edges authored by anyone else are never
  touched.
- **Labels only on the way out.** Labels exist only on the exported copy. They are never
  written to OpenCTI, where labels are reserved for collection requirements.
- **Fail closed on markings.** Everything may leave except blocked markings. A marking with no
  definition counts as blocked. Markings on an Indicator only go up.
- **Safe first run.** Dry run is on unless explicitly turned off. A destination must be an IP
  address, never a hostname, and redirects are refused, so data cannot leave for somewhere
  else.
- **State on the platform.** Decay deadlines, stream confirmations and pending Grouping adds
  live in the connector's platform state, not on local disk, so they survive a rebuilt or
  moved container.

## What it does

On every cycle the connector:

1. **Promote.** Reads every `related-to` Attack Pattern relationship. Keeps observables of an
   allowed type, not excluded by type or label, and in scope. Builds a deterministic STIX
   pattern and creates an Indicator with `based-on` to the observable and `indicates` to each
   Attack Pattern. `valid_from` is the creation time.
2. **Inherit edges.** Mirrors the observable's direct links onto the Indicator: `indicates`
   for Malware, Threat-Actor-Group, Threat-Actor-Individual, Campaign, Infrastructure and Tool;
   `related-to` for Intrusion-Set. An inherited edge carries the Indicator's markings plus
   those of the source edge.
3. **Reconcile.** For Indicators it already owns: syncs the score, confidence, indicator types,
   markings (add only) and managed edges; repairs a lost `based-on` link. An Indicator whose
   observable no longer qualifies enters decay: `valid_until` is set `INDICATOR_DECAY_DAYS`
   ahead. If it qualifies again during decay, the earlier `valid_until` is restored. When the
   window ends, it is revoked.
4. **Export.** Builds the labels and sends the Indicators to `EXPORT_LOCATION`: a full CSV
   snapshot in `debug` mode, or only the changed Indicators as STIX bundles in stream mode.
5. **Group.** Adds the Indicators created or exported today to that day's Grouping.
6. Saves the state and closes the work item with the counts.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Indicator | Name `<type>: <value>` (at most 200 characters). Pattern from the observable (files: the best of SHA-256, SHA-1, MD5 only). Score and confidence from the Diamond rule. Type `anomalous-activity` at 50, `malicious-activity` at 75 or 100. `x_opencti_main_observable_type` set. Markings: the observable's, or TLP:AMBER+STRICT when it has none. Id from the pattern. |
| `based-on` | Indicator -> Observable |
| `indicates` | Indicator -> each qualifying Attack Pattern, and inherited targets (see above) |
| `related-to` | Indicator -> Intrusion-Set, inherited |
| Grouping | `Indicator Export YYYY-MM-DD`, one per US Eastern day, TLP:AMBER+STRICT, Indicators only |
| Identity | Organization `INDICATOR_AUTHOR_NAME` ("Indicator Export"), author of all of the above |

### Scoring

| Score | Linked to | `indicator_types` |
|---|---|---|
| 50 | Neither | `anomalous-activity` |
| 75 | An adversary or a victim | `malicious-activity` |
| 100 | An adversary and a victim | `malicious-activity` |

- **Adversary:** Malware, Intrusion Set, Threat Actor Group or Threat Actor Individual.
- **Victim:** an Organization that is not the author of the observable or of the relationship.
  The author is the source, not a victim.
- The value is written to both `x_opencti_score` and `confidence`. The score is compared
  against the platform's decay base score, so normal platform score decay is not pushed back;
  only a changed Diamond assessment is written.

### Scope filter

Applied to promotion candidates, first match wins:

1. Defanged values (`hxxp`, `[.]`, `(.)`, `[:]`) are refanged; the pattern uses the refanged
   value. The observable itself is not changed.
2. IP addresses, bare or as a URL host, must be globally routable.
3. URLs must use http, https, ftp or ftps.
4. Reserved names (`localhost`, `example.com/.net/.org`, and suffixes such as `.local`,
   `.test`, `.internal`, `.corp`) and values containing "placeholder" are dropped.
5. Excluded domains (news and research publishers, advisories and standards bodies, social
   sites, first-party service endpoints, cloud metadata names) drop the host and every
   subdomain.
6. Shared-hosting hosts (code, file and paste hosting, cloud storage) drop only the bare
   domain and the bare root URL. A URL with a path or query, and an attacker-named subdomain,
   are kept.

The built-in lists are in `src/scope.py`. `INDICATOR_EXCLUDED_DOMAINS` and
`INDICATOR_SHARED_HOSTING_DOMAINS` add to them and can never empty them.

## The export

### Choosing the location

| `EXPORT_LOCATION` | Behavior |
|---|---|
| `debug` | Writes a full CSV snapshot to `EXPORT_DATA_DIR` each cycle |
| An IPv4 or IPv6 address | POSTs STIX 2.1 bundles to that address |
| Anything else | The connector stops at startup. Hostnames are rejected. |

### debug (CSV)

- Files are `indicators_<UTC time>.csv`; the newest `EXPORT_CSV_RETENTION` are kept. Written
  to a temp file and renamed, so a reader never sees a partial file. File mode 0640.
- One row per Indicator, revoked ones included. Columns: `indicator_id`, `name`, `pattern`,
  `observable_type`, `observable_value`, `indicator_types`, `confidence`, `score`, `marking`,
  `status`, `valid_from`, `valid_until`, `revoked`, `labels`, `label_count`,
  `labels_dropped`, `exported_at`.
- `status` is `would_create`, `active`, `decaying` or `revoked`. `labels_dropped` counts what
  the label rules removed by reason (`marking`, `excluded_type`, `limit`, `unnamed`) without
  naming the entities.
- Cells a spreadsheet would run as a formula get a leading `'`, except `pattern`, which must
  stay exact.
- The CSV is written in dry run too; it is how a dry run is reviewed. A CSV cannot enforce
  markings, so treat the data folder as the most restricted data it holds, which can include
  TLP:RED.

### IP address (STIX stream)

- Target: `EXPORT_SCHEME://EXPORT_LOCATION:EXPORT_PORT/EXPORT_PATH`, content type
  `application/stix+json;version=2.1`, batches of `EXPORT_BATCH_SIZE`, Bearer token when
  `EXPORT_AUTH_TOKEN` is set.
- Only changed Indicators are sent. The change test is a fingerprint of what the destination
  sees, so a label change alone counts.
- `modified` is the send time, so a consumer accepts a label-only update.
- An Indicator counts as sent only after a 2xx answer; otherwise it is sent again next cycle.
  Batches confirmed before a failure are not resent.
- Redirects are refused. TLS certificates must list the IP; set `EXPORT_VERIFY_TLS` to a CA
  bundle path under the data folder if the CA is private.

### Labels

Labels look like `intrusion-set:APT29`. Relationships are read in both directions, one hop
from the observable. Observables, Indicators and containers never become labels.

| Rule | Default | Setting |
|---|---|---|
| Excluded entity types | System, Organization, Individual, Incident | `EXPORT_EXCLUDED_ENTITY_TYPES` |
| Blocked markings | Sensitive | `EXPORT_BLOCKED_MARKINGS` |
| Label limit per Indicator | 50 | `EXPORT_MAX_LABELS` |

- The type exclusions exist because observables link to Identities, so "all entities" would
  otherwise publish internal hostnames and victims.
- Blocked terms match anywhere in the marking definition, ignoring case, so `Sensitive` also
  blocks `Highly Sensitive`. A blank setting falls back to `Sensitive`. TLP:RED is not
  blocked by default.
- A label is dropped if the entity or the relationship carries a blocked marking. An entity
  reachable through one permitted path is kept.
- An Indicator with a blocked marking still exists in OpenCTI and joins the Grouping when
  created, but is never exported.
- Over the limit, these are kept first: Intrusion Sets, Threat Actors and Campaigns; then
  Malware; then Attack Patterns, Tools and Vulnerabilities; then Infrastructure; then the rest.
- Labels starting `CR-`, `REQ-` or `COLREQ-` on the Indicator or the observable pass through
  and do not count toward the limit.

### Daily Groupings

- Each US Eastern day has one Grouping, `Indicator Export YYYY-MM-DD`. The day changes at
  midnight `America/New_York`, following daylight saving time.
- An Indicator joins on the day it is created and on any day it is exported. In `debug` mode
  every snapshot exports every Indicator, so each day's Grouping holds the full set. In stream
  mode each day's Grouping holds that day's new and changed Indicators.
- A failed add is retried next cycle into its original day. Dry run creates no Grouping.

## Errors and retries

| Situation | What happens |
|---|---|
| Bad or missing setting (including a hostname in `EXPORT_LOCATION`) | The connector stops at startup with the reason. |
| TLP:AMBER+STRICT marking missing | The cycle fails rather than create unmarked Indicators. |
| No qualifying observables while owned Indicators exist | Reconciliation is skipped and an error is counted, so a broken query cannot put every Indicator into decay. |
| One observable fails during promotion | Counted in `errors`; the others continue; it is not decayed. |
| `INDICATOR_MAX_ERRORS` reached | The promotion pass stops and reconciliation is skipped for the cycle. |
| Label lookup fails for an Indicator | That Indicator is withheld from the export rather than sent with partial labels. |
| Export fails (file write, network, non-2xx) | Lifecycle work is kept; the cycle is flagged; unsent Indicators go again next cycle. |
| Grouping add fails | Retried next cycle into its original day; the cycle is flagged. |
| No marking matches `EXPORT_BLOCKED_MARKINGS` | A warning (usually a typo). |
| Any unexpected failure | The work item is still closed, in error, and the state is still saved. |

## Settings

Read from environment variables only.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` | - | Required |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Indicator Export`, `indicator` | |
| `CONNECTOR_DURATION_PERIOD` | `PT1H` | Time between cycles |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `INDICATOR_DRY_RUN` | `true` | Must be `false` to write to OpenCTI or stream |
| `INDICATOR_AUTHOR_NAME` | `Indicator Export` | Identity that marks Indicators as owned. Changing it after going live orphans the existing Indicators. |
| `INDICATOR_DECAY_DAYS` | `30` | Days from lapse to revocation |
| `INDICATOR_MAX_ERRORS` | `50` | Errors before a cycle stops its lifecycle pass |
| `INDICATOR_ALLOWED_OBSERVABLE_TYPES` | `IPv4-Addr,IPv6-Addr,StixFile,Domain-Name,Url` | Only these types qualify; blank = default |
| `INDICATOR_EXCLUDED_OBSERVABLE_TYPES` | empty | Added to Network-Traffic and Persona, always excluded |
| `INDICATOR_EXCLUDED_LABELS` | empty | Observables with these labels are not promoted |
| `INDICATOR_EXCLUDED_DOMAINS` | empty | Domains added to the built-in excluded list (host and subdomains) |
| `INDICATOR_SHARED_HOSTING_DOMAINS` | empty | Hosts added to the built-in shared-hosting list (exact host) |
| `EXPORT_LOCATION` | - | Required. `debug` or an IP address |
| `EXPORT_BLOCKED_MARKINGS` | `Sensitive` | Comma-separated terms; blank = default |
| `EXPORT_MAX_LABELS` | `50` | Labels per Indicator |
| `EXPORT_EXCLUDED_ENTITY_TYPES` | `System,Organization,Individual,Incident` | Entity types that never become labels |
| `EXPORT_DATA_DIR` | `/data` | CSV snapshots and an optional CA bundle |
| `EXPORT_CSV_RETENTION` | `5` | CSV snapshots kept |
| `EXPORT_SCHEME` | `https` | `http` or `https` |
| `EXPORT_PORT` | scheme default | 1-65535 |
| `EXPORT_PATH` | `/` | |
| `EXPORT_AUTH_TOKEN` | empty | Sent as a Bearer token if set |
| `EXPORT_VERIFY_TLS` | `true` | `true`, `false`, or a CA bundle path |
| `EXPORT_BATCH_SIZE` | `500` | Indicators per bundle |
| `EXPORT_TIMEOUT_SECONDS` | `30` | Request timeout |

## Deploying

1. Copy the block from `docker-compose.override.yml.sample` into your
   `docker-compose.override.yml` (never committed) with real values. Leave
   `INDICATOR_DRY_RUN=true` and `EXPORT_LOCATION=debug`.
2. `docker compose up -d --build`. The `./data` volume receives the CSV snapshots.
3. Run one cycle. Review the CSV and the counts in the work message (`promoted`,
   `collisions`, `out_of_scope`, `errors`, `Blocked by marking`).
4. Set `INDICATOR_DRY_RUN=false` to create Indicators.
5. Check the lifecycle (see Analyst checks), then point `EXPORT_LOCATION` at the destination.

Dry run writes nothing to OpenCTI, sends nothing, and leaves the connector state unchanged
apart from `last_run`. The CSV is still written.

## Expected volume

- **Per cycle:** one pass over every `related-to` Attack Pattern relationship and every
  Indicator the connector owns (all pages), plus one relationship lookup per qualifying
  observable. The work grows with the graph, not with a feed.
- **Indicators:** one per qualifying observable. How many depends on how much of the graph is
  linked to Attack Patterns.
- **Export:** `debug` writes every owned Indicator each cycle; stream mode sends only changes,
  in batches of 500.
- **State:** one short fingerprint per exported Indicator, plus decay entries and pending
  Grouping adds.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Indicator Export.
   - *Expect:* active, one work per cycle ("Indicator export @ ...").
2. **Work message.** Open the latest work.
   - *Expect:* the export summary ("Wrote N rows to ..." or "Streamed N of M to ..."),
     "Blocked by marking: N", "Grouped: N", then the counts: `promoted`, `synced`,
     `restored`, `decay_entered`, `revoked`, `collisions`, `revoked_but_qualifying`,
     `unpatternable`, `out_of_scope`, `inherited_edges`, `errors`.
   - *Problems:* `errors` above 0, "Export failed", "No qualifying observables but Indicators
     exist".

### The data is right

3. **Dry-run CSV.** With dry run on, open the newest CSV in `./data`.
   - *Expect:* `would_create` rows for observables with an Attack Pattern, sensible scores,
     labels like `malware:<name>`, no Organization labels, no rows for news sites or private
     IPs.
4. **Promotion.** After going live, pick an observable with a `related-to` Attack Pattern.
   - *Expect:* an Indicator authored "Indicator Export", `based-on` the observable,
     `indicates` the Attack Pattern, with the observable's markings.
5. **No technique, no Indicator.** Pick an observable linked to Malware but to no Attack
   Pattern.
   - *Expect:* no Indicator from this connector.
6. **Score.** Add a link from a promoted observable to an Intrusion Set, then wait one cycle.
   - *Expect:* score 75 (or 100 with a victim Organization too), type `malicious-activity`.
7. **Decay.** Remove the Attack Pattern link from a promoted observable, then wait one cycle.
   - *Expect:* the Indicator is `decaying` in the export and its `valid_until` is 30 days
     ahead. Restoring the link restores it on the next cycle.
8. **Label follows the graph.** Remove an entity link from a promoted observable.
   - *Expect:* its label is gone from the next export.
9. **Blocked marking.** Mark an Indicator with a "Sensitive" marking.
   - *Expect:* it is missing from the export and counted in "Blocked by marking".
10. **Stream.** In stream mode, check the destination's received bundles.
    - *Expect:* only changed Indicators each cycle; nothing resent when nothing changed.

### Nothing is duplicated

11. **Second cycle.** Run a second cycle with no graph changes.
    - *Expect:* `promoted=0`, Indicators `synced`, and no second Indicator for any observable.
12. **Same pattern elsewhere.** An Indicator with the same pattern from another source:
    - *Expect:* left alone and counted in `collisions`, not exported.
13. **Grouping.** Check today's `Indicator Export <date>` Grouping.
    - *Expect:* one Grouping for the day; each Indicator in it once.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start | A required variable missing, or `EXPORT_LOCATION` is not `debug` or an IP |
| Every cycle "No qualifying observables but Indicators exist" | The relationship query is failing or returning nothing |
| Large `collisions` count | Another source already holds Indicators with the same patterns |
| Large `out_of_scope` count | Extraction is linking reference URLs and vendor domains to Attack Patterns (expected to some degree) |
| "Export failed" every cycle | Destination unreachable, TLS not trusted, a redirect, or a non-2xx answer |
| Indicators stop being maintained | `INDICATOR_AUTHOR_NAME` changed after going live |

## Known limitations

- Revocation is final: a revoked Indicator that qualifies again stays revoked and is counted in
  `revoked_but_qualifying`.
- Markings only go up. A lowered observable marking is left for an analyst.
- When an exported Indicator is later marked with a blocked marking, exports stop, but nothing
  tells the destination to withdraw its copy.
- Any direct link to an Organization other than the author counts as a victim, including an
  owner, vendor or provider.
- Organization labels are excluded by default, so a score of 100 does not show which victim
  produced it.
- State is saved once per cycle. A crash mid-cycle restarts decay windows begun in that cycle
  and re-sends objects under the same STIX ids.
- The Indicator name uses the observable value as stored, so a defanged value appears
  defanged in the name while the pattern uses the refanged value.
- The scope lists are built into the code; a value that belongs on them is promoted until it
  is added.

## Tests

```
python -m pytest
```

The tests use fakes for OpenCTI and a real local HTTP server for the stream. They need the
`tzdata` package (in `requirements.txt`) on systems without a time zone database. They cover:

- settings: the export location, the stream URL (port, path, IPv6), dry run on by default,
  bad values and missing tokens stopping startup, and the blocked-marking rules;
- the cycle: the dry-run CSV, labels never written to OpenCTI, export of created, revoked and
  decaying Indicators, blocked and TLP:RED Indicators, removed links removing labels, partial
  label lookups withheld, export and unexpected failures, dry-run clients making no writes,
  paging, the default marking failing closed, and state saved to the platform even on failure;
- Groupings: the Eastern-time day, one add per day, retries into the original day, dry run,
  and failures not stopping the export;
- inherited edges: permitted types and verbs, source markings, revoked sources, and dry-run
  counts;
- labels: both directions, distinct types, excluded types, blocked markings, the limit and its
  order, collection-requirement labels, unnamed entities, and the adversary and victim rules;
- the lifecycle: promotion, no Attack Pattern no Indicator, Diamond scoring up and down,
  platform score drift, markings, excluded types and labels, sync, edges added, revoked and
  restored, others' edges untouched, collisions, a lost `based-on` link, decay, restore,
  revocation, deleted observables, the empty-query guard, error limits, dry run, restarts,
  the type allow-list, `valid_from` at creation, and decayed scores not pushed back;
- the scope filter: non-global IPs, reference and shared values, attacker values kept,
  refanging, files passing through, additive lists, and the refanged pattern;
- the sinks: CSV columns, quoting, formula neutralizing, retention, failed writes; the stream
  bundle, auth token, change detection (labels, score, revocation), retries, unreachable
  destinations, redirects and dry run.
