# URLhaus connector

Imports active malware distribution URLs and malware payload hashes from
[URLhaus](https://urlhaus.abuse.ch/), the abuse.ch database of malware URLs, into OpenCTI. It
imports them as STIX 2.1 observables linked to malware families, abused tools and abuse.ch,
and collects each day's objects in a dated Report.

- Source: the URLhaus API v1, `/urls/recent/` and `/payloads/recent/` (needs a free abuse.ch
  Auth-Key).
- Connector type: `EXTERNAL_IMPORT`. Runs every 24 hours by default.
- Output: URL, domain, IP and file observables; Malware, Tool and Software; relationships;
  one Report per day.

## Expected utility

- **Coverage:**
  - URLs that are online and serving malware at the time of the run, with their host
    (domain or IP);
  - recently seen malware payloads (SHA-256 and MD5, size, file type), with the malware
    family abuse.ch assigned.
- **Analyst use:**
  - check a URL, domain, IP or hash from an investigation against current distribution
    infrastructure;
  - pivot from a URL or payload to the malware family it delivers;
  - see which legitimate tools (for example ConnectWise or GitHub) are being abused for
    delivery.
- **Detection:** OpenCTI can turn the imported observables into Indicators through its own
  rules. The connector creates none, so scores, decay and indicator lifecycle are managed in
  one place.
- **What it is not:** no attribution, no finished analysis and no ATT&CK mapping. URLhaus
  data is community-submitted.

## Design philosophy

- **Observables, not Indicators.** Every observable is created with `createIndicator=False`.
  Pattern-based Indicators are left to the platform, so detection content is not duplicated
  by every feed.
- **Only live URLs.** Only URLs with status `online` are imported. An offline URL is no
  longer serving malware and adds noise.
- **All payloads.** Payload hashes are imported whatever the URL status, because a hash stays
  useful for detection and retrospective search after its URL goes offline.
- **One Report per day.** Each run's objects go into `URLHaus Feed <dash> YYYY-MM-DD` (the
  separator is an em dash), typed `observable-feed`. A second run on the same day reuses that
  Report. Automated feed data stays separable from analyst-written reporting.
- **Tags are filtered before they become entities.** URLhaus tags mix family names with file
  types, CPU architectures, encodings and delivery words. Those generic tags are dropped.
  Known legitimate-but-abused tools become Tool objects, the Cowrie honeypot becomes a
  Software observable, and anything else becomes a Malware family.
- **One spelling per malware family.** Payload signatures are assigned by abuse.ch and keep
  their spelling (`AgentTesla`). A URL tag that names the same family, compared ignoring
  case, spaces, underscores and hyphens, takes the signature's spelling. Tags with no
  matching signature keep their title-cased name (`Mozi`), as before, so existing family
  names stay stable.
- **abuse.ch is the author.** Every object is authored by the "abuse.ch" Organization, the
  same identity other abuse.ch feeds can share. Each observable is also linked `related-to`
  that Organization.
- **Objects are linked to the Report one by one.** This avoids one huge bundle for a large
  day.

## What it does

At start, the connector resolves TLP:CLEAR, finds or creates the "abuse.ch" Organization, and
logs its tag routing. Unless `URLHAUS_RUN_ON_STARTUP` is `true`, it then sleeps one interval
before the first run.

On every run it:

1. Opens a work item named after the day's Report.
2. Calls `/urls/recent/` (keeps only `online` URLs) and `/payloads/recent/`, and records
   the spelling of each payload signature.
3. Finds or creates the day's Report.
4. For each URL entry:
   - creates the URL observable (score 85) and links it `related-to` abuse.ch;
   - creates the host observable (IPv4, IPv6 or domain, by value), linked to the URL and to
     abuse.ch;
   - routes each tag: dropped (generic), Tool, Software or Malware, each linked `related-to`
     from the URL and the host.
5. For each payload entry:
   - creates a file observable with SHA-256, MD5 and size (score 85), linked to abuse.ch;
   - links it `related-to` the Malware named by the payload `signature`;
   - links it to any URL from this run that served it (`urls_from_same_payload`).
6. Adds every object and relationship to the day's Report, one call each.
7. Closes the work item ("N objects, M link failures"), then sleeps `URLHAUS_INTERVAL_HOURS`.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| URL | Value from URLhaus. Score 85. Description "Active malware distribution URL ... Threat category: <threat>. Status at ingestion: online." |
| Domain-Name / IPv4-Addr / IPv6-Addr | The URL's host. Score 85. |
| File | SHA-256 (always), MD5 and size when given. Score 85. Description with the file type and malware signature. |
| Malware | Family name from a payload signature (as given) or a URL tag. A tag takes the spelling of a signature for the same family when one has been seen since start; otherwise it is title-cased. `is_family: true`, confidence 75. Reused when one of the same name exists. |
| Tool | ConnectWise, "Remote Monitoring and Management (RMM)", GitHub, wget (from the tags `connectwise`, `rmm`, `github`, `ua_wget`). Confidence 75. |
| Software | Cowrie (from the tag `cowrie`), score 0. |
| Identity | Organization "abuse.ch", author of everything |
| Relationships | All `related-to`, confidence 75, `start_time` from the entry's added or first-seen date: URL -> abuse.ch, URL -> host, host -> abuse.ch, URL and host -> Malware/Tool/Software, File -> abuse.ch, File -> Malware, File -> URL |
| Report | `URLHaus Feed <em dash> YYYY-MM-DD`, published at 00:00 UTC that day, type `observable-feed`, author abuse.ch, TLP:CLEAR, confidence 75 |

Every object carries TLP:CLEAR. Not created: Indicators, Infrastructure, Attack Patterns,
Sightings.

Dropped tags: file types (exe, dll, zip, elf, ...), CPU architectures (arm, mips, x86, ...),
encodings (base64, encrypted, ...), delivery words (opendir, phishing, payload, ...), the
generic words `Rat` and `Honeypot`, and tags starting with `Pw ` or `Dropped By `.

## Errors and retries

| Situation | What happens |
|---|---|
| Network error, timeout, HTTP 429 or 5xx | Retried 3 times (2, 4 and 8 seconds), then the run fails. |
| HTTP 4xx other than 429 (for example a bad Auth-Key) | Fails at once; the work item is marked in error. |
| `query_status` not `ok` | The work item is marked in error; the next run is one interval later. |
| One URL or payload entry fails | Logged and skipped; the rest of the run continues. |
| An entity or relationship cannot be created | Logged as a warning; the entry continues without it. |
| An object cannot be added to the Report | Counted as a link failure in the work message. |
| TLP:CLEAR not found at startup | The connector refuses to start. |

## Settings

There is no `config.yml` in the image; all settings come from the environment.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_TYPE`, `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | - | Standard connector identity (`EXTERNAL_IMPORT`) |
| `URLHAUS_API_KEY` | - | abuse.ch Auth-Key (free at auth.abuse.ch), sent as the `Auth-Key` header |
| `URLHAUS_INTERVAL_HOURS` | `24` | Hours between runs |
| `URLHAUS_RUN_ON_STARTUP` | `false` | `true` runs at once on start; otherwise the first run is one interval after start |

Score (85) and confidence (75) are constants in `connector.py`, not settings.

## Deploying

1. Get an Auth-Key at https://auth.abuse.ch/.
2. Build and start with the folder's `docker-compose.yml` template. It holds no credentials;
   put the token, the connector id, the platform URL and the Auth-Key in an uncommitted
   `docker-compose.override.yml`.
3. For a first test, set `URLHAUS_RUN_ON_STARTUP=true` so the run happens at once, then check
   the results (see Analyst checks).

## Expected volume

- **Per run:** everything in the two "recent" lists (their size is set by URLhaus), minus
  offline URLs. Each URL entry yields at least two observables and three relationships, plus
  tag entities; each payload yields one file and one to several relationships.
- **API calls to OpenCTI:** one create call per object and relationship, and one more per
  object to add it to the Report. A large day means many thousands of calls.
- **Growth:** Malware and Tool objects are reused by name, so they grow slowly. Observables
  merge with the same values from other feeds.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > the connector name.
   - *Expect:* active.
2. **Runs complete.** Open the works.
   - *Expect:* one work per interval, named like the day's Report, ending "URLHaus ingestion
     complete: N objects, M link failures." A few link failures are tolerable; many mean
     OpenCTI is rejecting objects.
3. **Log.** Read the container log.
   - *Expect:* "Fetched URLHaus data" with the online URL and payload counts, then "URL entry
     processing complete" and "Payload entry processing complete".

### The data is right

4. **Today's Report.** Search Reports for `URLHaus Feed`.
   - *Expect:* one Report for the day of the run, type `observable-feed`, author abuse.ch,
     TLP:CLEAR, holding URLs, hosts, files, Malware and relationships.
5. **Spot-check a URL.** Pick an online URL on urlhaus.abuse.ch from the last day and search
   it in OpenCTI.
   - *Expect:* the URL observable, score 85, linked to its host and to the malware families
     of its tags.
6. **Spot-check a payload.** Pick a recent payload on URLhaus and search its SHA-256.
   - *Expect:* a file observable with SHA-256 and MD5, linked to the Malware of its
     signature.
7. **Tag routing.** Find a URL tagged `connectwise` or `github`.
   - *Expect:* a link to the Tool, not to a Malware of that name. A URL tagged only `exe` or
     `elf` has no tag entity.
8. **No Indicators from the connector.**
   - *Expect:* any Indicators for these observables come from the platform's own rules.

### Nothing is duplicated

9. **Same day, one Report.** After two runs on the same UTC day:
   - *Expect:* still one `URLHaus Feed` Report for that date, holding both runs' objects.
10. **Same value, one object.** Search a URL or IP that another feed also reports.
    - *Expect:* one observable, not two.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Works fail at once with an HTTP 401/403 | Missing or revoked Auth-Key |
| No work for a day after start | Normal when `URLHAUS_RUN_ON_STARTUP` is false: the first run is one interval later |
| Report exists but is empty, many link failures | Objects created but not yet visible, or rejected by OpenCTI |
| Malware entities named after file types or words | A new generic tag not in the blocklist |

## Known limitations

- Only the "recent" lists are read. An outage longer than the window they cover loses data;
  there is no backfill.
- Online status is checked only at import time. A URL that goes offline later keeps its
  score of 85 until platform decay changes it.
- A tag takes a signature's spelling only when that signature has been seen since the
  connector started (the spellings are held in memory). A family seen only in tags is
  title-cased (`agenttesla` becomes `Agenttesla`); Malware objects created before this
  rule keep whatever spelling they were created with.
- Software lookup reads the first observable with the name "Cowrie", whatever its type.
- Payload-to-URL links are made only for URLs imported in the same run.
- Name caches for Malware, Tool and Software live in memory for 24 hours and are lost on
  restart (a restart only costs extra lookups).
- The Report name contains an em dash, which can be awkward to type in search.
- The tag maps and blocklist are code constants; changing them needs a rebuild.

## Tests

Offline unit tests (mocked OpenCTI, no network) are in `tests/`:

```
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider tests
```

They cover the family spelling rule, the shared Malware cache and tag routing. To check a
deployment, set `URLHAUS_RUN_ON_STARTUP=true` and follow the Analyst checks.
