# IC Reports connector

Imports US government cybersecurity advisories into OpenCTI as Reports, through source
plugins. The only plugin in this folder is CISA: each advisory in the CISA advisory feeds
becomes one Report, with the advisory's own PDF attached when the page links one.

- Source: the CISA cybersecurity advisory RSS feeds (`all.xml` and `ics-advisories.xml` on
  `www.cisa.gov`) and the advisory pages. Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers with labels, an External Reference and, when found, the source
  PDF. No entities, observables or relationships.
- Plugin framework: each source is a plugin class (`src/plugins/`), discovered from a
  registry. `ADDING_A_PLUGIN.md` explains how to add one.

## Expected utility

- **Coverage:** CISA cybersecurity advisories, alerts and ICS advisories: vulnerabilities
  under active exploitation, joint advisories on threat actors, and industrial control system
  vulnerabilities by vendor and product.
- **Analyst use:** a dated record of official US advisories, for:
  - knowing when CISA warned about a vulnerability, product or actor;
  - ICS and critical-infrastructure vulnerability tracking;
  - sourcing finished products with the official advisory and its PDF.
- **Why the PDF:** when the advisory page links a CISA-hosted PDF, that file is attached, so the
  official document is kept with the Report. Attaching it also lets OpenCTI's file import
  connectors process it.
- **What it is not:** no indicators, observables or entities are created. Extraction is left to
  analysts or to the file import connectors.

## Design philosophy

- **Report-only.** The connector creates Report containers and nothing inside them. The author
  is the publishing agency, not the connector, and `published` is the source's date.
- **Plugins hold the source logic.** The core (scheduler, OpenCTI writes, HTTP client) is shared.
  A plugin only discovers reports and enriches them (page, date, PDF), so a new source does not
  touch the core.
- **The graph is the state.** There is no local "seen" list. A report counts as imported when
  any External Reference with its URL exists in OpenCTI. A report deleted from OpenCTI is
  imported again on the next run.
- **When in doubt, do not write.** If the dedup lookup itself fails, the report is treated as
  already present, so a platform hiccup cannot create duplicates.
- **Only the advisory's own PDF.** Only PDFs hosted on `cisa.gov` are downloaded, and PDFs under
  CISA's generic publication and resource libraries are ignored, because those are background
  documents linked from many pages, not the advisory itself.
- **Polite HTTP.** Every request waits `rate_limit_delay` seconds (1 by default) plus up to 2
  seconds of random jitter, and uses a retrying session (3 tries with backoff on 429 and 5xx).
- **Markings by name.** TLP markings are looked up by name at start, never hard-coded, because
  marking ids differ between platforms.

## What it does

Every `CONNECTOR_RUN_INTERVAL` seconds the connector:

1. Loads the enabled plugins from `config.yml` (only `cisa` exists).
2. CISA plugin, discovery: reads each configured feed and interleaves them (first item of each
   feed, then the second of each, and so on), dropping a URL already taken from an earlier
   feed. No cap is applied here.
3. For each item, skips it at once when any External Reference with its URL exists. The new
   items that remain are taken, in that interleaved order, up to `max_per_run` (20 by default);
   the rest wait for the next run. For each item taken, enrichment:
   - fetches the advisory page;
   - looks for the first linked PDF on a `cisa.gov` host outside the excluded library paths,
     and downloads it;
   - takes the date from the page's first `<time datetime>` element, else the first date-like
     text on the page, else the feed date;
   - takes the summary from the page body (whitespace collapsed, at most 1,000 characters),
     else the page's meta description, else the feed summary;
   - builds labels from the URL and the feed tags.
4. For each enriched item, ingestion:
   - resolves the author Organization by name, creating it if missing;
   - skips the item if any External Reference with its URL exists;
   - skips the item when neither the page nor the feed gives a date;
   - asks the report-type classifier (when configured) with the title and summary;
   - creates the Report with a deterministic id, then the External Reference, then uploads the
     PDF.
5. Logs the counts (ingested, skipped, errors) and sleeps.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title |
| Published | The page date, else the feed date; an item with neither is skipped |
| Description | The page summary (at most 1,000 characters), else the feed summary (tags stripped, at most 500 characters) |
| Author | Organization "Cybersecurity and Infrastructure Security Agency" |
| Marking | TLP:CLEAR on the Report; the attached file gets no marking of its own |
| Confidence | 85 |
| Labels | `CISA`; `ICS` when a URL path segment is `ics`, `icsa` or `icsma`, alone or followed by `-` (for example `/ics-advisories/`, `/icsa-26-050-01`); `Alert` or `Advisory` when the URL contains that word; plus up to 3 feed tags |
| Workflow status | `Draft` is passed on create |
| External reference | The advisory URL, attached after the Report is created |
| File | The advisory PDF under its own file name, when one was found; uploaded with file import triggered |
| Report type | `industry-alert`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), the type it returns is written instead, at creation time. |
| Id | `Report.generate_id(name, published)`: the same name-and-date id the platform derives, so creating the same advisory again resolves to the same Report |

## Errors and retries

| Situation | What happens |
|---|---|
| `config.yml` not found at `/opt/opencti-connector/config.yml` | The connector exits at start. |
| Shared `microservices/` package not mounted | The import fails and the connector exits at start. |
| A feed unreachable or unparseable | That feed is skipped; the others are still read. |
| Advisory page unreachable | That item is skipped for this run; it is tried again next run while it is in the feed. |
| No date on the page or in the feed | The item is skipped (not stamped with the import time); it is tried again next run while it is in the feed. |
| No suitable PDF on the page | The Report is created without a file. |
| Dedup lookup fails | The item is treated as already present (not written). |
| Author lookup or create fails | The item is skipped. |
| Report create fails | Logged; the item is tried again next run. |
| External Reference or PDF attach fails | Logged as a warning; the Report stays without it. |
| A TLP marking cannot be resolved | Logged at start; Reports may then be written without a valid marking. |
| Any other error in a cycle | Logged with a traceback; the connector sleeps and runs again. |

## Settings

The connector reads `/opt/opencti-connector/config.yml` (start from `config.yml.template`).
These environment variables override it:

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL` | `http://opencti:8080` | Platform address |
| `OPENCTI_TOKEN` | - | The connector account's token |
| `CONNECTOR_ID` | from `config.yml` (empty in the repository) | A UUID, unique per connector instance; set it in the override file |
| `CONNECTOR_TYPE` | `EXTERNAL_IMPORT` | |
| `CONNECTOR_NAME` | `IC Reports` | |
| `CONNECTOR_SCOPE` | `application/pdf` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_DURATION_PERIOD` | `P1D` | Passed to the helper; the run loop uses `CONNECTOR_RUN_INTERVAL` |
| `CONNECTOR_RUN_INTERVAL` | `86400` | Seconds between cycles (also `connector.run_interval` in `config.yml`) |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

Plugin settings live only in `config.yml`, under `plugins.cisa`:

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `feeds` | the two CISA feeds | Feed URLs to read |
| `max_per_run` | `20` | New items (not yet in OpenCTI) enriched and imported per run, shared across the interleaved feeds; `0` = no cap |
| `rate_limit_delay` | `1.0` | Seconds waited before each feed, page and PDF request, plus up to 2 seconds of jitter |

## Deploying

1. Copy `config.yml.template` to `config.yml` and set the plugin block. Keep the platform token
   out of the file: pass `OPENCTI_TOKEN` and `CONNECTOR_ID` as environment variables.
2. Use the template `docker-compose.yml`: it builds this folder, mounts `config.yml` at
   `/opt/opencti-connector/config.yml` and mounts the shared `microservices/` folder at
   `/microservices` (read-only). Without that mount the connector does not start. Put
   `OPENCTI_URL`, `OPENCTI_TOKEN` and `CONNECTOR_ID` in a `docker-compose.override.yml` that is
   never committed.
3. The connector needs outbound access to `www.cisa.gov`.
4. Watch the first cycle's log before leaving it unattended.

## Expected volume

- **Each cycle:** one request per feed and one dedup lookup per feed item, then for each of up
  to `max_per_run` (20) new items one page request and at most one PDF download, each 1 to 3
  seconds apart. Items already imported cost no page request.
- **Reports per cycle:** up to 20 new items, shared between the feeds.
- **First run:** up to 20 Reports; the backlog of the feeds arrives over the following runs.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > the connector name from `config.yml`.
   - *Expect:* active, with "last seen" recent.
2. **Log.** Read `docker logs <container>`.
   - *Expect:* "Plugin discovered reports" with a count, then "Ingestion cycle complete" with
     ingested / skipped / errors.
   - *Problems:* "No plugins loaded", "Failed to parse CISA feed", "Could not resolve marking".

### The data is right

3. **Fresh advisories arrive.** Take the newest advisory on cisa.gov, at least one cycle old.
   Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
4. **Report fields.**
   - *Expect:* the title matches; the author is "Cybersecurity and Infrastructure Security
     Agency"; the marking is TLP:CLEAR; the external reference is the advisory URL; the labels
     include `CISA`.
5. **Published date.** Compare with the date on the advisory page.
   - *Expect:* the same day. A date far from it means the page's first date-like text was not
     the release date.
6. **PDF.** For an advisory whose page links a PDF, open the Report's files.
   - *Expect:* the advisory PDF, not a generic CISA publication.

### Nothing is duplicated

7. **Re-run.** Restart the container.
   - *Expect:* the cycle reports the known advisories as skipped and ingests none again.
8. **One title, one Report.** Search a few advisory titles.
   - *Expect:* one Report each.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start | `config.yml` not mounted, or the `microservices/` folder not mounted |
| "No plugins loaded" | The `plugins.cisa` block is missing or disabled |
| No new Reports while CISA has new advisories | A backlog larger than `max_per_run`; it drains over the next runs ("New reports left for the next run" in the log) |
| An advisory never arrives | Neither its page nor the feed gives a date ("No publication date" in the log) |
| Reports without a marking | The TLP:CLEAR marking could not be resolved at start |

## Known limitations

- Only the CISA plugin exists. ODNI, CIA, NSA, DIA, State Department and NASA have config
  blocks in `config.yml.template` but no plugin code, so they do nothing.
- A Report whose External Reference attach failed is not found by the URL dedup; the next
  cycle resolves the same Report by its id and attaches the reference then.
- An item with no date anywhere is never imported.
- The date fallback takes the first date-like text on the page, which may not be the release
  date.
- Labels are derived from the URL and from feed tags, not from a curated list.
- The classifier receives the title and summary only, not the advisory text.
- The attached PDF has no marking of its own.
- Whether OpenCTI applies the `Draft` workflow status passed on create is not verified.
- The config path is fixed at `/opt/opencti-connector/config.yml`.

## Tests

`tests/test_cisa.py` holds offline unit tests (OpenCTI and HTTP mocked): feed interleaving
and URL dedup, `max_per_run` applied after dedup, `rate_limit_delay` passed to the feed and PDF
requests, the `ICS` label rule, the page summary kept, undated items skipped, and the
deterministic Report id.

```
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider tests
```
