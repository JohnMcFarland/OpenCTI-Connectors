# Synthient Feed connector

Imports Synthient's bulk proxy intelligence feed into OpenCTI: IP addresses seen acting as
residential proxies, VPN exits and other anonymizers, grouped by the commercial provider
behind them. Each provider becomes an Infrastructure entity, each IP an observable linked to
it, provider CIDR ranges are kept as Notes, and each day's run is collected in one dated
Report.

- Source: the Synthient feeds API (`https://feeds.synthient.com`): `/v3/feeds/anonymizers`
  (per-IP sightings, JSONL) and `/v3/feeds/blacklist` (CIDR ranges, CSV). Needs a Synthient
  API key with feed access.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Infrastructure, IPv4-Addr and IPv6-Addr observables, `related-to` relationships,
  Notes, and one Report per day.

This folder holds `connector.py`, a `Dockerfile`, `requirements.txt`, a template
`docker-compose.yml`, a `config.yml` listing the defaults (for reference; the connector reads
environment variables only) and `test_connector.py`. The design and scope documents that the
code refers to are not in the folder.

## Expected utility

- **Coverage:** IPs currently seen as anonymizers, with the provider, category, country and
  last-observed time, limited to the newest `SYNTHIENT_FEED_MAX_IPS` (5,000 by default) per run.
- **Analyst use:**
  - check whether an IP in an investigation is a known proxy or VPN exit, and whose;
  - see which proxy providers an IP set belongs to;
  - read a provider's CIDR ranges from its Note.
- **What it is not:** proxy membership is not maliciousness. Every IP gets a neutral score of
  50. There is no ASN data and no Location link; the country is in the description only.

## Design philosophy

- **The provider is the infrastructure.** One Infrastructure per provider
  (`<PROVIDER> Proxy Infrastructure`, type `anonymization`), with a deterministic id from its
  name, so runs and providers never duplicate.
- **IPs as observables, linked to their provider.** Each IP is an observable with a
  provenance description, linked `related-to` its provider's Infrastructure.
- **Neutral score.** Proxy IPs are context, not confirmed threats, so the score is 50.
- **CIDRs as Notes.** OpenCTI has no CIDR observable type, so each provider's blacklist ranges
  are written as one Note on its Infrastructure.
- **Newest first under a cap.** The feed is asked for newest-first, deduplicated records
  (`order=desc`, `full=false`), so when the cap is hit the most recently seen IPs are kept.
- **Push single filters to the API.** A filter with one value is sent as a query parameter to
  shrink the download; several values are filtered locally.
- **Restricted by default.** Everything is marked TLP:AMBER+STRICT by default, for licensed
  data; the marking must exist or the connector refuses to start.

## What it does

On every run the connector opens a work item in OpenCTI, sends every bundle of the run under
it, and closes it at the end (in error when the run fails). Within the run it:

1. Streams the anonymizers feed (`last_observed` window, JSONL, newest first) and applies the
   category, provider and country filters.
2. Builds one Infrastructure per new provider, and an observable plus a `related-to`
   relationship per IP, until `SYNTHIENT_FEED_MAX_IPS` IPs.
3. Sends these objects in bundles of 1,000.
4. Finds today's Report (`Synthient Proxy Feed -- YYYY-MM-DD`) by name, or creates it, then sends
   it again with every object of this run in `object_refs`.
5. If the blacklist is enabled, waits 10 seconds for the platform to process the bundles, then
   fetches the blacklist, groups CIDRs by provider and writes one Note per provider attached
   to its Infrastructure (creating the Infrastructure first if the provider was not in this
   run). A provider's Note is found by its title and author and updated in place, so each
   provider keeps one Note. Each Note is also added to the day's Report.
6. Sleeps `SYNTHIENT_INTERVAL` seconds.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Infrastructure | `<PROVIDER> Proxy Infrastructure`, type `anonymization`, description with the category and provider |
| IPv4-Addr / IPv6-Addr | The IP. Score 50. Description: category, provider, country, last observed. |
| Relationship | IP `related-to` Infrastructure, with a description of the sighting |
| Note | "Synthient Blacklist CIDRs -- <PROVIDER>", type `analysis`, listing the provider's CIDR ranges, attached to its Infrastructure and to the day's Report; one per provider, updated each run |
| Report | `Synthient Proxy Feed -- YYYY-MM-DD`, published at midnight UTC, with run counts and filters in the description and an external reference to the feed URL |
| Identity | Organization "Synthient", author of everything |
| Marking | `SYNTHIENT_TLP` (default TLP:AMBER+STRICT) on every object |
| Confidence | `SYNTHIENT_CONFIDENCE` (default 90) on the Infrastructure, relationships, Notes and Report |

The Report type is `SYNTHIENT_REPORT_TYPE` (default `observable-feed`), or the classifier's
answer when `CRUCIBLE_COLLECTOR_URL` is set.

## Errors and retries

| Situation | What happens |
|---|---|
| Anonymizers feed unreachable or HTTP error | The run fails and is logged, and its work item is closed in error; the next run is one interval later. |
| Malformed JSONL line | Skipped (debug log). |
| Blacklist fetch fails | Logged; the run still completes without Notes. |
| Infrastructure not yet visible for a Note (worker still busy) | Retried 6 times, 5 seconds apart; then that provider's Note is skipped. |
| A Note create fails | Logged as a warning; other providers continue. |
| Marking not found at start | The connector refuses to start. |
| A required variable missing | The connector stops at start. |

## Settings

Read from environment variables only.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Required. Platform address and the connector account's token |
| `CONNECTOR_ID` | - | Required. A UUID, generated once |
| `CONNECTOR_NAME` | `Synthient Feed` | |
| `CONNECTOR_SCOPE` | `IPv4-Addr,IPv6-Addr` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `SYNTHIENT_API_KEY` | - | Required. Synthient API key with feed access |
| `SYNTHIENT_FEED_LAST_OBSERVED` | `7D` | Window passed to the API (for example `24H`, `7D`, `1M`) |
| `SYNTHIENT_FEED_CATEGORIES` | empty | Comma-separated categories to keep; empty = all |
| `SYNTHIENT_FEED_PROVIDERS` | empty | Comma-separated providers to keep; empty = all |
| `SYNTHIENT_FEED_COUNTRY_CODES` | empty | Comma-separated country codes to keep; empty = all |
| `SYNTHIENT_FEED_MAX_IPS` | `5000` | IPs per run |
| `SYNTHIENT_INCLUDE_BLACKLIST` | `true` | Fetch the blacklist and write CIDR Notes |
| `SYNTHIENT_TLP` | `TLP:AMBER+STRICT` | Marking on every object |
| `SYNTHIENT_CONFIDENCE` | `90` | |
| `SYNTHIENT_INTERVAL` | `86400` | Seconds between runs |
| `SYNTHIENT_REPORT_TYPE` | `observable-feed` | Report type of the daily feed Report |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = `SYNTHIENT_REPORT_TYPE` |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Use the template `docker-compose.yml`: it builds from this folder and mounts the shared
   `microservices/` package read-only at `/microservices`. `connector.py` imports
   `microservices.classify_report` from the folder above `/app`, so it stops at start without
   that mount. Set the credentials and instance values in a `docker-compose.override.yml`
   that is never committed.
2. For a first test, set `SYNTHIENT_FEED_MAX_IPS=100` and check the results, then raise it.

## Expected volume

- **Each run:** at most `SYNTHIENT_FEED_MAX_IPS` IPs (5,000 by default), so about 10,000
  observables and relationships plus one Infrastructure per provider, in bundles of 1,000.
- **Blacklist:** one Note per provider in the blacklist, created once and updated each run.
- **Runs:** one immediately at start, then every 24 hours.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Synthient Feed.
   - *Expect:* active, with one completed work per run.
2. **Log.** Read the container log.
   - *Expect:* "Anonymizers complete -- IPs: N | providers: M | filtered: K | cap_reached: ...",
     "Sent Report bundle with N object_refs", "Blacklist parsed -- N CIDRs across M providers"
     and "Synthient Feed run complete".

### The data is right

3. **Today's Report.** Search Reports for `Synthient Proxy Feed -- <today's UTC date>`.
   - *Expect:* one Report, author Synthient, TLP:AMBER+STRICT, type `observable-feed`,
     holding Infrastructure, IP observables, relationships and the CIDR Notes; the
     description shows the counts and filters.
4. **Spot-check an IP.** Open an IP from the Report.
   - *Expect:* score 50, a description naming the category, provider and country, and a
     `related-to` link to `<PROVIDER> Proxy Infrastructure`.
5. **CIDR Note.** Open a provider's Infrastructure.
   - *Expect:* a "Synthient Blacklist CIDRs -- <PROVIDER>" Note listing its ranges.

### Nothing is duplicated

6. **Same provider, one Infrastructure.** Search Infrastructure for a provider name after two
   runs.
   - *Expect:* one entity.
7. **Same day, one Report.** Restart the container on the same UTC day.
   - *Expect:* still one Report for the day.
8. **Notes.** Count the CIDR Notes on one Infrastructure after several runs.
   - *Expect:* one Note per provider, its "Last updated" line showing the latest run.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start with "No module named 'microservices'" | The shared package is not mounted at `/microservices` |
| Container exits with a KeyError | A required variable (`OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID`, `SYNTHIENT_API_KEY`) is missing |
| "TLP marking ... not found" | `SYNTHIENT_TLP` names a marking the platform does not have |
| HTTP 401/403 in the log | The key lacks feed access |
| "Could not resolve internal ID" warnings | The platform worker is slow; Notes for those providers are skipped that run |

## Known limitations

- The design and scope documents named in the code are missing.
- CIDR Notes written before Notes were updated in place are not removed; a provider may still
  carry older duplicate Notes from those runs.
- The Note and Report-link calls are direct API calls, not part of the run's work item.
- Only the newest `SYNTHIENT_FEED_MAX_IPS` IPs are imported each run; the rest of the window
  is dropped.
- When today's Report already exists, its report type is not updated; Reports of days before
  the `observable-feed` default keep `threat-report`.
- No ASN data and no Location relationships; the country is in the description only.

## Tests

`test_connector.py` holds offline unit tests (OpenCTI and HTTP mocked): the report type
default and setting, Note update-in-place and creation, Notes linked to the Infrastructure and
the day's Report, the work item closed on success and in error, and bundles sent under the
run's work id.

```
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider test_connector.py
```
