# Synthient Enrichment connector

Enriches the IP addresses in a Request for Information (Case-Rfi) with Synthient IP
intelligence. For each IPv4 or IPv6 observable in the case it sets a risk score, writes an
analysis Note, and links the address to its autonomous system, network operator and country.
Everything it creates is added to the triggering case.

- Source: the Synthient v3 IP lookup API (`https://v3api.synthient.com`). Needs a Synthient
  API key.
- Connector type: `INTERNAL_ENRICHMENT`, scope `Case-Rfi`, manual trigger only (`auto` is off).
- Output: a score on each IP observable, a Note per IP, Autonomous System and Organization
  objects, and `belongs-to`, `related-to` and `located-at` relationships.

## Expected utility

- **Coverage:** proxy, VPN and anonymization detection for IP addresses: a risk score from 0
  to 100, proxy and VPN categories, behavior flags, third-party provider hits, device
  fingerprints seen from the address, network type, ASN, ISP and geolocation.
- **Analyst use:**
  - triage the IPs in a case: which are residential proxies, VPN exits or datacenter hosts;
  - judge whether an address in a login or fraud record is a real user location;
  - pivot from an IP to the network and operator behind it.
- **What it is not:** no domains, URLs or file hashes (the API is IP-only), no background
  enrichment of every IP in the platform, and no attribution.

## Design philosophy

- **Manual and case-bound.** The connector runs only when an analyst launches it on a
  Case-Rfi. Enrichment belongs to an investigation question; running it on every ingested IP
  would cost API quota and add output with no investigative context.
- **Containment first.** Every Note, object and relationship it creates or finds (including
  the Country) is added to the triggering case. The output is then visible in context and
  governed by the case's own access and markings.
- **Bundles where the platform needs them.** The Autonomous System is a cyber observable, so it
  and all relationships go through a STIX bundle. The Note, the Organization, the score update
  and the Country lookup use direct API calls.
- **Wait for the worker.** Bundles are processed asynchronously. After each bundle the
  connector polls for the new object's id (6 tries, 3 seconds apart) before it adds the object
  to the case or links to it.
- **Never create a Country.** Countries ship with the platform. The ISO code from Synthient is
  turned into name variants and looked up. Only a result whose type is `Country` is accepted,
  so a Region with the same name is never linked.
- **Deterministic relationship ids.** Relationship ids are generated from type, source and
  target, so a re-run updates the same relationships instead of adding new ones.
- **One failure does not stop the rest.** Each step (score, Note, ASN, operator, country) is
  tried on its own, and one IP failing does not stop the others.

## What it does

When an analyst launches it on a Case-Rfi, the connector:

1. Reads the case and keeps its IPv4-Addr and IPv6-Addr objects.
2. For each IP, calls `GET /api/v3/lookup/ip/{ip}?days=<SYNTHIENT_DAYS>`.
3. Raises the observable's `x_opencti_score` to Synthient's `ip_risk`: the current score is
   read first and kept when it is equal or higher (`SYNTHIENT_SCORE_MODE=raise`, the default).
   With `SYNTHIENT_SCORE_MODE=overwrite` the score is set to `ip_risk` whatever it was.
4. Creates, or on later runs updates in place, the IP's `analysis` Note on the observable
   (found by its abstract and author) with the full result: risk score, categories,
   behaviors, network (ASN, ISP, org, type, connection), location (country, region, city,
   timezone), enriched providers, devices and the lookback window.
5. When the answer has an ASN: sends a bundle with the Autonomous System (`AS<number>`) and
   `IP belongs-to Autonomous System`, then waits for both ids.
6. When the ASN resolved and there is an operator name (`org`, else `isp`): creates or reuses
   the Organization and sends `Autonomous System related-to Organization`.
7. When the answer has a country code: looks up the Country by name and sends
   `IP located-at Country`. No Country found means no link and a warning.
8. Adds every collected id to the case and returns a summary (enriched, skipped, failed,
   total) as the work message.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| IP observable | `x_opencti_score` raised to the Synthient risk score (0-100), never lowered by default. This changes the existing observable, everywhere it appears. |
| Note | Abstract `Synthient Enrichment -- <ip>`, type `analysis`, the full result as text, linked to the observable; one per IP, updated on each run |
| Autonomous System | `AS<number>`, score 0 |
| Organization | The network operator named by Synthient, with a description naming the ASN |
| Relationships | IP `belongs-to` Autonomous System; Autonomous System `related-to` Organization; IP `located-at` Country. Each has a short description of the source. |
| Author | Organization "Synthient", on everything created |
| Marking | `SYNTHIENT_TLP` (TLP:AMBER+STRICT by default), on everything created |
| Confidence | `SYNTHIENT_CONFIDENCE` (90 by default) |

Not created: Indicators, Countries, Sightings, labels.

## Errors and retries

| Situation | What happens |
|---|---|
| HTTP 429 or 402 from Synthient (rate limit or quota) | Up to 5 attempts in all, waiting 5, 10, 20, 40 and 80 seconds after each (the wait is capped at 120). |
| Network error or timeout (30 s) | Retried the same way. |
| HTTP 400 (bad address) | That IP is skipped with a warning. |
| Any other HTTP error, or all retries used | That IP counts as failed; the others go on. |
| Score update, Note, ASN, operator or country step fails | A warning is logged; the remaining steps still run. |
| ASN id not found after 6 tries | The operator step is skipped for that IP. |
| No matching Country, or only a Region of that name | No `located-at`; a warning is logged. |
| An object cannot be added to the case | A warning is logged; the others are still added. |
| The case cannot be read | No IPs are processed; an error is logged. |
| The TLP marking does not exist | The connector stops at startup. |
| A required variable is missing | The connector stops at startup. |

## Settings

The connector reads environment variables only (no `config.yml`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - (required) | Platform address and the connector account's token |
| `CONNECTOR_ID` | - (required) | A UUID, generated once |
| `SYNTHIENT_API_KEY` | - (required) | Synthient v3 API key, sent as the `Authorization` header |
| `CONNECTOR_NAME` | `Synthient Enrichment` | Name shown in OpenCTI |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `SYNTHIENT_DAYS` | `90` | Lookback window in days for the Synthient data |
| `SYNTHIENT_TLP` | `TLP:AMBER+STRICT` | Marking on everything created; must exist on the platform |
| `SYNTHIENT_CONFIDENCE` | `90` | Confidence on the Note, the Organization and the relationships |
| `SYNTHIENT_SCORE_MODE` | `raise` | `raise`: only raise `x_opencti_score`, never lower it; `overwrite`: always set it to `ip_risk` |

The connector type (`INTERNAL_ENRICHMENT`), scope (`Case-Rfi`) and manual trigger are fixed in
the code.

## Deploying

1. Get a Synthient v3 API key.
2. Fill in `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and `SYNTHIENT_API_KEY` in a local
   override file (never committed). The template `docker-compose.yml` joins an external
   Docker network named `opencti_default`; change it to the platform's network name.
3. Build and start the service, then check the log for "Author 'Synthient' resolved" and
   "TLP ... resolved".
4. To use it: open a Case-Rfi that holds IP observables, open the enrichment menu, choose
   Synthient Enrichment and launch it. Progress is in the connector's works.

## Expected volume

- **Per run:** one API call per IP in the case (more on rate limits), up to three bundles per
  IP, and up to 7 objects or relationships per IP added to the case (Note, AS, Organization,
  Country and three relationships).
- **Time:** IPs are processed one after another. Every bundle is followed by id polling (up
  to 6 tries, 3 seconds apart), so a slow platform worker adds up to 18 seconds per object.
- **API quota:** one lookup per IP per run. Re-running the same case spends the quota again.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Synthient Enrichment.
   - *Expect:* active, type internal enrichment, scope Case-Rfi.
2. **A run completes.** Launch it on a small test case with two or three public IPs.
   - *Expect:* a completed work with "Synthient enrichment complete -- enriched: N | skipped:
     0 | failed: 0".
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Found N IP observable(s)", "Enriched <ip> -- ip_risk=<n>" and "Added X/Y
     objects to RFI container".
   - *Problems:* "Rate limit", "All retries exhausted" or "Could not resolve ASN".

### The data is right

4. **Score.** Open an enriched IP.
   - *Expect:* its score equals the risk score in its Synthient Note, or is higher when the IP
     already had a higher score.
5. **Note.** Open the Note.
   - *Expect:* author Synthient, the configured marking, risk score, categories, network and
     location sections.
6. **Network links.** In the case's knowledge view:
   - *Expect:* IP `belongs-to` `AS<number>`, that AS `related-to` the operator Organization,
     and IP `located-at` the right Country.
7. **Containment.** Open the case's content.
   - *Expect:* the Note, AS, Organization, Country and all three relationships are in it.

### Nothing is duplicated

8. **Re-run.** Launch it again on the same case.
   - *Expect:* the same AS, Organization and relationships (deterministic ids), and still one
     Note per IP, its content from the latest run.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Connector exits at start | Missing variable, or the TLP marking does not exist |
| Every IP "failed" | Bad or expired API key, or quota used up |
| "No IPv4/IPv6 observables found" | The case holds no IP observables, or they are not in its objects |
| Notes but no AS or relationships | The platform worker is slow and ids did not resolve within 6 tries |
| No `located-at` for some countries | The platform stores that place as a Region, or under another name |

## Known limitations

- **IP observables only.** Domains, URLs and hashes are not enriched; the API is IP-centric.
- **The score is global.** `x_opencti_score` is changed on the observable itself, not inside
  the case, so a raised value shows everywhere the IP appears. By default it is never lowered.
- **One Note per IP, updated in place.** The Note shows the latest run only; earlier readings
  are not kept. Duplicate Notes written before Notes were updated in place are not removed.
- **The Organization is not contained.** It is created or reused globally from Synthient's raw
  ISP or org string. Small name differences (punctuation, subsidiary names) can create
  near-duplicate Organizations.
- **Country names.** Places that the platform stores as a Region, or under a name pycountry
  does not produce, get no `located-at` link.
- **Fixed waits.** The id polling (6 tries, 3 seconds) suits a lightly loaded platform. A busy
  worker can miss the window, and then the AS or a relationship is not added to the case.
- **Retries sleep after the last try.** On repeated rate limits the connector still waits once
  more after the fifth attempt before giving up.

## Tests

`test_connector.py` holds offline unit tests (OpenCTI and HTTP mocked): the score is raised but
never lowered by default, `overwrite` mode, a non-numeric risk is not written, and the Note is
updated in place rather than duplicated.

```
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider test_connector.py
```

Check the platform side by hand with a small test case, as in Analyst checks.
