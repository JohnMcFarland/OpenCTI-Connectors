# Team Cymru Scout connector

Enriches IP addresses and domains in OpenCTI with data from [Team Cymru
Scout](https://scout.cymru.com), an internet infrastructure and threat intelligence platform.
For an IP it adds the autonomous system, the country, passive DNS domains, a reputation score
and an assessment note. For a domain it adds the IPs Scout associates with it.

- Source: the Team Cymru Scout API (`https://scout.cymru.com/api/scout/...`). Needs a paid
  Scout account and an API key; every lookup spends query credits.
- Connector type: `INTERNAL_ENRICHMENT`. Runs when an analyst (or a playbook) asks for an
  enrichment; automatic enrichment is off by default.
- Output: Autonomous System, Location (country), Domain-Name and IPv4 observables,
  relationships, one assessment Note and one Grouping per enriched value, and a score on the
  enriched IP.

## Expected utility

- **Coverage:** IPv4 and IPv6 addresses and domain names. For an IP, Scout reports the hosting
  network (ASN), the geolocated country, passive DNS, open ports, tags and an overall rating
  (malicious, suspicious or no rating) with the insights behind it.
- **Analyst use:**
  - triage an IP from an alert or a report: who hosts it, where, and does Scout rate it;
  - pivot from an IP to the domains that resolved to it, or from a domain to its IPs;
  - enrich every IP and domain of a Report or case in one action.
- **Scoring:** the Scout rating sets the IP's OpenCTI score, so rated infrastructure stands out
  in lists and filters.
- **What it is not:** no Indicators, no attribution and no campaign context. The rating is
  Scout's own judgment, recorded as an assessment Note with its reasons, not a verdict.

## Design philosophy

- **On demand, not automatic.** Each lookup costs credits on a paid account, so `CONNECTOR_AUTO`
  is off by default and an analyst decides what is worth enriching.
- **Cheap by default.** The Foundation API (1 credit per IP) is the default. The Details API
  (4 credits) gives more passive DNS and port data and can be switched on.
- **Never send restricted data out.** An observable whose TLP is above `TEAM_CYMRU_SCOUT_MAX_TLP`
  (by default anything TLP:RED) is never sent to Scout. An unknown TLP marking is treated as not
  allowed.
- **Paid data is marked as such.** Everything the connector creates carries one configurable
  marking, TLP:AMBER by default, because it comes from a commercial feed.
- **Bounded growth.** Passive DNS and domain search results are capped (10 by default), so one
  enrichment cannot add hundreds of objects.
- **One note per value.** The assessment Note has a deterministic id per observed value, so
  enriching the same value again updates its note rather than adding another.
- **Traceable.** Every relationship, note and grouping links back to the Scout lookup page for
  the value.

## What it does

The connector listens for enrichment requests on the types in `CONNECTOR_SCOPE` (by default
`IPv4-Addr,IPv6-Addr,Domain-Name`).

At start it checks the API key, upserts the "Team Cymru Scout" author Organization, resolves the
output TLP marking (it refuses to start if the marking does not exist), checks the
`TEAM_CYMRU_SCOUT_MAX_TLP` value and logs the remaining Scout query credits.

For an **IP address**:

1. Checks the observable's TLP against `TEAM_CYMRU_SCOUT_MAX_TLP`; skips it if above.
2. Calls the Foundation API (`/ip/foundation`) or, with `TEAM_CYMRU_SCOUT_USE_FOUNDATION_API=false`,
   the Details API (`/ip/<ip>/details`).
3. Builds, from the answer:
   - the Autonomous System and an IP `belongs-to` AS relationship (IPv4 only);
   - the country Location and an IP `located-at` country relationship (IPv4 only);
   - up to `TEAM_CYMRU_SCOUT_MAX_PDNS` passive DNS domains, each with a domain `resolves-to` IP
     relationship;
   - an assessment Note with the overall rating, the insights, the tags and the open ports.
4. Sets the IP's score from the rating: malicious 85, suspicious 50, no rating 20. Other or
   missing ratings leave the score alone.
5. Sends everything in one bundle with a Grouping that holds the IP and the new objects.

For a **domain**:

1. Checks the TLP, then calls the Search API with the domain, asking for up to
   `TEAM_CYMRU_SCOUT_DOMAIN_SEARCH_SIZE` IPs.
2. For each IPv4 address returned: an IPv4 observable, a domain `resolves-to` IP relationship,
   and the IP's AS with an IP `belongs-to` AS relationship. IPv6 results are skipped.
3. Adds an assessment Note from the first IP's rating, insights and tags, and sends the bundle
   with its Grouping. The domain itself gets no score.

For a **container** (Report, Grouping, Case-Incident, Case-Rfi, Case-Rft), when those types
are added to `CONNECTOR_SCOPE`:

1. Reads up to 500 IPv4, IPv6 and domain observables from the container.
2. Enriches each one as above, skipping those above the TLP limit, with a 2-second pause between
   lookups to pace credit use.
3. Waits 15 seconds for the platform to ingest the new objects, then adds each one to the
   container.
4. Creates one summary Grouping for the run ("Scout Enrichment: <type> <date time>") holding the
   container's observables and the new objects, and adds it to the container too.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Author | Organization "Team Cymru Scout" |
| Autonomous System | Number and name from Scout; description "AS<n> (<name>) as reported by Team Cymru Scout" |
| Location | Country, named from the ISO code (the raw code when unknown), with the code as an alias |
| Domain-Name | Passive DNS domains of an IP (description "Resolved to <ip> per Team Cymru Scout PDNS") |
| IPv4-Addr | IPs found for a domain (description "Associated with <domain> per Team Cymru Scout") |
| Relationships | IP `belongs-to` AS; IP `located-at` Location; Domain `resolves-to` IP. Each has a description and the Scout external reference. |
| Note | Abstract "Team Cymru Scout: <rating>", note type `assessment`, content with the rating, insights, tags and open ports. Id derived from the value, so one Note per value. |
| Grouping | "Enrichment <value> <date>", context `suspicious-activity`, holding the value and everything created for it. Id derived from the value, so one Grouping per value. |
| Summary Grouping | Container runs only: "Scout Enrichment: <type> <date time>", one per container (id derived from the container id). |
| Score | `x_opencti_score` on the enriched IP, from the rating |

Every object carries the output marking (`TEAM_CYMRU_SCOUT_TLP`, TLP:AMBER by default). The
confidence is the connector's confidence level (`CONNECTOR_CONFIDENCE_LEVEL`). The external
reference points to `https://scout.cymru.com/scout/details?query=<value>`.

Not created: Indicators, Sightings, Infrastructure.

## Errors and retries

| Situation | What happens |
|---|---|
| Scout returns 429 or 5xx | Retried up to 3 times by the HTTP client, then treated as no data. |
| Any other HTTP, connection, timeout or JSON error | Logged; the enrichment ends with "No data returned from Scout ... for <value>". Nothing is written. |
| Domain with no IP associations | Ends with "Scout returned no IP associations"; nothing is written. |
| Observable above the TLP limit | Skipped; the work message says the TLP exceeds the maximum. |
| Score update refused by OpenCTI | Logged as a warning; the rest of the enrichment is still sent. |
| An observable fails inside a container run | Logged; the run continues with the next one. |
| Adding an object to a container fails because it is not ingested yet | Retried up to 4 times, 3, 6 and 9 seconds apart, then logged and skipped. |
| API key missing, output marking not found, or invalid max TLP | The connector refuses to start. |

## Settings

Environment variables override `src/config.yml` (copy `src/config.yml.sample`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Team Cymru Scout` | |
| `CONNECTOR_TYPE` | `INTERNAL_ENRICHMENT` | |
| `CONNECTOR_SCOPE` | `IPv4-Addr,IPv6-Addr,Domain-Name` | Types the connector enriches; add `Report`, `Grouping`, `Case-Incident`, `Case-Rfi` or `Case-Rft` for container runs |
| `CONNECTOR_AUTO` | `false` | `true` enriches every new object in scope automatically (spends credits) |
| `CONNECTOR_CONFIDENCE_LEVEL` | `70` (compose file) | Confidence on created objects |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `TEAM_CYMRU_SCOUT_API_KEY` | - | Scout API key (required) |
| `TEAM_CYMRU_SCOUT_TLP` | `TLP:AMBER` | Marking on everything created |
| `TEAM_CYMRU_SCOUT_MAX_TLP` | `TLP:AMBER+STRICT` | Highest TLP of an observable that may be sent to Scout |
| `TEAM_CYMRU_SCOUT_USE_FOUNDATION_API` | `true` | `true` = Foundation API (1 credit); `false` = Details API (4 credits) |
| `TEAM_CYMRU_SCOUT_MAX_PDNS` | `10` | Passive DNS domains kept per IP |
| `TEAM_CYMRU_SCOUT_DOMAIN_SEARCH_SIZE` | `10` | IPs asked for per domain search |

## Deploying

1. Get a Scout API key from the Scout account's API keys page.
2. Set the variables in the compose file or an uncommitted override (or in `src/config.yml`,
   which git ignores). Never commit the API key.
3. Make sure the output marking (TLP:AMBER by default) exists in the platform.
4. Build and start: `docker compose up -d --build`.
5. Test on one IP you already know (see Analyst checks) before turning on `CONNECTOR_AUTO` or
   adding container types to the scope.

## Expected volume

- **Credits:** 1 Foundation credit per IP by default, 4 with the Details API. Domain searches
  and container runs spend credits for every value looked up. The remaining credits are logged
  at each start.
- **Objects per IP:** at most one AS and one country with their relationships, up to
  `TEAM_CYMRU_SCOUT_MAX_PDNS` domains with their relationships, one Note and one Grouping.
- **Objects per domain:** up to `TEAM_CYMRU_SCOUT_DOMAIN_SEARCH_SIZE` IPs, each with a
  relationship and an AS pair, plus one Note and one Grouping.
- **Container runs:** at least 2 seconds per observable plus a fixed 20 seconds of waiting, for
  up to 500 observables.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Team Cymru Scout.
   - *Expect:* active, type internal enrichment.
2. **Log.** Read the container log after a start.
   - *Expect:* "Author identity registered", "TLP marking resolved" and an "API usage" line with
     the remaining queries.
   - *Problems:* no "API usage" line means the key or the network is wrong.

### The data is right

3. **Enrich a known IP.** Open a public IPv4 observable, then Enrichment > Team Cymru Scout.
   - *Expect:* the work completes with "Sent N bundle(s)".
   - The IP gains a `belongs-to` AS, a `located-at` country and `resolves-to` links from passive
     DNS domains.
4. **Compare with Scout.** Look up the same IP on scout.cymru.com.
   - *Expect:* the same ASN, country and rating as the Note.
5. **Score.** For an IP Scout rates malicious or suspicious.
   - *Expect:* score 85 or 50 on the IP.
6. **Marking.** Open the new AS, Note and Grouping.
   - *Expect:* all carry TLP:AMBER (or the configured marking) and author "Team Cymru Scout".
7. **TLP guard.** Enrich a TLP:RED test observable.
   - *Expect:* "Skipped: TLP TLP:RED exceeds configured maximum", and no Scout credit spent.
8. **Domain.** Enrich a domain.
   - *Expect:* `resolves-to` links to its IPv4 addresses (at most the search size).

### Nothing is duplicated

9. **Enrich twice.** Enrich the same IP again.
   - *Expect:* still one Note and one Grouping for that IP (updated, not doubled), and one AS
     and one country object.
10. **Shared objects.** Enrich two IPs on the same network.
    - *Expect:* one AS object with two `belongs-to` links.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Connector restarts at once | Missing API key, missing output marking, or an invalid max TLP |
| Every enrichment ends "No data returned" | Bad or expired key, credits used up, or Scout unreachable |
| IPv6 enrichments add only a Note and passive DNS | Expected: AS and country are built for IPv4 only |
| Container run adds fewer objects to the container than it created | Ingestion slower than the fixed wait; the add was retried and gave up |

## Known limitations

- AS and country are created for IPv4 only. IPv6 IPs get passive DNS, the Note and the score,
  but no AS or Location. Domain searches drop IPv6 results.
- The score is overwritten from Scout's rating on every enrichment, even if another source set
  a higher one. "No rating" sets 20.
- Groupings always use the context `suspicious-activity`, even for an IP Scout does not rate.
- The per-value Grouping keeps one id but its name holds the date, so it is renamed on each
  enrichment.
- Container runs read at most 500 observables and rely on fixed waits (15 and 5 seconds)
  before linking the new objects.
- TLP gating reads only the first TLP marking of an observable.
- Tests cover the client, the normalization and the STIX building. The enrichment flows
  (`_enrich_ip`, `_enrich_domain`, container runs) have no tests.

## Tests

```
cd src
python -m pytest -q team_cymru_scout/tests      # offline; no network
```

The tests cover:

- the client: the auth header, URL encoding of IPv6 addresses, the Foundation answer, the
  search parameters, and HTTP and JSON errors returning no data;
- reading true/false settings;
- the TLP order and the TLP guard (no marking allowed, exact match allowed, higher or unknown
  denied);
- normalizing Foundation and Details answers, with and without missing fields;
- rating to score;
- deterministic Note and Grouping ids;
- the AS, country, passive DNS and domain-to-IP builders, including the IPv6 and domain
  no-ops;
- the assessment Note, including port de-duplication;
- the bundle: empty bundle, sending, and the Grouping holding every object.
