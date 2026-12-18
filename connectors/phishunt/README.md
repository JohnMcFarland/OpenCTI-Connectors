# phishunt.io connector

Imports the free [phishunt.io](https://phishunt.io) feed of active suspected phishing sites
into OpenCTI. Each listed site becomes a Url observable and a host observable (domain or IP
address), linked to each other, and each day's listings are collected in one dated Report.

- Source: the phishunt.io JSON feed (`https://phishunt.io/feed.json`), public, no account
  needed, data under CC0 1.0.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Url, Domain-Name, IPv4-Addr and IPv6-Addr observables, `related-to` relationships,
  and one `observable-feed` Report per UTC day.

## Expected utility

- **Coverage:** phishing pages that are live now, with the brand each one imitates and the
  feed's own verdict. The feed also says whether Google Safe Browsing, OpenPhish, PhishTank,
  TweetFeed or urlscan.io flagged the same site.
- **Analyst use:**
  - check a URL or domain from an investigation or a user report against current phishing
    listings;
  - see which brands are being imitated this week;
  - pivot from a phishing URL to its host and to other phishing URLs on the same host.
- **Detection:** the connector writes observables only. OpenCTI's own rules can turn them into
  Indicators, so scores, decay and indicator lifecycle are managed in one place.
- **What it is not:** a listing is a suspicion, not a verdict. The feed favors coverage over
  precision, and the Report description says so. There is no attribution and no campaign
  structure.

## Design philosophy

- **Observables, not Indicators.** The connector writes the raw facts: a URL and its host. It
  leaves pattern-based Indicators to the platform, so detection content is not duplicated by
  every feed.
- **The score follows the feed's verdict.** critical 90, high 80, medium 60, low 40, noise 20,
  no verdict 50. A host gets the score of the highest-scored site on it.
- **Shared platforms are not phishing hosts.** A page on a whole platform (Google Docs, GitHub,
  Dropbox, link shorteners, page hosts and similar) says nothing about the platform itself. For
  those hosts only the Url is written, not the host. Customer subdomains such as
  `name.pages.dev` are written normally, because the matching is on the exact host.
- **Never overrule another source.** Before sending, each value is looked up in OpenCTI. An
  observable another source wrote keeps its author and description, and its score is only
  raised, never lowered.
- **Every object traceable to its day.** Each day's sites are listed in `phishunt.io Phishing
  Feed YYYY-MM-DD`. The Report id comes from its name and date, so every bundle of the day
  merges into the same Report. A site still listed tomorrow is listed again in tomorrow's
  Report.
- **Feed containers are typed as feeds.** The Report type is `observable-feed`, so automated
  feed data stays separable from analyst-written reporting.
- **Deterministic ids.** Observable ids are STIX 2.1 ids from the value, so the same URL from
  this feed and another feed is one object, and re-runs never duplicate.

## What it does

On every poll the connector:

1. Downloads the feed and keeps entries with an http(s) URL and a usable host. One entry per
   URL. Host names are lower-cased and IDN names converted to punycode. An empty result is
   treated as a failure, since the feed always lists hundreds of sites.
2. Drops sites scored below `PHISHUNT_MIN_SCORE`.
3. Reads the state file and removes the URLs already sent today (UTC). With
   `PHISHUNT_MAX_SITES` set, it sends at most that many sites per day.
4. Looks up the remaining URLs and hosts in OpenCTI, 50 values at a time, to find observables
   written by other sources.
5. Builds bundles of 300 sites (about 3 objects each). Each bundle carries the author, the
   observables, the links and its own copy of the day's Report listing that bundle's objects.
6. Sends the bundles, then saves the sent URLs to the state file.
7. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 6 hours by default.

Each poll with something to send is an OpenCTI work item, `phishunt.io YYYY-MM-DD`.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Url | The listed URL. Score from the feed verdict. Description: "Suspected phishing site listed by phishunt.io", the imitated brand, the verdict, other feeds that flagged it and the first-seen date. |
| Domain-Name / IPv4-Addr / IPv6-Addr | The URL's host, unless it is a shared platform. Score and description of the highest-scored site on that host. |
| Relationship | Url `related-to` host |
| Identity | Organization "phishunt.io", author of everything it writes |
| Report | `phishunt.io Phishing Feed YYYY-MM-DD`, one per UTC day, published at midnight UTC, type `observable-feed`, external reference to `https://phishunt.io/feed/` |
| Marking | TLP:CLEAR on every object |

An observable another source already holds is sent without author or description, and with
the higher of the two scores.

Not created: Indicators, Sightings, Malware, Attack Patterns. The feed's separate IP field is
not read; only the host in the URL is used.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable, HTTP error, not JSON, or not a list | The poll fails and is logged; the next poll tries again. |
| Feed holds no usable entries | Treated as a failure (logged); nothing is sent. |
| OpenCTI lookup of existing observables fails | Nothing is sent, so another source's score is never lowered by mistake. The next poll tries again. |
| A bundle send fails | The work item is closed in error and the state is not saved, so the next poll sends the whole set again (safe: ids are deterministic). |
| State file missing or unreadable | Treated as "nothing sent today"; the day's sites are sent again and merge into the same objects. |

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `phishunt.io`, `phishunt` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints counts once per poll interval and writes nothing |
| `PHISHUNT_FEED_URL` | `https://phishunt.io/feed.json` | |
| `PHISHUNT_MAX_SITES` | `0` | Sites per UTC day; 0 = no limit (for a bounded test) |
| `PHISHUNT_MIN_SCORE` | `0` | Drop sites scored below this |
| `PHISHUNT_SHARED_HOSTS` | empty | Comma-separated hosts written as Url only; empty = the built-in list in `main.py` |
| `PHISHUNT_STATE_FILE` | `/state/sent.json` | URLs already sent today |

## Deploying

1. Set the variables in a `docker-compose.override.yml` (never committed).
2. Keep the `./state:/state` volume from `docker-compose.yml`, so a restart does not resend the
   day's sites.
3. For a first test, set `PHISHUNT_MAX_SITES=50`, run one poll and check the results. Then set
   it to `0`.
4. `docker compose up -d --build`. Memory limit: 256 MB.

## Expected volume

- **Per poll:** the feed lists hundreds of active sites at a time. The first poll of a UTC day
  sends every listed site (about 3 objects each); later polls that day send only sites newly
  listed since.
- **Per day:** one Report holding every site the feed listed that day. Sites that stay listed
  for days are linked from each day's Report.
- **Platform load:** one observable lookup per 50 values and one bundle per 300 sites.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > phishunt.io.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the works.
   - *Expect:* one `phishunt.io <date>` work for each poll that sent something, completed.
3. **Log.** Read the container log.
   - *Expect:* "N sites listed; M sent for YYYY-MM-DD, K held or already sent", or "nothing new
     for YYYY-MM-DD".
   - *Problems:* "Run failed: ..." on every poll.

### The data is right

4. **Today's Report.** Search Reports for `phishunt.io Phishing Feed <today's UTC date>`.
   - *Expect:* exactly one Report, type `observable-feed`, author phishunt.io, TLP:CLEAR,
     holding Url and host observables and their links.
5. **Spot-check a site.** Pick a URL from `https://phishunt.io/feed.json` and search it in
   OpenCTI.
   - *Expect:* a Url observable whose score matches the feed verdict, whose description names
     the imitated brand, linked `related-to` its host.
6. **Shared platform.** Find a listed URL on `docs.google.com` or `github.com`.
   - *Expect:* the Url exists, but no `docs.google.com` or `github.com` domain is scored or
     linked by this connector.
7. **Other sources respected.** Find a listed URL that another feed imported first.
   - *Expect:* its author is still the other source, and its score was not lowered.

### Nothing is duplicated

8. **Same day, one Report.** After two polls on the same UTC day:
   - *Expect:* still one Report for the day, holding both polls' objects.
9. **Restart.** Restart the container within a day.
   - *Expect:* the next poll sends only sites not sent earlier that day.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* counts of sites, bundles, objects by type and sites by score; nothing written.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| "feed holds no usable entries" | The feed is down or changed its format |
| No work for a day | Container stopped, or every poll failing (check the log) |
| Every poll resends the whole day | The state volume is missing or not writable |
| Shared platforms scored as phishing domains | A platform missing from the shared-hosts list (`PHISHUNT_SHARED_HOSTS`) |

## Known limitations

- The connector never lowers or removes anything. A site that leaves the feed keeps its
  observables and score until the platform's own decay acts on them.
- The shared-hosts list matches exact hosts only. A platform not on the list has its domain
  written and scored like a phishing domain.
- The state file covers only the current UTC day. A site sent yesterday is sent again today,
  by design, so it appears in today's Report.
- The existing-observable lookup covers every value, including shared hosts whose observables
  are not written.
- Scores come only from the feed's verdict; corroboration by other feeds is recorded in the
  description but does not change the score.

## Tests

```
python -m pytest -q test_main.py      # offline
```

The tests cover:

- keeping valid, unique entries and rejecting a feed that is not a list;
- the bundle links, and a shared host left out;
- chunks sharing one Report id, and the host score;
- standard STIX observable ids;
- sending once per day, then again the next day;
- a failed send being retried;
- the daily cap holding across polls;
- a blank shared-hosts setting using the built-in list;
- other sources' observables not being lowered or taken over;
- a failed lookup sending nothing.
