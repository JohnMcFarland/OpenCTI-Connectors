# Waypoint connector

Imports new articles from many public publishers into OpenCTI through one connector. Each
publisher is a profile in `sources.yml`. One shared engine discovers new articles, filters
them, checks the graph for duplicates and writes one Report per article, with a PDF of the
live article attached.

- Source: 150 publisher profiles in `sources.yml` (148 enabled). Most are RSS or Atom feeds.
  A few use a sitemap, an HTML listing page or a JSON API. All are public, with no account
  needed.
- Connector type: `EXTERNAL_IMPORT`, registered once as `Waypoint`. It runs continuously. Each
  source is polled on its own `poll_interval`: 15, 30 or 60 minutes in the shipped registry.
- Output: Report containers only, one per article (no entities, observables, labels or
  relationships).
- Uses the shared `microservices/` package for the PDF renderer client and the report-type
  classifier client. It is not built on the shared connector kit (`report_connector.py`). It
  has its own engine in `engine/`.

## Expected utility

- **Coverage:** the shipped registry, by theme (enabled / total):

  | Theme | Sources |
  |---|---|
  | Threat research from security vendors (malware, actors, campaigns, ransomware, ICS) | 61 / 62 |
  | Cybersecurity and technology news, plus one leak-claim monitor | 13 / 13 |
  | Vulnerability research | 8 / 8 |
  | Cloud, identity and SaaS attack research | 7 / 7 |
  | Independent researchers and intrusion write-ups | 7 / 7 |
  | Software supply chain and malicious open-source packages | 5 / 5 |
  | Spyware and digital-repression investigations (civil society) | 2 / 2 |
  | Defense, national security, conflict and geopolitics (think tanks, defense press, audit reports) | 18 / 18 |
  | Extremism, terrorism and organized crime | 7 / 7 |
  | Space, space policy and UAP records | 6 / 6 |
  | Public health and disease outbreaks | 4 / 5 |
  | Telecom industry | 3 / 3 |
  | Climate, environment and disaster risk | 3 / 3 |
  | Trade, maritime, money in politics, religion | 4 / 4 |

  About two thirds of the sources are cyber. The rest cover the other sectors an
  intelligence team watches.
- **Analyst use:** a searchable, dated record of what each publisher said and when. This is
  useful for:
  - background on actors, campaigns, vulnerabilities, programs and policy changes;
  - timelines ("when was this first reported, and by whom?");
  - citing finished products with the article URL and a preserved copy of the text.
- **Why a PDF:** articles change, move or disappear. The attached PDF is the article as it
  stood when it was imported, so a citation can still be checked later.
- **What it is not:** no indicators, no extracted entities and no structured threat data.
  It is open-source reporting for reading, search and citation. Entity extraction, if
  wanted, is left to enrichment downstream. It does not replace API connectors for vendors
  that offer a structured feed.

## Design philosophy

- **Sources are data, the engine is code.** One program used to be copied once per
  publisher, with only a few constants different between copies. A fix landed in one copy
  and the others drifted. Now every publisher is a `sources.yml` entry and the engine is
  written once, so a fix reaches every source at once.
- **Add, disable or tune a source without a rebuild.** `sources.yml` is mounted read-only
  and is not baked into the image. Changing it needs only a restart, and a stale copy can
  never run from inside an image.
- **Site quirks are profile options, never code forks.** A site that needs its own
  User-Agent gets `render_headers`. A site with members-only posts gets `skip_if`. A new kind
  of quirk becomes a new, tested profile option, not a branch for one source.
- **One bad entry never stops the rest.** Every entry is validated at startup. An invalid
  one is reported with the failing field and does not start; every other source starts.
  Every poll runs in its own exception boundary, so one failing source backs off while the
  others carry on.
- **Load is global, not per source.** All budgets (sources polled at once, renders in
  flight, Reports per window, Reports per source poll) apply across all sources. Adding
  sources does not multiply the load on the platform or the renderer.
- **Fair queueing.** New articles are rendered round-robin across sources, at most one per
  source at a time. One source's 30-day backlog cannot starve the others.
- **Nothing is dropped when a budget is spent.** Items that do not fit are not queued in
  memory. The source is polled again at the next window, and graph dedup finds exactly what
  is still missing. A first run drains its backlog over several windows instead of at once.
- **The graph is the only dedup state.** An article counts as imported when some Report
  cites an External Reference with its URL. Any connector's Report counts. There is no local
  dedup file to lose or go stale, and moving a publisher to or from Waypoint creates no
  duplicates.
- **Deterministic ids.** The Report id is `uuid5(NAMESPACE_URL, article URL)`. The same
  article always maps to the same Report.
- **One article, one Report, nothing added.** The Report is a container for the source
  document. Labels are not used, and classifier output never becomes a label.
- **The article's own date, or nothing.** `published` is the article's date. An item whose
  date cannot be found is skipped, never stamped with the import time.
- **The publisher is the author.** `createdBy` is the publisher's Organization. One OpenCTI
  account writes for every source, but attribution in the graph stays per publisher, and
  each poll is its own work, named per source.
- **Polite to each site.** Each source has its own `request_delay` (from the site's
  robots.txt crawl delay where it has one). It applies between that source's items even
  when several sources render in parallel.
- **One writer.** Renders, page probes and classification run in worker threads. Every
  OpenCTI write happens on the main thread.
- **A renderer outage is one shared signal.** When the PDF renderer is down, all rendering
  pauses, instead of every source finding out separately. Items are not counted as failed
  for it.

## What it does

At startup the connector:

1. Loads and validates `sources.yml`. Invalid entries are logged and recorded as `invalid`;
   disabled entries are recorded as `disabled`.
2. For each enabled source, resolves the TLP marking and creates (or finds) the publisher
   Organization, and registers the default report type in the `report_types_ov`
   vocabulary. A source whose marking or author cannot be resolved does not start
   (`failed-start`).
3. Logs one startup line with the `WAYPOINT-V1` marker, the running sources and the budgets.

Then, once per scheduler tick (at most every `AGG_TICK_SECONDS`, 60 s by default):

1. Picks the sources that are due, oldest first.
2. **Discovery**, in parallel (`AGG_SOURCE_WORKERS` threads). Each source URL is fetched and
   parsed with the profile's `discovery` mode:
   - `feed`: RSS 2.0 or Atom. Malformed XML (bare `&`, HTML entities, control characters,
     bad UTF-8) is repaired once before giving up.
   - `sitemap`: a urlset, or a sitemap index followed to its newest child sitemaps.
   - `listing`: links on an HTML listing page that match a regex.
   - `json`: records from a JSON API, mapped by field paths.

   Links are canonicalized (https, no fragment, `utm_*` removed) and kept only on the
   profile's allowed hosts. Several source URLs are merged and deduplicated. Redirector
   links (`resolve_redirect_hosts`) are resolved with HEAD requests and cached.
3. **Scope.** Drops items by category (keep, allow, deny), URL regex, title regex and age
   (`max_age_days`).
4. **Dedup.** Two batched exact-match queries: External References with these URLs, then
   the Reports that cite them. Items already cited are skipped.
5. Caps undated or untitled items at `AGG_MAX_PAGE_PROBES` per poll; the rest wait.
6. Opens one OpenCTI work per source with new items, named `<Source> poll`.
7. **Render queue**, round-robin across sources, `AGG_RENDER_CONCURRENCY` items at once. For
   each item:
   - reads a missing date or title from the article page (meta tags, JSON-LD, `<time>`,
     or `date_text_selector`), then re-applies the scope rules;
   - runs the `skip_if` check, if the profile has one;
   - renders the live article to PDF through the shared PDF renderer, with the site's
     content selectors, hidden selectors, the feed title and a byline (publisher, date and,
     if `byline_author`, the author);
   - builds the description (feed summary, else the page's meta description) and, when a
     classifier is configured, asks it for the report type, sending the full text;
   - writes the External Reference and the Report, with the PDF inline, on the main thread.
8. Stops dispatching when the window budget (`AGG_REPORTS_PER_CYCLE`) or the per-poll cap
   (`AGG_MAX_REPORTS_PER_SOURCE_POLL`) is reached. Waiting items are picked up at the next
   window.
9. Closes each work with a summary, logs one summary line per poll and one per tick, sets
   each source's next due time and writes the status file.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (or the page title when the feed has none) |
| Published | The article's own date (UTC) |
| Description | Plain text, no live links, at most 2,000 characters. The feed summary, or the page's own meta description. |
| Author (`createdBy`) | The profile's `author_name` as an Organization, created with `author_description` |
| Marking | The profile's `tlp` (TLP:CLEAR in every shipped profile), on the Report and on the attached file |
| Confidence | The profile's `confidence` (50 in every shipped profile) |
| External reference | One: the canonical article URL. Source name = the publisher; description `Source article on <name>`. |
| File | At most one PDF, `<file_prefix>-rendered-<slug>.pdf`. None when the renderer finds no usable article or the PDF is over 25 MB. |
| Report type | The classifier's answer when `CRUCIBLE_COLLECTOR_URL` is set; otherwise the profile's `report_type` (`open-source-reporting` in every shipped profile) |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

Each Report is one `report.create` call with `update=False`. No labels, entities,
observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| One of a source's URLs fails to fetch or parse | Logged; the other URLs are used. Skip and retry bookkeeping is not pruned that poll. |
| All of a source's URLs fail | Poll outcome `feed-failed`; nothing written; next poll at the normal interval; `consecutive_failures` goes up. |
| External Reference lookup fails | Poll outcome `dedup-failed`; nothing written for that source this poll. |
| Citing-Report lookup fails | Every matching External Reference counts as imported (never duplicate). |
| No date in the feed or on the page | Skipped permanently ("no usable publication date"). |
| Article page fetch fails during a date or title probe | Transient for that item. |
| `skip_if` page returns 404 or 410 | Skipped permanently. Other HTTP or network errors are transient. |
| Renderer down, busy, timed out, 5xx or non-PDF reply | Retried `AGG_RENDER_RETRIES` times with doubling backoff (starting at the source's `request_delay`, at most 30 s). Then all rendering pauses for `AGG_RENDERER_PAUSE_SECONDS`. The item is not counted as failed. |
| Site failed for the renderer (navigation failure, HTTP 408/425/429/5xx, bot challenge) | Transient for that item. |
| Transient failure repeats | Retried on later polls while the item stays in the source; after `AGG_MAX_TRANSIENT_ATTEMPTS` (5) polls it is skipped permanently. |
| Renderer finds no usable article, or the PDF is over the size cap | The Report is created without a PDF; a WARNING says why. |
| Renderer rejects the request itself (validation error) | Treated as a renderer outage. |
| Classifier fails or times out | The profile's `report_type` is used; a WARNING is logged. |
| Write to OpenCTI fails | Logged; transient for that item. |
| Unexpected error in a poll | Logged with a traceback; the source backs off (`poll_interval` doubling per consecutive crash, capped at `AGG_BACKOFF_CAP_SECONDS`, 6 hours). |
| Invalid `sources.yml` entry | That source does not start (status `invalid`, with the field). |
| Marking or author cannot be resolved | That source does not start (status `failed-start`). |
| Report type vocabulary cannot be registered | WARNING only. |
| `sources.yml` missing or unreadable, or an invalid `AGG_*` value | The process exits after 10 s; `restart: always` restarts it. |
| Status file cannot be written | WARNING only. |

Works are closed in error when the poll had any transient failure or saw the renderer down.

## Settings

Environment variables override `config.yml`. Source profiles are never configured here.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_TYPE` | `EXTERNAL_IMPORT` | |
| `CONNECTOR_NAME` | `Waypoint` | |
| `CONNECTOR_SCOPE` | `waypoint` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF renderer service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = each profile's `report_type` |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |
| `AGG_SOURCE_WORKERS` | `4` | Sources discovered at the same time |
| `AGG_RENDER_CONCURRENCY` | `2` | Renders in flight, across all sources |
| `AGG_REPORTS_PER_CYCLE` | `120` | Reports written per window, across all sources (0 = no cap) |
| `AGG_MAX_REPORTS_PER_SOURCE_POLL` | `10` | New Reports one source may write per poll (0 = no cap) |
| `AGG_CLASSIFY_CONCURRENCY` | `2` | Classifier calls in flight |
| `AGG_CYCLE_SECONDS` | `1800` | Length of the budget window |
| `AGG_TICK_SECONDS` | `60` | Longest idle wait between scheduler ticks |
| `AGG_RENDERER_PAUSE_SECONDS` | `300` | Rendering pause after a renderer outage |
| `AGG_BACKOFF_CAP_SECONDS` | `21600` | Longest backoff for a crashing source |
| `AGG_STALE_AFTER_DAYS` | `7` | Days without a new Report before the daily stale WARNING |
| `AGG_DRY_RUN` | `false` | `true` = discover, filter, dedup and log only; write nothing |
| `AGG_RENDER_RETRIES` | `3` | Render attempts per item |
| `AGG_RENDER_TIMEOUT` | `120` | Seconds per render |
| `AGG_MAX_TRANSIENT_ATTEMPTS` | `5` | Polls an item may fail before it is given up |
| `AGG_MAX_PAGE_PROBES` | `50` | Undated or untitled items probed per poll |
| `AGG_MAX_PDF_BYTES` | `26214400` | Largest PDF attached (25 MB) |
| `AGG_MAX_DESCRIPTION_CHARS` | `2000` | Description length cap |
| `AGG_BROWSER_UA` | a desktop Chrome User-Agent | User-Agent for feed and page requests |
| `AGG_SOURCES_FILE` | `/app/sources.yml` | The source registry |
| `AGG_STATUS_FILE` | `/data/status.json` | The status file |

`AGG_SOURCE_WORKERS`, `AGG_RENDER_CONCURRENCY`, `AGG_CLASSIFY_CONCURRENCY`,
`AGG_CYCLE_SECONDS`, `AGG_TICK_SECONDS` and `AGG_RENDER_RETRIES` must be at least 1. The
caps, pause and backoff must not be negative.

## Source profiles

### Profile fields

One entry per publisher, keyed by a slug (lower case, digits, underscores). Unknown fields
are refused.

| Field | Default | Meaning |
|---|---|---|
| `name` | required | Display name; used in works, logs and the PDF header |
| `author_name` | required | The publisher Organization, set as the Report author |
| `feed_urls` | required | One or more http(s) source URLs, merged per poll |
| `allowed_hosts` | required | Hosts an article link may be on |
| `enabled` | `true` | `false` keeps the entry but does not run it |
| `author_description` | empty | Description of the Organization when it is first created |
| `discovery` | `feed` | `feed`, `sitemap`, `listing` or `json` |
| `discovery_config` | `{}` | Options for the discovery mode (below) |
| `poll_interval` | `3600` | Seconds between polls (at least 60) |
| `request_delay` | `3` | Seconds between this source's items; also the start of its render backoff |
| `max_age_days` | `30` | Skip items older than this; `0` = no age limit |
| `category_keep` | `[]` | Categories always in scope (only the age limit still applies) |
| `category_allow` | `[]` | When set, only these categories are in scope |
| `category_deny` | `[]` | Categories excluded |
| `exclude_url_re`, `exclude_title_re` | none | Regexes that exclude an item |
| `content_selectors` | `generic` | CSS selectors for the article body, first match wins; `generic` lets the renderer find it |
| `hide_selectors` | `[]` | CSS selectors removed before rendering |
| `date_text_selector` | none | Element whose text holds the date, when the page has no date metadata |
| `byline_author` | `true` | Put the feed's author in the PDF byline |
| `file_prefix` | the slug | Prefix of the PDF file name |
| `slug_from_id` | `false` | Name the PDF from the longest numeric URL segment |
| `resolve_redirect_hosts` | `[]` | Redirector hosts whose links are resolved to the article URL |
| `no_content_is_transient` | `false` | Treat "no usable article" from the renderer as transient, not as a PDF-less Report |
| `render_headers` | `{}` | Extra request headers for the renderer's page load (for example a User-Agent) |
| `skip_if` | none | `members_only_paywall` (Ghost members-only posts), or a regex matched against element class attributes on the article page |
| `confidence` | `50` | Report confidence |
| `tlp` | `TLP:CLEAR` | Marking definition for the Report and its file |
| `report_type` | `open-source-reporting` | Report type when no classifier answers |
| `stale_after_days` | `AGG_STALE_AFTER_DAYS` | Per-source stale threshold |

`discovery_config` by mode:

| Mode | Keys |
|---|---|
| `feed` | none |
| `sitemap` | `url_re` (article URL filter), `child_re` (child sitemap filter in an index), `children` (newest children read, default 1), `child_order` (`lastmod`, else the last-numbered children are taken as newest), `max_items` (default 200) |
| `listing` | `link_re` (required; href filter), `max_items` (default 200) |
| `json` | `link` (required; a `str.format` template over the record's fields), `items` (dotted path to the record list), `title`, `date`, `description` (field paths) |

### Profile kinds in the shipped registry

- **Discovery:** 144 feed, 3 listing, 2 sitemap, 1 JSON API. 13 profiles read more than one
  source URL.
- **Poll interval:** 117 hourly, 28 every 30 minutes, 5 every 15 minutes (the busiest news
  sites).
- **Politeness:** 128 at 3 s between items, 10 at 2 s; 11 longer (5 to 30 s), and one at
  420 s from that site's robots.txt crawl delay.
- **Scope:** 41 profiles filter by category and 67 by URL or title regex, to drop
  sections outside the source's scope. 8 profiles have no age limit.
- **Rendering:** 78 have site content selectors; 72 use `generic`. 6 send their own
  User-Agent through `render_headers` (sites that challenge the renderer's default one).
  One uses `skip_if: members_only_paywall`. One resolves redirector links. 3 read the date
  from page text. One treats "no content" as transient. 3 name PDFs from a numeric id.
- Every shipped profile uses TLP:CLEAR, confidence 50 and `open-source-reporting`.

### Adding a source

1. Add an entry with at least `name`, `author_name`, `feed_urls` and `allowed_hosts`. Set
   `request_delay` to the site's robots.txt crawl delay, and `author_description`.
2. Start it with `enabled: false` and vet it first: paywall or registration wall, scope,
   and overlap with other connectors that import the same publisher.
3. Run it once with `AGG_DRY_RUN=true` and read the `DRY-RUN would create` lines.
4. Set `enabled: true` and restart the container. No rebuild.

A new kind of site quirk needs a new profile option in the engine, with tests, not a
per-source branch.

### Disabling a source

Set `enabled: false` and restart. Its status entry says `disabled`. Reports it already
wrote stay.

## Deploying

1. Put the folder next to the shared `microservices/` folder. The compose file mounts it
   read-only at `/microservices`. The PDF renderer service must be reachable at
   `PDF_RENDERER_URL`.
2. Use one OpenCTI service account for all sources, in the group used for connectors.
3. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
4. The compose file mounts `./sources.yml` read-only at `/app/sources.yml` and a volume at
   `/data` for the status file. The image contains neither.
5. For a first deployment, run with `AGG_DRY_RUN=true`, check the logs, then turn it off.
6. `docker compose up -d --build`. Memory limit: 1 GB, `restart: always`.

## Expected volume

- **Ceilings from the budgets:** at most 120 Reports per 30-minute window across all
  sources (5,760 a day), at most 10 per source per poll, and 2 renders at a time.
- **Typical:** the number of new articles the 148 publishers post. The code sets no
  per-source estimate; the 15- and 30-minute sources are the ones polled most often.
- **First run:** each source's items from the last 30 days that are still in its feed (all
  items for the 8 sources with no age limit). Sitemap and listing sources read at most 200
  items. The budgets spread this over several windows.
- **Load on sites:** about 220 source-URL fetches an hour across the enabled sources, plus
  one render per new article. A page fetch is added only for undated or untitled items,
  for `skip_if`, for a missing summary, or for full text to classify.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Waypoint.
   - *Expect:* active, with a recent "last seen".
2. **Startup line.** Read the container log.
   - *Expect:* `WAYPOINT-V1 started: N sources running (...)` with the budgets, and no
     `not started` lines (or only for entries you know are invalid).
3. **Works per source.** Data > Ingestion > Works.
   - *Expect:* `<Source> poll` works for sources with new articles, mostly completed
     without errors.
4. **Poll and cycle lines.**
   - *Expect:* `<Source> poll (<outcome>): discovered N, in scope N, already ingested N,
     created N (N without PDF), transient N, skipped permanently N; <duration>`, and
     `Cycle: N sources polled, N Reports written (used/limit this window), render queue
     depth N`.
5. **Status file.** Read `/data/status.json` in the container.
   - *Expect:* one entry per source with `state` `running`, a recent `last_poll`,
     `last_outcome` `ok` or `idle`, and `consecutive_failures` 0. The same summary is
     published to the connector's state in OpenCTI, at most every 5 minutes.

### The data is right

6. **Spot-check a source.** Pick a publisher, open its newest article that is at least one
   `poll_interval` old, and search the title under Analyses > Reports.
   - *Expect:* exactly one Report.
7. **Report fields.**
   - *Expect:* the published date is the article's date, the author is the publisher's
     Organization, the marking is TLP:CLEAR, and there is one external reference with the
     article URL (no `utm_*` parameters).
8. **PDF.** Open the attached file.
   - *Expect:* the article text with the publisher, date and (usually) author in the byline.
     Site chrome named in `hide_selectors` is removed.
9. **Scope.** Find an item a profile excludes, such as a sponsored post or an off-topic
   category.
   - *Expect:* no Report for it.
10. **Members-only posts.** For Dark Web Informer, find a members-only post.
    - *Expect:* no Report; the log says "members-only post (public posts only)".
11. **Report type.** With a classifier configured, check recent Reports.
    - *Expect:* specific types, not only `open-source-reporting`.

### Nothing is duplicated

12. **Same URL, one Report.** Search one article URL.
    - *Expect:* one Report, even if another connector imports the same publisher with the
      same URL.
13. **Restart.** Restart the container.
    - *Expect:* the next polls show articles as "already ingested" and write none of them
      again.
14. **Dry run.** Set `AGG_DRY_RUN=true` and restart.
    - *Expect:* `DRY-RUN would create Report for <url>` lines, once per URL, and nothing new
      in OpenCTI: no works, Organizations or Reports.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Process restarts every few seconds | `sources.yml` not mounted or not valid YAML, or an invalid `AGG_*` value (see "Fatal:" in the log) |
| A source never polls | Entry invalid or `failed-start` (see its status `reason`), or `enabled: false` |
| `feed-failed` for one source | The site moved or blocks the feed; check the URL by hand |
| Stale WARNING once a day | The source has written nothing for longer than its threshold: a dead feed, a feed that redirects to a homepage, or filters that drop everything |
| Many works in error, "pdf-renderer unavailable" | The renderer is down or overloaded; rendering pauses and resumes on its own |
| Reports without a PDF from one source | The page layout changed (content selectors), or the site serves a bot challenge to the renderer |
| "None of the N items were already ingested" warning | Posts may scroll off the feed between polls; lower that source's `poll_interval` |
| "N waiting for the next cycle" on many polls | The budgets are spent; normal during a first run, otherwise consider raising them |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |

## Known limitations

- One process serves every source. A broken image or a crash loop stops all of them.
- The scheduler ticks one at a time. While a long render queue drains, no other source is
  polled, so due polls run late during a big backlog.
- Classification runs inline before each write and takes a render slot while it waits, so
  a slow classifier slows imports.
- There is no back-pressure from the OpenCTI import queue. Only the fixed budgets limit the
  write rate.
- Permanent skips and transient failure counts are kept in memory. After a restart, items
  skipped earlier are tried again.
- `last_report` in the status file is the time of the poll that wrote a Report, not the
  Report's own time. For a source with no Report since the process started, the stale check
  counts from startup.
- When the citing-Report lookup fails, an article whose earlier create failed halfway is
  treated as imported and skipped for that poll.
- Dedup matches exact URLs only. The same article under another URL (another connector,
  a different URL form) becomes a second Report.
- Only Dark Web Informer has a paywall check. Other sites with soft paywalls or teaser pages
  can yield short PDFs.
- Discovery reads only what each source exposes now (a feed's newest items, at most 200
  sitemap or listing items). There is no archive backfill, and a burst bigger than a feed
  between polls is missed.
- Sources with `max_age_days: 0` have no age limit, so their first run takes their whole
  feed (metered by the budgets).
- `discovery_config` keys other than the regexes and counts are not validated at startup.
  A wrong key name fails silently.
- Each poll is one work in OpenCTI, but the connector has a single registration and
  heartbeat, so per-source health lives in the works, the log and the status file.

## Tests

```
cd connectors/waypoint
python -m pytest -q tests        # offline; OpenCTI, renderer and sites are mocked
```

The suite covers:

- the per-source suite, run once per profile with that source's feed sample and cases:
  feed formats (RSS, Atom, broken XML), dates, link canonicalization, category, URL, title
  and age filters, site flags, sitemap, listing and JSON discovery, redirects, dedup,
  rendering, descriptions and single-item ingest;
- one test per data-model rule, through the scheduler: container-only Report, the URL-based
  id, the author resolved once, the article date, TLP on Report and file, report type,
  one external reference, graph-only dedup, one PDF, oversized and missing PDFs, the
  plain-text description, one `report.create` with `update=False`;
- the scheduler: budgets, round-robin, the renderer pause, backoff, the status file and the
  stale warning;
- dry run writes nothing;
- the members-only check;
- profile validation and defaults, and that an invalid entry disables only that source;
- startup wiring and the run loop surviving a failing tick;
- repository rules: ASCII only, no credentials or instance values, the read-only mounts;
- an equivalence check of each profile against its original per-publisher connector, where
  that connector is still in the repository.

The suite has not kept up with the registry. It was written for the original 78 profiles,
8 of them enabled. Against the current 150-profile `sources.yml` it fails:

- the count, enabled-set and two-forks tests;
- the per-source tests for the 72 newer profiles, which have no fixtures;
- the data-model tests for enabled sources with a 30-day age limit, because the test feeds
  use fixed November 2026 dates;
- the dry-run and startup tests;
- the extractor and equivalence checks for the profiles changed by hand.

The scheduler, members-only, static and validation tests pass.
