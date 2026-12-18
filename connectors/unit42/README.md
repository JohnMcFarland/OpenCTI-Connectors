# Unit 42 connector

Imports posts from the [Unit 42](https://unit42.paloaltonetworks.com) research blog of Palo
Alto Networks into OpenCTI, by default from the Threat Research category. Each post becomes
one Report with a PDF of the live article page attached.

- Source: the blog's paginated category RSS feed
  (`/category/<category>/feed/`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Not built on the shared connector kit. It uses the shared `microservices/` package for the
  PDF renderer client and the report-type classifier.

## Expected utility

- **Coverage:** vendor threat research: malware analysis, threat actor and campaign reports,
  vulnerability exploitation, cloud and identity attacks. Threat Research is the umbrella
  technical category and largely includes the narrower ones (Malware, Ransomware and others).
- **Analyst use:**
  - primary vendor reporting on named actors, malware families and campaigns;
  - the IOC sections, kept in the PDF, for a downstream extractor or a manual check;
  - timelines and citable sourcing for finished products.
- **Why a PDF:** posts are updated and pages move. The PDF is the post as it stood when
  imported.
- **What it is not:** no indicators, entities or relationships. It is a harvester: Reports and
  PDFs only. Entity and IOC extraction is left to processing downstream.

## Design philosophy

- **Container only.** The connector creates Reports and nothing else. Extraction from the
  article body is a separate downstream step. This keeps the connector purely additive and
  stops it from adding wrong objects to the graph.
- **The category feed is the surface.** The site's WordPress REST API is blocked (HTTP 403 even
  to a browser User-Agent). The category RSS feed and the article pages are reachable, and the
  feed is filtered to the category on the server and paginated.
- **Page 1 is the bare feed URL.** `?paged=1` returns an empty body, so page 1 is always
  `/feed/` and pages 2 and up are `/feed/?paged=N`.
- **No cursor, graph dedup only.** A newest-first feed shifts every time a post is published,
  so a saved position would drift. The corpus is small (about 900 posts), so the connector
  re-walks the whole feed each run. The Report id (`uuid5` of the post URL) is checked before
  rendering, and existing Reports are skipped. The same forward walk serves as the first
  backfill and as the steady state.
- **Crash-safe writes.** For a new post the External Reference is created first, then the
  Report with its fixed id, then the PDF. The existence check keys on the Report id, so a crash
  anywhere leaves the post "not done" and the next run completes it.
- **Configurable scope.** Widening or narrowing the scope is one setting (`UNIT42_CATEGORY`),
  not a code change.
- **Polite.** The site's robots.txt disallows only `/wp-admin/` and sets no crawl delay. The
  connector still waits 3 seconds between posts and between feed pages, and uses a browser
  User-Agent because the site's edge blocks non-browser clients.

## What it does

On every run the connector:

1. Opens a work record "Unit 42 enumeration run".
2. Reads feed page 1, then 2, 3 and on, 15 items per page, newest first, until a page returns
   HTTP 404 (the end of the list) or `UNIT42_MAX_PAGES` (500) is reached.
3. For each item, reads the title, the description (HTML removed, plus the WordPress line
   "The post ... appeared first on Unit 42."), the publication date (`pubDate`) and the link.
4. Skips the item when its Report already exists.
5. Sends the post URL to the `pdf-renderer` service, which loads the live page and extracts
   the article with its generic (readability) mode.
6. Asks a report-type classifier, when one is configured, using the title and the excerpt.
7. Writes the Report and attaches the PDF, then waits `UNIT42_REQUEST_DELAY` seconds.
8. Stops early at `UNIT42_MAX_REPORTS` new Reports, closes the work record with a summary, and
   sleeps `UNIT42_POLL_INTERVAL` seconds (86400, 24 hours).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title, HTML removed (the link when empty) |
| Published | The feed `pubDate`, in UTC. An item without a usable date gets the ingestion time and a warning. |
| Description | The feed excerpt, HTML and the WordPress trailer removed |
| Author | Organization "Unit 42" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The post URL, "Source article on unit42.paloaltonetworks.com" |
| File | `unit42-<slug>-live.pdf`; none when the renderer finds no usable article |
| Report type | The classifier's answer when `CRUCIBLE_COLLECTOR_URL` is set, else `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, post URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| A feed page unreachable, non-200 (other than 404), empty or unparseable | The run ends at that page; the next run starts again from page 1. |
| HTTP 404 on a feed page | Normal end of the list. |
| `UNIT42_MAX_PAGES` reached without a 404 | A warning asks to check the pagination. |
| PDF renderer unavailable | The run ends; that post and the rest are retried next run. |
| Renderer finds no usable article | The Report is written without a PDF and a warning is logged. |
| Classifier unset, unreachable or slow | The Report gets `open-source-reporting`. No warning is logged. |
| An unexpected error during a run | Logged; the connector sleeps and runs again next interval. |
| TLP marking not found at startup | The connector refuses to start. |
| Feed unreachable at startup | Logged as an error; the connector starts anyway. |

## Settings

Environment variables override `config.yml` (section `unit42`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Unit 42`, `unit42` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `UNIT42_BASE_URL` | `https://unit42.paloaltonetworks.com` | Blog base URL |
| `UNIT42_CATEGORY` | `threat-research` | WordPress category slug to read |
| `UNIT42_POLL_INTERVAL` | `86400` | Seconds between runs |
| `UNIT42_REQUEST_DELAY` | `3` | Seconds between posts and between feed pages |
| `UNIT42_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `UNIT42_MAX_PAGES` | `500` | Safety bound on feed pages per run |
| `UNIT42_CONFIDENCE` | `50` | |
| `UNIT42_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `UNIT42_TLP` | `TLP:CLEAR` | Must exist on the platform |
| `UNIT42_AUTHOR_NAME` | `Unit 42` | Author Organization name |
| `PLAYWRIGHT_NAV_TIMEOUT` | `60000` | Read but not used (left from an earlier in-process browser) |
| `UNIT42_RENDER_RETRIES` | `3` | Read but not used: each post is rendered once per run |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service (read by the shared client) |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder. The connector imports it at
   start and does not run without it. The committed `docker-compose.yml` does not mount it, so
   the override must mount `../microservices` read-only at `/microservices`.
2. The `pdf-renderer` service must be on the same Docker network.
3. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID`, the `microservices/` mount and, if used,
   `CRUCIBLE_COLLECTOR_URL` and `PDF_RENDERER_URL`.
4. Start with `UNIT42_MAX_REPORTS=3`, check three Reports and their PDFs, then set it to `0`
   for the full backfill. The backfill is resumable: dedup skips what is already in.
5. Memory limit: 2 GB in the template. No browser runs in this container any more, so it can
   be lowered.

## Expected volume

- **Backfill:** the whole category. When the connector was written, Threat Research had about
  61 feed pages, about 915 posts. The 3-second delay alone adds about 45 minutes; the render
  time of each post comes on top.
- **Each daily run after that:** the posts published since the last run. The source publishes
  a handful of posts a week.
- **Every run, even when nothing is new:** all feed pages (about 61 requests, 3 seconds apart)
  and one OpenCTI id check per post (about 915).

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Unit 42.
   - *Expect:* active, with "last seen" within a day.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "Unit 42 enumeration run" per day, completed, with "N created (M without
     PDF), K already present".
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Page N: 15 items." lines and "Reached end of feed at page N."
   - *Problems:* "fetch failed; ending cycle", "pdf-renderer unavailable" or the max-pages
     warning.

### The data is right

4. **A recent post.** Take the newest post in Threat Research that is at least a day old.
   Search its title under Analyses > Reports.
   - *Expect:* exactly one Report, author "Unit 42", TLP:CLEAR, published on the post's date.
5. **PDF.** Open the attached file.
   - *Expect:* the full article, including any IOC section, without site navigation.
6. **Description.** Check the description.
   - *Expect:* the excerpt only, without "appeared first on Unit 42".
7. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next run counts every post as "already present" and creates none.
9. **One post, one Report.** Search one post URL under the External References.
   - *Expect:* one reference, cited by one Report.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits with an import error | The `microservices/` folder is not mounted |
| Runs end at page 1 | The feed is blocked or returning an empty body |
| Runs reach the max-pages warning | The feed no longer returns 404 past the last page |
| Many Reports without a PDF | The renderer's generic extraction no longer finds the article |
| Reports dated at the ingestion time | The feed's `pubDate` was missing or unparseable |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable (failures are not logged) |

## Known limitations

- **Undated items get the ingestion time.** Unlike the other article connectors, an item
  without a usable `pubDate` is written with the time of import instead of being skipped.
- **The whole feed is re-walked every run.** About 61 page requests and 915 id checks a day,
  even when nothing is new.
- **No freshness gate.** The first run imports the whole category.
- **One render attempt.** `UNIT42_RENDER_RETRIES` and `PLAYWRIGHT_NAV_TIMEOUT` are read but not
  used; a renderer failure simply leaves the post for the next run.
- **The classifier sees only the excerpt,** not the article text, and its failures are not
  logged. The type is chosen once; there is no background retry.
- **Reports are written with `update=True`,** so a repeated write of the same id updates the
  Report rather than being refused.
- **The compose template is incomplete.** It does not mount `microservices/` and does not list
  `PDF_RENDERER_URL` or `CRUCIBLE_COLLECTOR_URL`.
- **IOCs stay inside the PDF.** About 40% of posts carry an inline IOC section, but nothing is
  extracted.
- **Notes for a downstream extractor**, from a review of posts from 2014 to 2026:
  - IOC sections sit under a heading containing "indicator" ("Indicators of Compromise"); many
    posts (vulnerability disclosures, announcements) have none, and that is normal.
  - The markup varies by era: bulleted lists (2025-26), HTML tables (2021-23), inline
    paragraphs (2015-16).
  - Defanging is regular: `[.]` -> `.`, `hxxp` -> `http`, `[:]` -> `:`.
  - A whole-page scan picks up hashes and CVEs from neighboring articles, so extraction must
    be bounded to the article body (`section blog-contents` up to `be-related-articles`) and,
    within it, to the IOC heading.
  - ATT&CK technique tables appear in only a small share of posts. Tags include non-entities
    such as "obfuscation", so they are not a reliable source of entity names.
- **No tests.**

## Tests

There are no tests in this folder. Check it with a bounded run (`UNIT42_MAX_REPORTS=3`) as
described in Deploying and Analyst checks.
