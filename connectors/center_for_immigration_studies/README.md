# Center for Immigration Studies connector

Imports publications and blog posts from the [Center for Immigration Studies](https://cis.org)
(CIS), a Washington, D.C. research organization, into OpenCTI. Each article becomes one Report
with a PDF of the article attached.

- Source: the cis.org XML sitemap (`/sitemap.xml`, a sitemap index) and the article pages,
  public.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** US immigration policy and enforcement: reports, backgrounders, op-eds,
  testimony, press releases, transcripts and the CIS blog.
- **Analyst use:** tracking the arguments, data claims and policy positions of an advocacy
  research group that favors lower immigration and stricter enforcement, alongside sources with
  other views.
- **Perspective:** CIS is a restrictionist advocacy organization, and its author description in
  OpenCTI says so. Treat its reporting as a viewpoint source, not neutral data.
- **What it is not:** no indicators, no entities and no structured data. Podcasts, videos, topic
  hubs and map index pages are not imported.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships of its own.
- **Sitemap, not feed.** The RSS feed sits behind a bot challenge that a plain HTTP client
  cannot pass; the sitemap and the article pages can be read without a browser.
- **Read only the window.** Only sitemap entries whose `lastmod` falls inside the freshness
  window are loaded. An article cannot be published after its last change, so older entries
  could never pass the gate. Entries without `lastmod` are not loaded, because the sitemap holds
  over 14,000 entries. No cursor is kept.
- **Every written piece, nothing else.** All publication types and blog posts are in scope.
  Paths of podcasts, videos, topic hubs, map indexes and site pages are excluded before any page
  is loaded. Pages that are not a full article (author profiles, listings) are skipped.
- **No self-promotion.** The publisher's fundraising, event and job posts are skipped by a
  title/slug rule, because they carry no reporting.
- **Fail safe on a partial list.** If any sub-sitemap cannot be read, the whole poll is skipped,
  so a partial list is never taken for the full one.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI
  is skipped before any PDF is made, so re-runs neither duplicate nor re-render.
- **The poll never waits on the classifier.** Reports are written with the default type. A
  background worker asks the classifier service later and replaces the type. Jobs are files on a
  volume, so they survive restarts.
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only what is
  specific to the source, so fixes in the kit reach every kit connector at once.

## What it does

On every poll the connector:

1. Reads `/sitemap.xml` and, when it is an index, up to 20 of its sub-sitemaps,
   `CONNECTOR_REQUEST_DELAY` seconds apart. Any read error skips the poll.
2. Keeps the entries whose `lastmod` date is inside the last `CONNECTOR_MAX_AGE_DAYS` days,
   oldest first.
3. Marks excluded paths (podcasts, videos, topic hubs, map indexes, site pages) without loading
   them.
4. Loads every other entry's page with a plain GET, `CONNECTOR_REQUEST_DELAY` seconds apart, and
   reads the title (`og:title`, else `citation_title`), description (`og:description`), authors
   (`citation_author`), the published date (`citation_publication_date`, else JSON-LD
   `datePublished`) and the body (the largest `.field--name-body` inside the full article).
5. Skips failed page loads, pages that are not a full article, promotion posts, undated or stale
   items, and articles already in OpenCTI.
6. Sends the cleaned body to the shared `pdf-renderer` for a PDF, with the authors on the
   byline. When the body has under 200 characters of text, the PDF is built from the description
   with the note "Article body not available from source."
7. Writes the Report with the PDF attached and queues a classify job. Then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
8. Sleeps `CONNECTOR_POLL_INTERVAL` seconds (24 hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title (the URL slug when empty) |
| Published | `citation_publication_date`, else JSON-LD `datePublished`, UTC |
| Description | The page's `og:description`, at most 2,000 characters |
| Author | Organization "Center for Immigration Studies" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name "Center for Immigration Studies", description "Source article on cis.org") |
| File | `cis-<slug>.pdf`, where the slug is the last URL path segment |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Sitemap or any sub-sitemap unreachable or malformed | The poll is skipped; the next poll tries again. |
| One article page fails | That article is skipped this poll and retried while its `lastmod` is still inside the window. |
| Invalid `CENTER_FOR_IMMIGRATION_STUDIES_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped for this run. No Report exists, so the next poll tries it again while it is inside the window. |
| An OpenCTI error while writing | The run's work is closed in error. The loop carries on at the next poll. |
| Classifier service down or erroring | The Report keeps `open-source-reporting`. The job waits in `/state/classify-queue` and is retried after 5 minutes. |
| Classifier answers with a fallback | Retried 30 minutes later, up to `CLASSIFY_RETRIES` times, then the default type stays. |
| Connector account cannot update Reports | The classify worker is not started; jobs stay queued. The log says so at startup. |
| TLP marking not found at startup | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector. `CONNECTOR_MAX_AGE_DAYS` is read from the environment only.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Center for Immigration Studies` |  |
| `CONNECTOR_SCOPE` | `center_for_immigration_studies` |  |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (24 hours) |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between sitemap pages, article pages and articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written, once per poll interval, and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate, and the sitemap `lastmod` window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` |  |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and on the file |
| `REPORT_AUTHOR_NAME` | `Center for Immigration Studies` | Author Organization |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier tries when it answers with a fallback |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume) |
| `CENTER_FOR_IMMIGRATION_STUDIES_BASE_URL` | `https://cis.org` | Site root |
| `CENTER_FOR_IMMIGRATION_STUDIES_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on the title and on the URL slug (hyphens read as spaces); `off` turns it off, empty uses the default |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices` (required) and mounts `./state` for the
   classify queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's account needs the
   right to update Reports, for the report-type step.
3. Run `python main.py --dry-run` once to see what would be written. Then start with
   `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** every sitemap entry changed in the last 7 days is loaded, including articles
  already in OpenCTI; only the new ones are rendered and written.
- **Per day:** the site's new articles and blog posts, typically a handful.
- **First run:** only articles changed and published in the last 7 days.
- **Load on the site:** the sitemap index and up to 20 sub-sitemaps, plus one page per in-window
  entry, 2 seconds apart.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Center for Immigration Studies.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "Center for Immigration Studies poll" work per poll interval, completed with
     a line such as "Run complete: N created ..., M already present, K stale/undated, 0 refused
     by renderer".
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup, "Sitemap reachable at https://cis.org/sitemap.xml: N sitemap pages";
     each poll, a "Fetched N items; ..." line with the counts.
   - *Problems:* "Failed to read sitemap ...", or "pdf-renderer unavailable".

### The data is right

4. **Fresh articles arrive.** Open a cis.org article or blog post published within the last
   week. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "Center for Immigration Studies", the marking is TLP:CLEAR and the external reference is
     the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article body with the authors on the byline.
   - A short PDF with "Article body not available from source" means the body field was not
     found.
7. **Exclusions.** Find a recent podcast episode or a donation appeal on cis.org.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, some time after import
     (the worker runs in the background).

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work counts the earlier articles as "already present" and writes no new
     Reports for them.
   - Searching one article title still returns exactly one Report.
10. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists `WOULD WRITE` or `SKIP (reason)` per item and changes nothing in
     OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Every poll is skipped | The sitemap or one sub-sitemap is failing or malformed |
| Works complete, but no new Reports while the site has new articles | The page markup changed (`article.full`, `.field--name-body`), or the citation meta tags are gone, so pages count as "not an article page" or undated |
| Many summary-only PDFs | The body field moved |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than the window at first run are never imported.
- Pages are loaded before the dedup check, so every poll reloads all in-window pages, including
  articles already imported.
- An old article edited recently enters the window, is loaded, and is then skipped as stale.
- Only the first 20 sub-sitemaps of the index are read.
- One failing sub-sitemap stops the whole poll.
- If the PDF upload fails after the Report is created, the Report stays without a PDF. Later
  runs see it as present and do not retry the file.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the sitemap and pages, writes nothing
```

The tests cover:

- the window and the date formats;
- the excluded paths;
- parsing a sitemap index and a URL set;
- parsing an article page, with the JSON-LD date fallback;
- the promotion rule and a bad promotion regex refusing to start;
- the fetch with window and exclusions, and a sub-sitemap failure;
- the skip reasons and the article fields;
- one item end to end.
