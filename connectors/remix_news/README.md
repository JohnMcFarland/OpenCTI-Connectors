# Remix News connector

Imports the migration and crime coverage of [Remix News](https://rmx.news), an English-language
Central European news site, into OpenCTI. Each article becomes one Report with a PDF of the
article attached.

- Source: the site's WordPress REST API (`/wp-json/wp/v2/posts`), public, no API key.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** migration, migrant crime, asylum, border and policing stories from Poland,
  Hungary, Germany and the wider EU, as reported by this outlet.
- **Analyst use:** tracking which incidents and claims circulate in right-wing European media,
  and how they are framed, alongside sources with other editorial lines.
- **Reliability:** the outlet is partisan, with a right-wing editorial line, and of low
  reliability. Its Reports carry confidence 30, and its author description in OpenCTI says to
  treat its reporting as unverified.
- **What it is not:** not a source of verified fact, and no entities or structured data. Only
  migration and crime coverage is imported, not the whole site.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships of its own.
- **Lower confidence by design.** The source's reliability is low, so its Reports start below
  the kit default and better sources can outrank them.
- **REST, not pages.** The REST listing carries the full body, so no article page is loaded at
  all: one request per 100 posts in the window.
- **Read only the window.** Each poll reads every post published inside the freshness window,
  oldest first. No cursor is kept; the Report id check makes re-reading safe.
- **Scope by any of three rules.** A post is in scope with a migration or crime category, a
  migration or crime tag, or a title match. The title rule exists because the site often files
  migrant-crime stories under its generic "article" category only. With all three rules empty,
  every post is in scope.
- **No promotions.** Sponsored content, video-only posts and static pages (by category), and
  newsletter, subscription, donation and podcast posts (by a title/slug rule) are skipped.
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

1. Reads the REST API for every post published in the last `CONNECTOR_MAX_AGE_DAYS` days, oldest
   first, 100 per request, `CONNECTOR_REQUEST_DELAY` seconds between pages. A failure on the
   first page skips the poll; a later page failure keeps the pages already read.
2. Keeps the posts in scope: a category in `REMIX_NEWS_CATEGORY_IDS`, a tag in
   `REMIX_NEWS_TAG_IDS`, or a title matching `REMIX_NEWS_TITLE_SCOPE`.
3. Skips posts with no title, promotion posts, posts with no link or no usable date, stale
   posts, posts with neither body nor excerpt, and posts already in OpenCTI.
4. Sends the post body from the REST listing to the shared `pdf-renderer` for a PDF. A body
   under 200 characters of text gives a summary PDF with the note "Article body not available
   from source."
5. Writes the Report with the PDF attached and queues a classify job. Then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds (6 hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title |
| Published | `date_gmt` (else `modified_gmt`), UTC |
| Description | The excerpt, else the SEO description; plain text, at most 2,000 characters |
| Author | Organization "Remix News" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 30 |
| External reference | The article URL (source name "Remix News", description "Source article on rmx.news") |
| File | `remixnews-<slug>.pdf`, where the slug is the last URL path segment |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| REST error on the first page | The poll is skipped; the next poll tries again. |
| REST error on a later page | The posts already read are used. |
| Invalid `REMIX_NEWS_TITLE_SCOPE` or `REMIX_NEWS_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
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
| `CONNECTOR_NAME` | `Remix News` |  |
| `CONNECTOR_SCOPE` | `remix_news` |  |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls (6 hours) |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between REST pages and between articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written, once per poll interval, and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate, and the REST date window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `30` | Lower than the kit default of 50: a partisan, low-reliability outlet |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and on the file |
| `REPORT_AUTHOR_NAME` | `Remix News` | Author Organization |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier tries when it answers with a fallback |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume) |
| `REMIX_NEWS_BASE_URL` | `https://rmx.news` | Site root |
| `REMIX_NEWS_CATEGORY_IDS` | `1,1751,104989,104279` | Scope categories (crime, migration, migrant crisis, illegal migrants); empty = rule off |
| `REMIX_NEWS_TAG_IDS` | see `config.yml` | Scope tags (migrant crime, migrant crisis, illegal migrants, immigration, organized crime, crime and similar); empty = rule off |
| `REMIX_NEWS_TITLE_SCOPE` | see `config.yml` | Case-insensitive title regex for migration and crime words; `off` or empty = rule off |
| `REMIX_NEWS_PROMO_EXCLUDE` | `newsletter\|subscribe\|subscription\|donat(e\|ion)\|podcast\|sponsored` | Title/slug regex for promotion posts; `off` or empty = rule off |

The promotion categories (sponsored content, featured and main video, static pages) are fixed in
`main.py`, not a setting.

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

- **Each poll:** all posts of the last 7 days are listed (one request per 100). Only new
  in-scope posts are rendered and written.
- **Per day:** the site's migration and crime stories, typically several.
- **First run:** in-scope posts from the last 7 days only.
- **Load on the site:** a few REST requests per poll; no article pages.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Remix News.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "Remix News poll" work per poll interval, completed with a line such as "Run
     complete: N created ..., M already present, K stale/undated, 0 refused by renderer".
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup, "REST endpoint reachable: N posts site-wide; window 7 days;
     confidence 30"; each poll, a "Fetched N items; ..." line with the counts.
   - *Problems:* "REST endpoint ... unreachable", "listing page 1 returned HTTP ...", or
     "pdf-renderer unavailable".

### The data is right

4. **Fresh articles arrive.** Open a recent migration or crime story on rmx.news, at least one
   poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is "Remix
     News", the confidence is 30, the marking is TLP:CLEAR and the external reference is the
     article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text.
7. **Scope.** Find a recent Remix News story on an unrelated topic (for example economics).
   - *Expect:* no Report for it, unless its title happens to match the title rule.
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
| Fetched items but "0 in scope" for days | Category or tag ids changed on the site |
| Many off-topic Reports | The title rule is too broad for current headlines |
| Every poll is skipped | The REST API is blocked or moved |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: posts older than the window at first run are never imported.
- The category and tag ids are the site's own numbers. If the site renumbers its taxonomy, scope
  silently narrows to the title rule.
- The title rule is broad (words such as "court", "attack", "police", "border"), so some
  off-topic political stories are imported.
- The REST `after` filter is in site-local time with no margin, so a post right at the window
  edge can be missed; it would be gated as stale anyway.
- If the PDF upload fails after the Report is created, the Report stays without a PDF. Later
  runs see it as present and do not retry the file.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the REST API, writes nothing
```

The tests cover:

- the lower default confidence;
- the helpers (HTML stripping, slug, id lists, dates);
- scope by category, tag or title;
- the promotion filter;
- the article fields and the skip reasons;
- the windowed fetch across pages with scope, and a fetch failure;
- one item end to end.
