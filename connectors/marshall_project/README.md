# The Marshall Project connector

Imports new articles from [The Marshall Project](https://www.themarshallproject.org), a
nonprofit, nonpartisan newsroom covering the US criminal justice system, into OpenCTI. Each
article becomes one Report with a short PDF attached.

- Source: the public RSS feed (`/rss/recent.rss`), no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** policing, prisons and jails, courts and sentencing, immigration detention,
  the death penalty and criminal justice policy in the US.
- **Analyst use:** keeps a searchable, dated record of what the outlet reported and when.
  This is useful for:
  - background on justice-system issues, places and institutions;
  - timelines ("when was this first reported?");
  - finding the article: each Report links to the full piece on the publisher's site.
- **What the PDF holds:** the author, the one-sentence summary and the lead-image caption,
  with the note "Article body not available from source." The full text stays on the
  publisher's site (see Known limitations).
- **What it is not:** no indicators and no structured threat data. It is open-source
  reporting for search and citation. Entity extraction, if wanted, is left to enrichment
  downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not interpret the article or add labels, entities or relationships of its own.
- **Feed only, no page loads.** The site answers automated article-page requests with a
  browser challenge, so the connector never requests article pages. Everything it writes
  comes from the feed, which costs one request per poll.
- **A summary PDF, still a PDF.** Every Report gets the kit's summary-fallback PDF, so all
  kit connectors have the same shape and a citation always has a preserved record of what
  the feed said.
- **Everything by default, narrowed on request.** The feed carries no topic tags, so all
  articles are kept. `MARSHALL_PROJECT_INCLUDE` narrows the scope with one regex when only
  some coverage is wanted (for example immigration).
- **Publisher announcements are not reporting.** Staff hires, newsletters, donation drives,
  sponsored-content programs and events are skipped by a default rule.
- **Bad settings fail closed.** An invalid regex in either rule stops the connector at start
  with a clear message, rather than silently importing everything.
- **Recent only.** A freshness gate (7 days) keeps the connector to new reporting. There is
  no archive backfill, so a first run or a restart never floods the platform.
- **Idempotent.** The Report id is derived from the article URL. An article already in
  OpenCTI is skipped before any PDF is made.
- **Kit first.** The shared kit handles everything common to Report connectors: writing,
  PDFs, report type, freshness, caps, the run loop and dry runs. This connector holds only
  what is specific to the source.

## What it does

On every poll the connector:

1. Fetches the RSS feed with a browser User-Agent (one request, no pagination).
2. Skips the following, in this order:
   - publisher announcements matching `MARSHALL_PROJECT_PROMO_EXCLUDE` (on the title and the
     URL slug, hyphens read as spaces);
   - items outside `MARSHALL_PROJECT_INCLUDE`, when it is set (matched on the title, summary,
     image caption and slug);
   - items with no link, no date, or a date older than `CONNECTOR_MAX_AGE_DAYS`;
   - items already in OpenCTI (looked up by Report id).
3. For each remaining item, it builds the description ("By <author>." + summary +
   "Image: <caption>") and sends it to the shared `pdf-renderer` service
   (`POST /render/html`). With no article body, the kit always uses its summary fallback.
4. Writes the Report with the PDF attached, queues it for the report-type classifier (when
   configured), then waits `CONNECTOR_REQUEST_DELAY` seconds before the next item.
5. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 6 hours by default.

Each poll is one OpenCTI work item, "The Marshall Project poll".

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The article title (the URL when there is none) |
| Published | The feed's published date, else its updated date (UTC) |
| Description | `By <author>. <summary> Image: <caption>`, each part only when present. At most 2,000 characters. |
| Author | Organization "The Marshall Project" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `marshall-project-<slug>.pdf`: title, byline, description and the note "Article body not available from source." |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable, HTTP error, or unparseable with no entries | The poll is skipped; the next poll tries again. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped. |
| Classifier service down or erroring | The Report keeps `open-source-reporting`. The job waits in `/state/classify-queue` (survives restarts) and is retried every 5 minutes. |
| Connector account cannot update Reports | Logged at start; the classify worker does not start and jobs stay queued. |
| Invalid `MARSHALL_PROJECT_INCLUDE` or `MARSHALL_PROJECT_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| TLP marking not found at startup | The connector refuses to start. |
| Feed unreachable at startup | Logged; the connector starts anyway and retries each poll. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `The Marshall Project`, `marshall_project` | |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between items |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `The Marshall Project` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier answers with its own fallback, 30 minutes apart |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `MARSHALL_PROJECT_BASE_URL` | `https://www.themarshallproject.org` | |
| `MARSHALL_PROJECT_FEED_PATH` | `/rss/recent.rss` | |
| `MARSHALL_PROJECT_INCLUDE` | empty | Scope regex (case-insensitive) on title, summary, caption and slug; empty = all articles |
| `MARSHALL_PROJECT_PROMO_EXCLUDE` | empty = built-in rule | Promotion regex on title and slug; `off` turns it off |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   `pdf-renderer` service must be on the same Docker network. `docker-compose.yml` mounts
   `microservices/` read-only and `./state` for the classify queue.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** at most the items in the feed (its size is set by the publisher). Usually
  only the articles published since the previous poll are new.
- **Rate:** the outlet publishes a few articles a day, so a typical poll writes a handful of
  Reports.
- **First run:** only articles from the last 7 days.
- **Load on the site:** one feed request per poll. Article pages are never requested.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > The Marshall Project.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs opencti-connector-marshall-project`.
   - *Expect:* at startup "Feed reachable at ...: N items"; per poll a "Fetched N items; X
     promotion, Y out of scope" line and a "Run complete" line.
   - *Problems:* repeated "Failed to fetch feed" or renderer errors.

### The data is right

4. **Fresh articles arrive.** Open the newest article on themarshallproject.org that is at
   least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "The Marshall Project", the marking is TLP:CLEAR and the external reference is the
     article URL.
   - The description starts "By <author>." and ends with the image caption when there is one.
6. **PDF.** Open the attached file.
   - *Expect:* the title, byline and description, and the note "Article body not available
     from source." This is the designed output, not a failure.
7. **Announcements skipped.** Find a staff-hire, newsletter or donation post in the feed.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within a few minutes
     of import.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for articles already imported ("already
     present" in the run line).
   - Searching one article title still returns exactly one Report.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a poll interval | Container stopped or crashing at start (check the log, e.g. a bad regex) |
| Works complete, but no new Reports while the site has new articles | Feed blocked or format changed, an `INCLUDE` rule that is too narrow, or dates the gate cannot parse |
| Works stop early with "pdf-renderer unavailable" | Renderer down or overloaded |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- The article body is never captured. The PDF holds only the feed's author, summary and
  image caption; the full text must be read on the publisher's site.
- No archive backfill: articles older than 7 days at first run are never imported.
- Only the one feed is read. Articles that never appear in it are missed.
- If the feed covers less time than one poll interval, articles can drop off between polls.
  Shortening `CONNECTOR_POLL_INTERVAL` avoids this.
- The classifier sees only the summary, not the article, which limits how specific the
  report type can be.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live feed, writes nothing
```

The tests cover:

- feed parsing (title, date, summary and caption);
- a good and a failed feed fetch;
- the promotion and scope rules;
- the article built from the feed, using the summary fallback;
- one item end to end. This test imports a kit test helper
  (`microservices/test_report_connector.py`) that is not in the published `microservices/`
  folder, so it fails until that file is added. The other four tests pass.
