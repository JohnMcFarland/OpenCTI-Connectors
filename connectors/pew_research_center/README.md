# Pew Research Center connector

Imports new [Pew Research Center](https://www.pewresearch.org) publications on the Immigration
& Migration topic into OpenCTI. Each publication becomes one Report with a PDF of the article
attached.

- Source: the pewresearch.org WordPress REST API (`/wp-json/wp/v2`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** survey-based and demographic research on immigration: the size and makeup of
  immigrant and unauthorized populations, public opinion on immigration policy, asylum and
  border trends, and global migration. The post types read are reports, short reads, fact
  sheets, features and "Decoded" methods posts.
- **Analyst use:** keeps a searchable, dated record of what Pew published and when. This is
  useful for:
  - baseline numbers and polling to put an event or claim in context;
  - checking a figure quoted elsewhere against the original publication;
  - sourcing finished products with a citable URL, a preserved copy of the text and, for
    reports, a link to the publisher's own report PDF.
- **Why a PDF:** web pages change. The attached PDF is the article as it stood when imported,
  so a citation can still be checked later.
- **What it is not:** no structured data, and no charts as data. Interactive charts are
  removed from the PDF (see Known limitations). It is open-source reporting for reading,
  search and citation.

## Design philosophy

- **One publication, one Report.** The Report is a container for the source document. It does
  not interpret the publication or add labels, entities or relationships.
- **Read the API, not the website.** The REST API gives the full article HTML, the dates and
  the categories in structured form, so no page scraping or browser is needed. The topic RSS
  feed returns an empty body, so it is not used.
- **Scope by the whole topic tree.** The topic page on the site lists posts that carry only a
  sub-topic category. So the connector resolves the topic category (by slug) and every
  category below it on each poll, and keeps any post in that tree. The match is done on the
  connector side, because the API filters on one category at a time.
- **One Report per report.** A multi-chapter report is one top-level post plus child posts
  (chapters, appendix, methodology, acknowledgments). Only the top-level post is written, so
  a report is not split into many Reports. The publisher's own report PDF, when listed, is
  added as a second External Reference.
- **A window, not a cursor.** Each poll lists only entries published inside the freshness
  window (7 days). No cursor is kept: the Report id check makes re-reading the window safe,
  and a restart never floods the platform.
- **Skip promotions.** Webinar, livestream, newsletter, podcast, quiz and job posts are
  publisher notices, not research, and are skipped by a title and slug rule.
- **Be gentle with the CDN.** Requests are spaced by the request delay, and an HTTP 403 or
  429 (the CDN throttling a burst) is retried after 30 and then 60 seconds.
- **Kit first.** The shared kit handles everything common to Report connectors: writing,
  PDFs, report type, freshness, caps, the run loop and dry runs. This connector holds only
  what is specific to Pew.

## What it does

On every poll the connector:

1. Reads all categories (`/categories`) and resolves the topic sub-tree for
   `PEW_RESEARCH_CENTER_TOPIC_SLUG`. If the read fails, it reuses the tree from an earlier
   poll; with none, the poll is skipped.
2. For each post type in `PEW_RESEARCH_CENTER_POST_TYPES`, lists the entries published inside
   the window (REST `after=`, oldest first, light fields only, up to 20 pages of 100).
3. Keeps the entries in the topic tree, sorted by date.
4. Re-fetches each top-level, non-promotion entry for its full content and report materials.
   Chapters and promotions are not re-fetched, but stay in the list so the log counts them.
5. Skips the following:
   - child posts (`report chapter`);
   - promotion posts matching `PEW_RESEARCH_CENTER_PROMO_EXCLUDE`;
   - entries whose full fetch failed (retried next poll);
   - entries with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - entries already in OpenCTI.
6. For each remaining entry, removes scripts, styles, iframes, forms and templates from the
   article HTML and sends it to the shared `pdf-renderer` service (`POST /render/html`). If
   the article has under 200 characters of text, the PDF is made from the excerpt with the
   note "Article body not available from source."
7. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds.
8. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title |
| Published | `date_gmt` (UTC), else `modified_gmt` |
| Description | The excerpt as plain text, at most 2,000 characters |
| Author | Organization "Pew Research Center" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External references | The article URL; plus the report PDF on pewresearch.org, when the entry lists one in `report_materials` |
| File | `pew-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Categories cannot be read | The topic tree from an earlier poll is reused; with none, the poll is skipped. |
| Topic slug not found | Logged as an error; the poll is skipped. |
| HTTP 403 or 429 from the API | Retried after 30 s, then 60 s; then treated as a failure. |
| The first post type cannot be listed | The poll is skipped. |
| A later post type cannot be listed | Logged; the poll goes on with the types already read. |
| One entry's full fetch fails | That entry is skipped this poll and retried next poll. |
| PDF renderer down or busy | The run stops at that entry and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That entry is skipped this poll and tried again next poll. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Invalid `PEW_RESEARCH_CENTER_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| The TLP marking cannot be found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between API requests and between entries |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate, and the listing window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Pew Research Center` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `PEW_RESEARCH_CENTER_BASE_URL` | `https://www.pewresearch.org` | |
| `PEW_RESEARCH_CENTER_TOPIC_SLUG` | `immigration-migration` | Category slug of the topic; the topic and every category below it are in scope |
| `PEW_RESEARCH_CENTER_POST_TYPES` | `posts,short-read,fact-sheet,feature,decoded` | REST post types to list, comma-separated |
| `PEW_RESEARCH_CENTER_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on title and URL slug; `off` turns it off; empty = the default |

`CONNECTOR_MAX_AGE_DAYS` is read from the environment only. A value of 0 or less means 7.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`, and the `pdf-renderer` service must be
   on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. The compose file mounts `./state` at `/state` for the classify queue.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** only the entries published in the last 7 days, across five post types,
  filtered to the topic tree. The topic is one of many on the site, so a typical poll writes
  zero or a few Reports.
- **First run:** only publications from the last 7 days.
- **Load on the site:** one categories listing (a few pages), one listing per post type, and
  one full-entry request per in-topic, top-level entry in the window, all spaced by the
  request delay. No article page is loaded; the renderer works from the API's HTML.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Pew Research Center.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "Pew Research Center poll" work per poll interval, completed with 0
     errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, `REST endpoint reachable: topic 'immigration-migration' has N
     categories`. Each poll: `Fetched N items; M entries in the 7-day window, K in topic ...`
     and a `Run complete` line.
   - *Problems:* repeated `returned HTTP 403` or `429`, `Topic category ... not found`, or
     renderer errors.

### The data is right

4. **Fresh publications arrive.** Open the newest item on the Immigration & Migration topic
   page that is at least a day old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the post's date, the author is
     "Pew Research Center", the marking is TLP:CLEAR and the external reference is the
     article URL.
6. **Report PDF reference.** For a full report (not a short read), open its external
   references.
   - *Expect:* a second reference to the report PDF on pewresearch.org, when the site offers
     one.
7. **PDF.** Open the attached file.
   - *Expect:* the article text, readable. Charts that are scripts or embeds are missing.
   - A PDF with only the excerpt and "Article body not available from source." means the API
     returned under 200 characters of body.
8. **Chapters not split.** Open a multi-chapter report on the site.
   - *Expect:* one Report for the report, none for its chapters.
9. **Promotions skipped.** Find a webinar or newsletter post on the topic.
   - *Expect:* no Report for it.
10. **Report type.** With a classifier configured, check a Report from the last day.
    - *Expect:* a specific type rather than only `open-source-reporting`, within a few
      minutes of import.

### Nothing is duplicated

11. **Re-run.** Restart the container.
    - *Expect:* the next work writes no Reports for publications already imported.
    - Searching one title still returns exactly one Report.
12. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write (and skip reasons such as `report chapter`) and
      changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a day | Container stopped or crashing at start (check the log, e.g. a bad promo regex) |
| Works complete but every poll is skipped | Topic slug renamed on the site, or the API is throttling (403/429) |
| New topic publications on the site but no Reports | The post sits in a category outside the topic tree, or its post type is not in `PEW_RESEARCH_CENTER_POST_TYPES` |
| Reports with excerpt-only PDFs | The API body is empty or tiny for that post type |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- Only one topic is read. Other Pew topics need another deployment with another
  `PEW_RESEARCH_CENTER_TOPIC_SLUG`.
- No archive backfill: publications older than 7 days at first run are never imported.
- Interactive charts and embedded figures are removed with the scripts and iframes, so the PDF
  can lack the charts a publication relies on.
- Only the report PDF is linked, not attached; the Report's PDF is the web article.
- Each poll re-fetches the full entry for every in-topic, top-level entry in the window, even
  ones already imported, because the Report id check runs after the fetch.
- At most 20 pages of 100 entries are listed per post type per poll.
- In the run summary, chapter, promotion and failed-fetch skips are counted under
  "stale/undated".

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live API, writes nothing
```

The tests cover:

- the topic tree and the scope match;
- the helpers (dates, titles, slugs, post types, report PDF link);
- the promotion rule, and refusing to start on a bad regex;
- the skip reasons and the article build;
- the fetch: keeping in-topic entries and re-fetching only top-level ones;
- fetch failures;
- one entry end to end.

The end-to-end test imports helpers from `microservices/test_report_connector.py`, which is not in the published `microservices/` folder. On a clean checkout that one test fails with an import error; the others pass.
