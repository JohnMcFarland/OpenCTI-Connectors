# The Texas Tribune connector

Imports new immigration and border articles from
[The Texas Tribune](https://www.texastribune.org), a nonprofit newsroom covering Texas
politics and policy, into OpenCTI. Each article becomes one Report with a PDF of the article
attached.

- Source: the site's WordPress REST API (`/wp-json/wp/v2/posts`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** Texas reporting on immigration and the US-Mexico border: posts in the
  Immigration category, or tagged U.S.-Mexico border, border, border security or U.S. border
  policy.
- **Analyst use:**
  - border enforcement and immigration policy in Texas, as reported locally;
  - background on events at the US-Mexico border;
  - timelines and sourcing, with a citable URL and a preserved copy of the text.
- **Why a PDF:** articles change or disappear. The attached PDF is the article as it stood
  when imported, so a citation can still be checked later.
- **What it is not:** the rest of the newsroom's coverage (state politics, education,
  health) is not imported. No structured data.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not add labels, entities or relationships.
- **Scoped by category or tag, server-side.** One REST query asks for posts in the
  configured categories OR with the configured tags (`tax_relation=OR`), so out-of-scope
  posts are never downloaded. The connector refuses to start with both lists empty, because
  it is meant to be a topic-scoped source, not the whole newsroom.
- **One source surface.** The REST API returns the full article HTML (`content.rendered`),
  so article pages are never loaded.
- **Clean body.** The audio player and its disclaimer, related-story boxes, homepage article
  lists, embedded video, file downloads, buttons, scripts and styles are removed before the
  PDF is made.
- **No promotions.** Sponsored posts (the sponsor taxonomy is set) and the publisher's own
  events, newsletters, membership and donation drives and job ads are skipped. A title and
  slug regex catches the latter. An invalid regex stops the connector at start.
- **A plain User-Agent.** The origin answers a browser-like User-Agent from a non-browser
  client with HTTP 429, and a plain self-describing one with 200, so the connector names
  itself (`opencti-connector-texas-tribune/1.0`).
- **Recent only, no cursor.** Each poll asks only for posts published inside the freshness
  window (`CONNECTOR_MAX_AGE_DAYS`, 7 days). There is nothing to remember between polls, and
  there is no archive backfill.
- **Idempotent.** The Report id is derived from the article URL. A post already in OpenCTI is
  skipped before any PDF is made, so reading the window again each poll is safe.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only the REST, scope, body and promotion parts.

## What it does

On every poll the connector:

1. Reads `/wp-json/wp/v2/posts` for posts published after now minus
   `CONNECTOR_MAX_AGE_DAYS` that are in `TEXAS_TRIBUNE_CATEGORY_IDS` or tagged with
   `TEXAS_TRIBUNE_TAG_IDS`, oldest first, 100 per page, `CONNECTOR_REQUEST_DELAY` seconds
   between pages, at most 10 pages.
2. Skips the following:
   - sponsored posts and posts matching `TEXAS_TRIBUNE_PROMO_EXCLUDE` (title or slug);
   - posts with no link, no usable date (before 2000 counts as none), or older than
     `CONNECTOR_MAX_AGE_DAYS`;
   - posts already in OpenCTI.
3. For each remaining post, cleans `content.rendered` and sends it to the shared
   `pdf-renderer` service (`POST /render/html`) with the title, author, date and URL. If the
   body has under 200 characters of text, the PDF is made from the title and description
   with the note "Article body not available from source".
4. Writes the Report with the PDF attached and queues it for classification, then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
5. Sleeps `CONNECTOR_POLL_INTERVAL` seconds (6 hours by default).

At start it reads the window once to log how many in-scope posts it holds.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title, HTML removed |
| Published | `date_gmt` (UTC) |
| Description | `By <author>.` then the excerpt, or the first 500 characters of the article when there is no excerpt. At most 2,000 characters. |
| Author | Organization "The Texas Tribune" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `texas-tribune-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| First REST page fails or returns a non-list | The poll is skipped; the next poll tries again. |
| A later REST page fails | The posts already read are used. |
| PDF renderer down or busy | The run stops at that post and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That post is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Account cannot update Reports | The classify worker does not start; jobs stay queued. |
| TLP marking not found | The connector refuses to start. |
| Both scope lists empty, or invalid promotion regex | The connector refuses to start and says why. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between REST pages and between written Reports |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and the REST window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `The Texas Tribune` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts when it falls back |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `TEXAS_TRIBUNE_BASE_URL` | `https://www.texastribune.org` | |
| `TEXAS_TRIBUNE_CATEGORY_IDS` | `14` | WordPress category ids (14 = Immigration) |
| `TEXAS_TRIBUNE_TAG_IDS` | `1779,1780,1812,1838` | WordPress tag ids (border topics); OR with the categories |
| `TEXAS_TRIBUNE_PROMO_EXCLUDE` | empty (built-in default) | Case-insensitive regex on the title and the slug (hyphens as spaces); `off` turns it off |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project.
   `docker-compose.yml` mounts it read-only at `/microservices` and mounts `./state` for the
   classify queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** the in-scope posts of the last 7 days, read in one or a few REST pages; at
  most 1,000 posts (10 pages of 100). Only posts new since the previous poll are written.
- **First run:** the in-scope posts of the last 7 days.
- **Load on the site:** a few REST requests per poll and no page loads.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > The Texas Tribune.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work every 6 hours, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "API reachable at ...: N in-scope posts in window" at start, then a cycle line
     with the window and the promotion count.
   - *Problems:* "Failed to read ...", HTTP 429 (the User-Agent was changed), renderer errors.

### The data is right

4. **Fresh articles arrive.** Open a recent immigration or border article on the site, at
   least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the description
     starts with "By <author>.", the author is "The Texas Tribune", the marking is TLP:CLEAR
     and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, without the audio player, related-story boxes or embedded
     video.
7. **Scope.** Pick a recent Texas Tribune article on another topic (for example state
   politics).
   - *Expect:* no Report for it.
8. **Promotions skipped.** Find a newsletter, membership or event post.
   - *Expect:* no Report for it.
9. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

10. **Re-run.** Restart the container.
    - *Expect:* the next work writes no Reports for posts already imported.
    - Searching one article title still returns exactly one Report.
11. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than 6 hours | Container stopped or crashing at start (empty scope, bad regex, marking not found) |
| Polls fail with HTTP 429 | The origin's bot rule; check the User-Agent |
| Works complete, but no new Reports while the site has new border stories | Category or tag ids changed on the site |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: posts older than 7 days at first run are never imported.
- Scope depends on the newsroom tagging a story with the category or one of the four tags.
  Border stories filed only under other tags are missed.
- A poll reads at most 10 pages (1,000 posts). Anything past that is dropped without a
  warning; with the default window this limit is far away.
- The promotion regex works on titles and slugs, so a news story with a word such as
  "subscribe" or "newsletter" in its title is skipped.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live API, writes nothing
```

The tests cover:

- the id-list and date helpers;
- the REST query: categories OR tags;
- refusing to start with an empty scope;
- paging and a failed page;
- removing the in-body extras;
- the promotion and sponsored rules;
- building an article from a post;
- one article end to end.

The end-to-end test imports `microservices/test_report_connector.py`, which is not in the
published repository, so that test fails until the file is added.
