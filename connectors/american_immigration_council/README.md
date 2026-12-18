# American Immigration Council connector

Imports new research, fact sheets, blog posts and press releases from the
[American Immigration Council](https://www.americanimmigrationcouncil.org), a Washington, D.C.
nonprofit that advocates for immigrants and a more open immigration system, into OpenCTI. Each
publication becomes one Report with a PDF of the article attached.

- Source: the site's WordPress REST API (`/wp-json/wp/v2/`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** US immigration policy from an advocacy organization: research reports, fact
  sheets and local spotlights (`report`), blog posts (`blog`), and press releases, case studies
  and news analysis (`posts`).
- **Analyst use:** keeps a searchable, dated record of what the organization published and when.
  This is useful for:
  - the pro-immigration side of policy debates, alongside sources with other positions;
  - figures and fact sheets that other outlets cite;
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Read it as advocacy.** The author Organization's description in OpenCTI says the source is
  pro-immigration, so the position is visible wherever the Report is used.
- **What it is not:** no indicators and no structured threat data. It is open-source reporting
  for reading, search and citation. Entity extraction, if wanted, is left to enrichment
  downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships of its own.
- **The API, not the feed.** The site's RSS feed carries only one post type (`posts`). The REST
  API lists every type, so the connector reads one listing per post type.
- **One request is enough.** `content.rendered` holds the full article HTML, so the listing
  request carries everything; the article page is never loaded.
- **Read only the window, keep no cursor.** Each poll asks for entries published inside the
  freshness window (REST `after=`), oldest first. Anything older could never be written, so no
  cursor is needed; the Report id check makes re-reading the window safe.
- **Respect the CDN.** The site's CDN answers bursts with an HTTP 429 challenge. Requests are
  spaced 10 seconds apart by default, a 429 is retried twice (after 30 and 60 seconds), and a post
  type that still fails does not stop the others.
- **Skip the publisher's own promotions.** Impact reports, donation, gala, webinar, event and job
  posts are not reporting. They are dropped by a regex on the title and the URL slug.
- **Fail closed on a bad rule.** An invalid promotion regex stops the connector at startup
  rather than letting promotions through silently.
- **Recent only.** The freshness gate (7 days) keeps the connector to new publications. There is
  no archive backfill, so a first run or a restart never floods the platform.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI is
  skipped before any PDF is made, so re-runs neither duplicate nor re-render.
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only what is
  specific to this source.

## What it does

On every poll the connector:

1. For each post type in `AMERICAN_IMMIGRATION_COUNCIL_POST_TYPES` (default `blog,report,posts`),
   lists the entries published inside the window, oldest first, 100 per page, at most 20 pages.
   It waits `CONNECTOR_REQUEST_DELAY` seconds between pages and between post types.
2. Merges the entries (one per link) and sorts them oldest first.
3. Skips the following:
   - promotion posts (`AMERICAN_IMMIGRATION_COUNCIL_PROMO_EXCLUDE` on the title, and on the URL
     slug with hyphens read as spaces);
   - entries with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - entries already in OpenCTI.
4. For each remaining entry, removes `script`, `style`, `iframe`, `noscript` and `form` elements
   from the article HTML and sends it to `pdf-renderer`. If the text is under 200 characters,
   the PDF is made from the title and description with the note "Article body not available from
   source."
5. Writes the Report with the PDF attached, queues it for report-type classification, then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
6. Closes the work item with a summary, then sleeps `CONNECTOR_POLL_INTERVAL` seconds (24 hours by
   default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The article title (`title.rendered`), else the URL |
| Published | `date_gmt`, else `modified_gmt` (UTC); years before 2000 count as undated |
| Description | The excerpt, else the SEO description; at most 2,000 characters |
| Author | Organization "American Immigration Council", with a description that names its position |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `aic-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| HTTP 429 from the CDN | Waits 30 seconds and retries, then 60 seconds and retries once more. |
| A post type fails on its first page | That type is skipped this poll; the others are still read. |
| A later page fails | The pages already read are kept. |
| HTTP 400 (past the last page) | Treated as an empty page. |
| Every post type fails | The poll is skipped; the next poll tries again. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped; it is tried again on later polls while it is in the window. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts, and are retried. |
| Account cannot update Reports | The classify worker is not started; jobs stay queued and an error is logged. |
| Invalid `AMERICAN_IMMIGRATION_COUNCIL_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| TLP marking not found at startup | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `American Immigration Council`, `american_immigration_council` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `10` | Seconds between requests and between written Reports |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and listing window (environment only; 0 or invalid means 7) |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service (environment only) |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `American Immigration Council` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts when it falls back |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `AMERICAN_IMMIGRATION_COUNCIL_BASE_URL` | `https://www.americanimmigrationcouncil.org` | Site root; the API is under `/wp-json/wp/v2` |
| `AMERICAN_IMMIGRATION_COUNCIL_POST_TYPES` | `blog,report,posts` | REST post types to read, comma-separated |
| `AMERICAN_IMMIGRATION_COUNCIL_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on title and slug; `off` turns it off; empty means the default |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`. The `pdf-renderer` service must be on
   the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. The compose file mounts `./state` at `/state` for the classify queue.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** usually one listing request per post type (three by default), since a week of
  publications fits in one page of 100.
- **New Reports:** the publications from the previous day, usually a handful.
- **Hard cap:** 20 pages of 100 entries per post type per poll.
- **First run:** only publications from the last 7 days.
- **Load on the site:** with the 10-second delay, a normal poll takes well under a minute of
  requests, plus 10 seconds per written Report.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > American Immigration Council.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup, "REST endpoint reachable: N 'blog' entries site-wide; post types ...";
     on each poll, "Fetched N items; 7-day window: blog N, report N, posts N" and a "Run complete"
     line.
   - *Problems:* "returned HTTP 429; retrying", "failed: <type>" or renderer errors.

### The data is right

4. **Fresh publications arrive.** Open the newest item on the site that is at least one poll
   interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the item's date, the author is
     "American Immigration Council", the marking is TLP:CLEAR and the external reference is the
     article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, readable.
   - A summary-only PDF means the API returned little or no article HTML.
7. **All post types.** Check that recent blog posts, research reports and press releases all
   appear.
   - *Expect:* Reports from each type published in the last week.
8. **Promotions skipped.** Find an impact report, donation or event post on the site.
   - *Expect:* no Report for it.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for articles already imported.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container restarting at start | A bad promotion regex, `microservices/` not mounted, or the TLP marking missing |
| Repeated HTTP 429 and "failed" post types | The CDN is challenging the client; raise `CONNECTOR_REQUEST_DELAY` |
| One post type always missing | The type was renamed or removed on the site (check `AMERICAN_IMMIGRATION_COUNCIL_POST_TYPES`) |
| Summary-only PDFs | `content.rendered` is empty or very short for those entries |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: publications older than 7 days at first run are never imported.
- Embedded content (`iframe`) such as charts and videos is removed, so it does not appear in the
  PDF.
- A post edited after import is not updated; only new publications are read.
- An entry with no `date_gmt` falls back to `modified_gmt`, which can be later than the real
  publication date.
- The promotion rule may drop a real publication whose title or slug matches it (for example a
  report about donations).

## Tests

```
python -m pytest -q test_main.py      # offline; no network, no OpenCTI
python main.py --dry-run              # reads the live API, writes nothing
```

The tests cover:

- the helpers (dates, titles, descriptions, slugs, post-type parsing);
- the promotion rule;
- refusing to start on an invalid promotion regex;
- the skip reasons and the article fields;
- post types merged and sorted oldest first;
- an HTTP 429 retried, then the post type skipped;
- every post type failing;
- one item end to end.
