# Brookings Institution connector

Imports new articles from the [Brookings Institution](https://www.brookings.edu), a US public
policy research organization, into OpenCTI. Each article becomes one Report with a PDF of the
article attached.

- Source: the Brookings WordPress REST API, post type `article` (`/wp-json/wp/v2/article`),
  public, no account needed. The live article page is never loaded.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** policy research and commentary across foreign policy, defense and security,
  economics, governance, technology and global development. All topics are kept by default and
  can be narrowed by topic id.
- **Analyst use:** keeps a searchable, dated record of what a major think tank published and
  when. This is useful for:
  - background and expert framing on policy questions;
  - timelines ("when did Brookings first write about this?");
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** articles change or move. The attached PDF is the article as it stood when
  imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured data. Podcasts and videos are not
  imported. It is open-source analysis for reading, search and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships of its own.
- **Read the API, not the website.** The REST API returns the article body as structured
  content, so no browser and no page scraping are needed. The body is the HTML of the
  `layout_wysiwyg` blocks in `acf.page_layout`, because `content.rendered` is empty on this
  site. Images, related-content and author blocks are left out.
- **List cheaply, then fetch in full.** A light listing pass (`_fields`) reads only what the
  filters need for every article in the window. Only the articles that pass are re-fetched
  for their full content.
- **Filter topics on the client.** The site ignores server-side topic filters, so topic ids are
  read from `acf.helper_taxonomies.topics` and matched locally.
- **The window replaces a cursor.** Each poll reads only the articles published inside the
  freshness window (`CONNECTOR_MAX_AGE_DAYS`), oldest first. Older articles could never pass
  the kit's freshness gate anyway, and the Report id check makes re-reading the window safe. So
  no state is kept.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI
  is skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only what is specific to Brookings.

## What it does

On every poll the connector:

1. Lists every article published inside the window (default 7 days), oldest first, 100 per
   request, `CONNECTOR_REQUEST_DELAY` seconds between requests. A failure on the first page
   skips the poll; a failure on a later page keeps the pages already read.
2. Keeps the articles in the topic scope (all topics unless `BROOKINGS_INSTITUTION_TOPIC_IDS`
   is set).
3. Re-fetches each kept written article on its own for the full content. Podcasts and videos
   are not re-fetched.
4. Skips the following:
   - podcasts and videos (by `acf.details.article_parent_type` or the `article-type-podcast`
     and `article-type-video` classes);
   - articles whose full re-fetch failed (retried on the next poll);
   - entries with no ACF body (links to pieces published on other sites carry none);
   - items with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - items already in OpenCTI.
5. For each remaining article, sends the body HTML to the shared `pdf-renderer` service for a
   PDF. If the body has under 200 characters of text, the PDF is made from the description
   with the note "Article body not available from source."
6. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds before
   the next item.
7. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours by default.

At startup it probes the API once and logs the site-wide article total (non-fatal).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The article title |
| Published | `date_gmt` (else `modified_gmt`), UTC. A year before 2000 counts as no date. |
| Description | The article excerpt when the API exposes one, else the SEO description (`yoast_head_json`). At most 2,000 characters. |
| Author | Organization "Brookings Institution" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `brookings-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| First listing page fails (network, HTTP error, non-JSON) | The poll is skipped; the next poll tries again. |
| A later listing page fails | The articles already read are kept; a warning is logged. |
| HTTP 400 on a listing page | Treated as past the last page (an empty page). |
| Full re-fetch of one article fails | That article is skipped this poll and retried on the next while it is still in the window. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts, and are retried (5 minutes after an error, 30 after a classifier fallback, up to `CLASSIFY_RETRIES`). |
| Account cannot update Reports | The classify worker is not started; jobs stay queued and an error is logged. |
| TLP marking not found at start | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector. Defaults below are those in this connector's `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Brookings Institution`, `brookings_institution` | |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between API requests and between items |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and listing window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Brookings Institution` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts when it falls back |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `BROOKINGS_INSTITUTION_BASE_URL` | `https://www.brookings.edu` | Site root |
| `BROOKINGS_INSTITUTION_PER_PAGE` | `100` | Articles per listing request (1-100; out of range = 100) |
| `BROOKINGS_INSTITUTION_TOPIC_IDS` | empty | Comma-separated topic ids to keep; empty = all topics |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices` and mounts `./state` for the classify
   queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** every article published in the last 7 days is listed (one listing request per
  100 articles), and every written article in scope is re-fetched once. Only the ones not yet in
  OpenCTI are rendered and written, so after the first run a daily poll writes roughly one day
  of new articles.
- **First run:** the articles of the last 7 days.
- **Load on the site:** listing pages plus one full-article request per written article in the
  window, every poll, `CONNECTOR_REQUEST_DELAY` seconds apart.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Brookings Institution.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "Brookings Institution poll" work per poll interval, completed with 0
     errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, "REST endpoint reachable: N articles site-wide"; per poll, "Fetched N
     items; M articles in the 7-day window, K in scope (all topics)" and a "Run complete" line.
   - *Problems:* "REST endpoint ... unreachable", "listing page 1" errors, renderer errors.

### The data is right

4. **Fresh articles arrive.** Open the newest written article on brookings.edu that is at least
   one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "Brookings Institution", the marking is TLP:CLEAR and the external reference is the
     article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text without images, related-content or author boxes.
   - A PDF with only the description and "Article body not available from source" means the
     article had under 200 characters of body text.
7. **Podcasts and videos skipped.** Find a recent Brookings podcast episode.
   - *Expect:* no Report for it.
8. **Topic scope.** With `BROOKINGS_INSTITUTION_TOPIC_IDS` set, check the "in scope" count in
   the log.
   - *Expect:* lower than the window count, and only articles of those topics imported.
9. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within minutes of import.

### Nothing is duplicated

10. **Re-run.** Restart the container.
    - *Expect:* the next work writes no Reports for articles already imported ("already
      present" in the run message).
11. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a day | Container stopped or crashing at start (missing `microservices/` mount, missing marking) |
| Works complete, "0 in scope" | Topic ids set to ids no article carries |
| Many "no ACF content" skips | The site changed its page layout blocks |
| Reports without a PDF, or summary-only PDFs | pdf-renderer unreachable, or the body moved out of `layout_wysiwyg` blocks |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than the window at first run are never imported.
- The window is based on the publish date. An older article that is updated is not imported
  again.
- Every written article in the window is re-fetched on every poll, even when it is already in
  OpenCTI, because the dedup check runs after the fetch.
- Pieces published on other sites (link-only entries) are skipped because they carry no body.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the API, writes nothing
```

The tests cover:

- the topic scope, read from the ACF taxonomies;
- the podcast and video filters;
- body extraction from the `layout_wysiwyg` blocks only;
- the description and date rules;
- building an article;
- the skip reasons;
- fetching: all topics by default, topic filtering with the full re-fetch, and a failed
  listing;
- one item end to end through the kit.

The end-to-end test imports a `FakeHelper` from `microservices/test_report_connector.py`,
which is not in the published `microservices/` folder, so that one test fails until the kit's
test module is published.
