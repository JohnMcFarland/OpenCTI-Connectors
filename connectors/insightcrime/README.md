# InSight Crime connector

Imports new articles from [InSight Crime](https://insightcrime.org), an investigative
journalism outlet on organized crime in Latin America and the Caribbean, into OpenCTI. Each
article becomes one Report with a PDF of the article attached.

- Source: the site's WordPress REST API (`/wp-json/wp/v2/posts`, plus `users`, `categories`
  and `tags` for names). Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** every article on the site except audio and job posts: investigative
  reporting and analysis on organized crime in Latin America and the Caribbean, such as
  criminal groups, trafficking, corruption and security policy.
- **Analyst use:** a dated record of regional crime reporting, for:
  - background on criminal groups, leaders and routes;
  - country and sector risk assessments;
  - sourcing finished products with a citable URL and a preserved copy of the text.
- **Why a PDF:** articles change or disappear. The attached PDF is the article as it stood
  when imported.
- **What it is not:** no indicators and no structured data. Podcasts, audio pieces and job
  listings are left out. Entity extraction, if wanted, is left to enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It adds no
  labels, entities or relationships. Categories and tags are written into the description so
  they are searchable, not applied as labels, because labels are kept for collection
  requirements.
- **Use the API, not the pages.** Each REST post carries its title, excerpt, dates, author,
  categories, tags, link and full article HTML, so article pages are never loaded.
- **Read only the window.** Each poll asks only for posts published inside the freshness
  window, oldest first. Older posts could never be written, so no cursor is kept; the Report
  id check makes re-reading the window safe.
- **No category names, no poll.** The audio filter needs the category names. If they cannot
  be read, the poll is skipped rather than risk importing audio posts.
- **Gentle on the site.** REST requests are spaced `CONNECTOR_REQUEST_DELAY` seconds apart,
  because the site rate-limits bursts.
- **Recent only.** A freshness gate (7 days) keeps the connector to new reporting. There is no
  archive backfill.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI
  is skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, the cap, the run
  loop and dry runs. This connector holds only what is specific to InSight Crime.

## What it does

On every poll the connector:

1. Reads the author, category and tag names (paged, 100 a request). A failed read keeps the
   previous names. If no category names are available, the poll is skipped.
2. Reads every post published in the last `CONNECTOR_MAX_AGE_DAYS` days, oldest first,
   `INSIGHTCRIME_PER_PAGE` posts a request.
3. Skips the following:
   - posts in the "InSight Crime Podcast" or "Audio" categories;
   - job listings (links under `/work-with-us`);
   - posts with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - posts already in OpenCTI.
4. Cleans the post HTML (donation boxes, pop-ups, ads, sharing and related-post blocks,
   navigation, comments, footers) and sends it to the `pdf-renderer` service. A body under 200
   characters becomes a short PDF of the description with the note "Article body not
   available from source".
5. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title |
| Published | The post's `date_gmt` (else `modified_gmt`), UTC |
| Description | `By <author>. Categories: ... Tags: ...` then the excerpt. At most 2,000 characters. |
| Author | Organization "InSight Crime" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The post URL ("Source article on insightcrime.org") |
| File | `insightcrime-<slug>.pdf`; the PDF byline names the post's author |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, post URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Category names cannot be read (and none are known yet) | The poll is skipped; the next poll tries again. |
| Author or tag names cannot be read | The previous names are kept; an unknown id appears as its number in the description. |
| First page of posts fails | The poll is skipped; the next poll tries again. |
| A later page of posts fails | The posts already read are used. |
| PDF renderer down or busy | The run stops at that post and writes nothing for it; the next poll retries it while it is in the window. |
| Renderer refuses the content (HTTP 403/422) | That post is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts; they are retried 5 minutes after an error and 30 minutes after a classifier fallback. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (the kit default is 3600; `config.yml` sets 86400) |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between REST requests and between written posts |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and REST window; 0 or an invalid value means 7 |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `InSight Crime` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `INSIGHTCRIME_BASE_URL` | `https://insightcrime.org` | Site root |
| `INSIGHTCRIME_PER_PAGE` | `100` | Posts per REST request; values outside 1-100 mean 100 |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** the name lookups (one request per 100 authors, categories or tags), then
  usually one request for the posts of the window.
- **Reports per poll:** the posts of the last 7 days not yet in OpenCTI.
- **First run:** only posts from the last 7 days.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > InSight Crime.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per day, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup "REST endpoint reachable: <n> posts"; per run the window and the
     number of authors, categories and tags known.
   - *Problems:* "Category names unavailable; skipping this cycle", HTTP errors, renderer
     errors.

### The data is right

4. **Fresh articles arrive.** Take the newest article on insightcrime.org that is at least one
   poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the post's date, the description
     starts with the author and lists categories and tags by name (not numbers), the author is
     "InSight Crime", the marking is TLP:CLEAR and the external reference is the post URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text without donation boxes, pop-ups or related posts.
7. **Audio and jobs skipped.** Find a recent podcast episode or job listing.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next run counts imported posts as "already present" and writes none again.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No works for more than a day, "Category names unavailable" in the log | The REST API refuses or rate-limits the connector |
| Works complete, no new Reports while the site has new articles | Posts filed under an audio category, or no parseable date |
| Description shows numbers instead of names | The author or tag lookup failed and no earlier names were known |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- The whole author, category and tag lists are read on every poll. A site with thousands of
  tags makes this many requests, each `CONNECTOR_REQUEST_DELAY` seconds apart.
- The REST `after` filter is applied by the site in its own time zone, so the window edge can
  be off by some hours; the freshness gate still applies to each post.
- The audio filter depends on the exact category names "InSight Crime Podcast" and "Audio". A
  renamed category lets audio posts through.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the REST API, writes nothing
```

The tests cover:

- date parsing;
- cleaning site widgets out of the body;
- the job-listing rule;
- the REST window and the name lookups;
- a fetch that fails without category names, and one that fails on the first post page;
- a fetch that still works without author or tag names;
- the skip rules;
- the article fields and the description;
- one run end to end.
