# SANS Institute connector

Imports new posts from the [SANS Institute blog](https://www.sans.org/blog), an information
security training and research organization, into OpenCTI. Each post becomes one Report with
a PDF of the post attached.

- Source: the blog listing pages (`/blog`, `/blog?page=N`) and the post pages, read with a
  plain HTTP client. Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** every post on the SANS blog except course announcements: information
  security writing such as threat research, forensics and incident response, and defensive
  practice.
- **Analyst use:** a dated record of practitioner writing, for:
  - background on techniques, tools and defensive practice;
  - tradecraft and detection ideas from the SANS faculty;
  - sourcing finished products with a citable URL and a preserved copy of the text.
- **Why a PDF:** posts change or disappear. The attached PDF is the post as it stood when
  imported.
- **What it is not:** no indicators and no structured threat data. Course announcements are
  left out. Entity extraction, if wanted, is left to enrichment downstream.

## Design philosophy

- **One post, one Report.** The Report is a container for the source document. It adds no
  labels, entities or relationships.
- **Walk the listing, not the sitemap.** The blog sitemap gives every entry the same
  `lastmod`, so it cannot tell new posts from old ones. The listing is served newest first
  with a date on every card, so the walk can stop at the first page with nothing recent.
- **Load only what can be written.** A post page is loaded only when its card date is inside
  the freshness window and the title is not a course announcement. Older cards cost nothing.
- **Plain HTTP, one GET per post.** The pages need no browser. Title, description, date and
  authors come from the page's JSON-LD `BlogPosting` block, with CSS and Open Graph
  fallbacks. The body is the page's rich-text blocks joined in page order, because longer
  posts are split over several blocks.
- **Skip course announcements.** A title with a SANS course code (such as `SEC541`) and the
  word "update" is a course announcement, not research.
- **Recent only.** A freshness gate (7 days) keeps the connector to new reporting. There is no
  archive backfill.
- **Idempotent.** The Report id is derived from the post URL in one fixed form
  (`https://www.sans.org/blog/<slug>`, no trailing slash, no query), so the same post always
  gets the same id. A post already in OpenCTI is skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, the cap, the run
  loop and dry runs. This connector holds only what is specific to SANS.

## What it does

On every poll the connector:

1. Reads the blog listing, page by page, `CONNECTOR_REQUEST_DELAY` seconds apart. It stops at
   the first page with no card inside `CONNECTOR_MAX_AGE_DAYS`, at a page with no cards, or
   after 20 pages. Only links under `/blog/` are kept; a URL listed twice is read once.
2. For each card inside the window that is not a course announcement, loads the post page
   (one GET, `CONNECTOR_REQUEST_DELAY` seconds apart) and extracts the metadata and the body
   (navigation, scripts, newsletter, share and related-post blocks removed).
3. Skips the following:
   - course-update announcements;
   - posts whose page could not be loaded or had no content container;
   - posts with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - posts already in OpenCTI.
4. Sends the body HTML to the `pdf-renderer` service. A body under 200 characters becomes a
   short PDF of the description with the note "Article body not available from source".
5. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page headline (else the card title, else the URL) |
| Published | The page's `datePublished` (else the card date), UTC |
| Description | `By <authors>. <page description>`. At most 2,000 characters. |
| Author | Organization "SANS Institute" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The post URL ("Source article on sans.org") |
| File | `sans-<slug>.pdf`; the PDF byline names the post's authors |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, post URL)`: one Report per post |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| First listing page unreachable | The poll is skipped; the next poll tries again. |
| A later listing page fails | The cards already read are used. |
| A post page fails or has no content container | That post is skipped; it is tried again on the next poll while it is still recent. |
| PDF renderer down or busy | The run stops at that post and writes nothing for it; the next poll retries it. |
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
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between requests and between written posts |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and listing window; 0 or an invalid value means 7 |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `SANS Institute` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `SANS_INSTITUTE_BASE_URL` | `https://www.sans.org` | Site root; the listing is `<base>/blog` |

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

- **Each poll:** usually one or two listing pages (12 cards a page), at most 20, plus one GET
  per in-window post.
- **Reports per poll:** the posts of the last 7 days not yet in OpenCTI; a typical daily run
  writes a few.
- **First run:** only posts from the last 7 days.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > SANS Institute.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per day, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup "Listing reachable ... cards on page 1"; per run a line with the
     listing cards read and post pages loaded.
   - *Problems:* "Failed to fetch listing", "no article content container found", renderer
     errors.

### The data is right

4. **Fresh posts arrive.** Take the newest post on sans.org/blog that is at least one poll
   interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the post's date, the description
     starts with "By <authors>.", the author is "SANS Institute", the marking is TLP:CLEAR and
     the external reference is the post URL.
6. **PDF.** Open the attached file.
   - *Expect:* the whole post, including the later sections of a long post, without
     navigation or related-post blocks.
7. **Course announcements skipped.** Find a "SEC... update" style post in the listing.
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
| No new works for more than a day | Container stopped or crashing at start |
| Works complete, "0 article pages loaded" while the blog has new posts | Listing markup changed (card or date selectors), so no card is dated inside the window |
| Posts skipped with "no article content container found" | Post page layout changed |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: posts older than 7 days at first run are never imported.
- The listing walk depends on the card markup (`a.c-insight-card` and the calendar-icon date).
  A redesign stops discovery until the selectors are updated.
- The course-update rule is a title pattern. A research post whose title names a course code
  and "update" is skipped too.
- The walk stops after 20 listing pages, which only matters with a very large window.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the site, writes nothing
```

The tests cover:

- the fixed URL form behind the Report id;
- date parsing;
- listing cards (link, title, date);
- page metadata and the joined body;
- the description and the course-update rule;
- the listing walk stopping at the first page outside the window;
- a failed first listing page failing the fetch;
- a run that writes a new post and skips a promotion, a failed page and a stale post;
- an existing Report that is not written again.
