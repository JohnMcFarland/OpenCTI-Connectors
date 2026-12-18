# The Space Review connector

Imports new essays from [The Space Review](https://www.thespacereview.com), a weekly online publication of essays, commentary and analysis on space exploration and policy, into OpenCTI. Each article becomes one Report with a PDF of the live article page attached.

- Source: the site's RSS feed (`/articles.xml`). Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every hour by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- A self-contained connector, not built on the shared connector kit. It uses the shared `microservices/` package for the PDF client and the report-type classifier.

## Expected utility

- **Coverage:**
  - civil, commercial and national-security space policy;
  - launch, exploration programs and the space industry;
  - book reviews, which are substantive and kept.

  New essays appear in a batch once a week.
- **Analyst use:** keeps a searchable, dated record of what this source published and when. This is useful for:
  - background on actors, programs and policy debates;
  - timelines ("when was this first reported?");
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** pages change, move or disappear. The attached PDF is the article as it stood when imported, so a citation can still be checked later.
- **What it is not:** No structured data. It is commentary and analysis for reading and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not interpret the article or add labels, entities or relationships. Feed categories are not collection requirements, so they are never turned into labels.
- **Feed for discovery, live page for the PDF.** The feed has a one-sentence description and no full text, so the live page is rendered for the PDF. The pages use an old table layout with no article container, so the content selector targets the table cell that holds the headline.
- **New posts only.** There is no archive backfill. A 30-day age limit keeps it to recent reporting, so a first run never floods the platform.
- **The graph is the state.** An article counts as imported when an External Reference with its URL exists and some Report cites it. There is no state file, so nothing is lost when the container is rebuilt. An article already imported by another connector under the same URL is not duplicated, and a reference left behind by a failed Report create does not block a retry. New Reports also get a deterministic id from the article URL.
- **Light on the platform.** Dedup costs at most two batched exact-match queries per poll, not one read per item. A poll with nothing new opens no work and writes nothing. Each new article is one create call with the PDF attached inline and `update=False`, so existing Reports are never rewritten. The full text lives only in the PDF; the description is capped at 2,000 characters.
- **Only the publisher's links.** Only links on `www.thespacereview.com` are accepted from the feed, so a malformed or hijacked item cannot make the renderer fetch an arbitrary URL. Links are upgraded to https and stripped of fragments and `utm_*` parameters.
- **A dated Report or none.** The published date is the article's own date. An item with no usable date is skipped, never stamped with the import time.
- **Failures by kind.** A renderer outage is not the article's fault: the poll stops and every remaining item waits for the next poll, with no count against it. A failure of the site itself is transient and retried for up to 5 polls. A page that loads but has no usable article still gets a Report, without a PDF.
- **Polite.** The connector waits 3 seconds between articles.
- **Byline.** The byline switch is on, but this feed names authors in the RSS `<author>` element, which the parser does not read (it reads `dc:creator`). In practice the PDF byline shows only the publisher and the date.
- **PDF named by article id.** Article URLs end in `/article/<id>/1`, so the PDF is named after the numeric id rather than the last path segment.
- **Shared template.** The code is the same template used by several feed connectors, with a block of per-site settings at the top of `main.py`. It also holds sitemap, listing-page and JSON discovery modes; this connector uses the feed mode only.

## What it does

On every poll the connector:

1. Fetches the feed (`https://www.thespacereview.com/articles.xml`; several feeds may be given, comma-separated) and parses it as RSS 2.0 or Atom. Malformed XML (bare `&`, HTML entities, control characters, invalid UTF-8) is repaired before parsing.
2. Keeps only links on the allowed hosts, normalized as described above, without duplicates.
3. Skips the following:
   - items published more than `THE_SPACE_REVIEW_MAX_AGE_DAYS` days ago (30 by default);
   - items already imported (by the External Reference check), and items given up on earlier in this process.
4. Stops here when nothing is new: no work is opened. Otherwise it opens one work for the poll.
5. For an item without a date or title in the feed, loads the article page to read them (at most 50 such pages per poll) and checks the scope again. An item with no usable date is skipped for the life of the process.
6. Sends the article URL to the shared `pdf-renderer` service (`POST /render/url`). The renderer extracts `td:has(> h1.headline)` (the table cell that holds the headline), with `table[width='90%'] td[width='60%']` as a fallback, removes pull quotes that repeat the body, the comment thread, the comment-moderation note, the end-of-article author bio and the "Home" link, defangs links, and adds the feed title and a byline.
7. Makes at most one plain request for the article page, and only when needed: the feed has no summary (the page's meta description is used), or a classifier is configured and the feed has no full text (the page's article text is sent to it).
8. Asks the classifier for the report type when `CRUCIBLE_COLLECTOR_URL` is set, creates the External Reference and the Report with the PDF attached, then waits `THE_SPACE_REVIEW_REQUEST_DELAY` seconds (3 by default).
9. Closes the work with the counts, then sleeps `THE_SPACE_REVIEW_POLL_INTERVAL` seconds (3600 by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the URL when the feed has none) |
| Published | The article's date from the feed (UTC), or from the article page when the feed has none |
| Description | The feed summary as plain text, without a trailing "[...]" and without the WordPress "The post ... appeared first on ..." line. The page's meta description stands in when the feed has no summary. At most 2,000 characters. |
| Author | Organization "The Space Review" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name "The Space Review") |
| File | `the_space_review-rendered-the_space_review-<id>.pdf`, at most 25 MB. Absent when the renderer found no usable article. |
| Report type | The classifier's answer when `CRUCIBLE_COLLECTOR_URL` is set, else `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Every feed unreachable or unparseable | The poll is skipped; the next poll tries again. |
| One of several feeds fails | The others are used. In-memory retry counts are not pruned for that poll. |
| External Reference lookup fails | The whole poll is skipped, so nothing can be duplicated. |
| Citing-Report lookup fails | Every matching reference counts as imported (conservative: never duplicate). |
| PDF renderer down, busy, timed out or 5xx | Retried `THE_SPACE_REVIEW_RENDER_RETRIES` times with doubling backoff. Then the poll stops; remaining items wait for the next poll and are not counted as failures. |
| Renderer rejects the request itself (validation error) | Treated as a renderer outage, as above. |
| The site fails for the renderer (navigation failure, HTTP 408/425/429/5xx, bot challenge) | Transient for that item: retried on later polls while it stays in the feed, up to 5 polls in a row, then given up for the life of the process. |
| Page reached but no usable article (HTTP 422), URL blocked (403), or PDF over 25 MB | The Report is created without a PDF and a warning is logged. |
| No usable date | Skipped for the life of the process. |
| Classifier down, slow or no answer | The Report gets `open-source-reporting`; a warning names the article. |
| Any other error on one item | Counted as transient for that item; the rest of the poll goes on. |
| TLP marking not found at start | The connector refuses to start. |

A work with failed items, or one stopped by a renderer outage, is closed in error.

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `The Space Review` | |
| `CONNECTOR_SCOPE` | `the_space_review` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `THE_SPACE_REVIEW_FEED_URL` | `https://www.thespacereview.com/articles.xml` | Feed URL(s), comma-separated |
| `THE_SPACE_REVIEW_POLL_INTERVAL` | `3600` | Seconds between polls |
| `THE_SPACE_REVIEW_REQUEST_DELAY` | `3` | Seconds after each new Report, between page probes, and the base of the render backoff (capped at 30) |
| `THE_SPACE_REVIEW_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `THE_SPACE_REVIEW_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `THE_SPACE_REVIEW_RENDER_RETRIES` | `3` | Render attempts during a renderer outage |
| `THE_SPACE_REVIEW_PDF_RENDER_TIMEOUT` | `120` | Seconds per render, enforced by the renderer |
| `THE_SPACE_REVIEW_CONFIDENCE` | `50` | |
| `THE_SPACE_REVIEW_REPORT_TYPE` | `open-source-reporting` | Type used without a classifier answer |
| `THE_SPACE_REVIEW_TLP` | `TLP:CLEAR` | |
| `THE_SPACE_REVIEW_AUTHOR_NAME` | `The Space Review` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

There is no dry-run setting.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. `docker-compose.yml` mounts it read-only at `/microservices`. The mount is required: the connector does not start without the PDF client. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Start with `THE_SPACE_REVIEW_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it to `0`.
4. Build and start: `docker compose up -d --build`.

## Expected volume

- **Feed size:** the feed holds the whole archive since 2023 (746 items when the connector was built) and grows each week. It is parsed in full every poll, which is cheap; only the last 30 days are in scope.
- **Rate:** about 5 essays each week, so about 5 new Reports a week.
- **First run:** about 20 essays (the last 30 days).
- **Load on the site:** one feed request per poll and one PDF render per new essay.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > The Space Review.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* a work only for polls that found something new, completed with 0 errors. Idle polls open no work, so gaps between works are normal.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Feed returned N items, M new: X created, ..." after each poll with new items.
   - *Problems:* "Failed to fetch feed", "pdf-renderer unavailable", or "None of the N feed items were already ingested" (posts may have scrolled off the feed between polls).

### The data is right

4. **Fresh articles arrive.** Open a recent article on the site that is at least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is "The Space Review", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, readable, without share bars, ads or related-story blocks.
   - A Report without a PDF means the renderer found no usable article; check the log for "No PDF for".
7. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next poll writes no Reports for articles already imported.
   - Searching one article title still returns exactly one Report.
9. **Same URL from another connector.** If another connector imported the same article URL, check that article.
   - *Expect:* only the existing Report; this connector adds none.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No works for a long time while the site has new posts | Container stopped or crashing at start (missing `microservices/` mount, marking not found), or the feed fails |
| Works closed in error | Renderer outage or site failures; read the log |
| Reports without a PDF | The site layout changed (content selectors) or the renderer cannot reach the site |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |
| "posts may have scrolled off the feed" warnings | The feed turns over faster than the poll interval; shorten it |

## Known limitations

- No archive backfill: items older than 30 days at first run are never imported.
- Only the configured feed is read. Articles that never appear in it are missed.
- Items given up on (no date, or 5 failed polls) are remembered only in memory. A restart forgets them, so they are tried again.
- A Report created without a PDF counts as imported. The PDF is not added later, even when the renderer works again.
- The classifier is asked once, at write time. If it fails, the Report keeps the default type; there is no retry queue.
- When the citing-Report lookup fails, an article whose earlier Report create failed can be skipped for that poll.
- The content selectors and hide list match the site's current markup. A redesign can produce Reports without a PDF, or PDFs with page chrome.
- There is no dry-run mode.
- The 30-day age limit is what keeps the archive feed from backfilling. Setting `THE_SPACE_REVIEW_MAX_AGE_DAYS=0` would import the whole archive on the next poll.
- The PDF file name repeats the prefix, for example `the_space_review-rendered-the_space_review-5357.pdf`.
- The table-layout selector depends on the site's current markup.

## Tests

```
python -m pytest -q test_main.py      # offline; run with microservices/ next to the folder
```

The tests use a saved copy of the real feed (`tests/feed_sample.xml`) and fake OpenCTI and renderer clients. They cover:

- RSS and Atom parsing, several feeds merged, and one or all feeds failing;
- XML repair (bare ampersands, HTML entities, control characters, invalid UTF-8);
- link normalization: https upgrade, fragment and `utm_*` removal, the host allow-list;
- the scope rules, the per-site settings, and the real feed sample;
- date parsing (RFC 2822, ISO 8601, written and relative dates) and the page date and title fallback, with its per-poll cap;
- the sitemap, listing, JSON and redirect helpers of the shared template;
- the two-query dedup, orphan references and lookup failures;
- rendering: selectors and byline sent, retries, non-PDF payloads, site failures, oversized PDFs;
- the description and the classifier text, including that the article text is never stored on the Report;
- the poll loop: idle polls, the cap, giving up after 5 failed polls, renderer outages, the scrolled-off warning, and a moving feed over several polls.
