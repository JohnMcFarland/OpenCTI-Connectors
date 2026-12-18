# StepSecurity connector

Imports new research posts from the [StepSecurity](https://www.stepsecurity.io) blog, a
software supply-chain and CI/CD security company, into OpenCTI. Each post becomes one Report
with a rendered PDF of the live post attached.

- Source: the StepSecurity blog RSS feed (`/blog/rss.xml`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- A self-contained connector (one `main.py`). It uses the shared `microservices/` package for
  the PDF client and the report-type classifier, but not the connector kit.

## Expected utility

- **Coverage:** software supply-chain attacks: compromised npm and PyPI packages, malicious
  GitHub Actions and VS Code extensions, CI/CD runner attacks and developer tooling
  compromises, usually written up within days of discovery.
- **Analyst use:**
  - early, technical write-ups of package and pipeline compromises;
  - background for products on supply-chain risk to development environments;
  - sourcing finished products with a citable URL and a preserved copy of the text, including
    any indicators the post lists.
- **Why a PDF:** web pages change, move or disappear. The attached PDF is the page as it stood
  when imported, so a citation can still be checked later.
- **What it is not:** no structured indicators. Package names, hashes and domains stay in the
  PDF text; the connector does not extract them. The vendor's product posts are filtered out,
  but research posts still promote its products. Entity extraction, if wanted, is left to
  enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document: an external
  assertion of what the publisher said. It adds no labels, entities, observables, relationships
  or sightings. Feed categories are not collection requirements, so they never become labels.
- **Feed for discovery, live page for the PDF.** The feed says what is new. The PDF is the live
  article page, rendered by the shared `pdf-renderer` service with selectors chosen for this
  site, so the PDF shows the full article rather than a feed teaser.
- **Research, not marketing.** The feed has no categories, and the post type (threat intel,
  product, resources) appears only on the page. Product announcements and comparisons are
  therefore dropped by a title regex: " vs. " comparisons, titles starting "Introducing",
  "Announcing" or "New in the", "<product> ... now ..." announcements, year-review and
  prediction posts, and a list of known product how-to titles.
- **Feed author when present.** The byline switch is on, but the feed currently carries no
  author, so the byline shows the publisher and the date.
- **Dedup from the graph, not a state file.** An article counts as imported when an External
  Reference with its URL exists and some Report cites it. There is nothing to lose or corrupt
  on disk. An article already imported by another connector under the same URL is not
  duplicated, and a reference left behind by a failed write does not block a retry. New Reports
  also get a deterministic id from the URL.
- **Light on the platform.** Dedup takes at most two batched, exact-match queries per poll. A
  work record is opened only when there is something new, so idle polls write nothing. Each new
  article is one create call with the PDF attached inline. The full text lives only in the PDF,
  not in the indexed Report.
- **Never invent a date.** The Report's published date is the article's own date. If the feed
  has none, the article page is read for it; if there is still none, the item is skipped rather
  than stamped with the import time.
- **Failures are sorted by cause.** A renderer outage is not the article's fault: the poll
  stops and every item waits, with no attempt counted. A site failure is retried on later polls
  up to a cap. A page that has no usable article still gets its Report, without a PDF.
- **Only the publisher's own links.** Feed links are accepted only as https URLs on the site's
  own host, so a malformed or hijacked feed item cannot make the renderer fetch an arbitrary
  URL.
- **Recent only.** Items older than 30 days are skipped. There is no archive backfill, so a
  first run never floods the platform.
- **Shared template.** The code is a single-file template used by several site connectors. It
  also supports sitemap, listing-page and JSON discovery, but this connector uses only its
  feed.

## What it does

On every poll the connector:

1. Fetches each configured feed (comma-separated, RSS 2.0 or Atom) and merges them, one item
   per link. Broken XML (bare ampersands, HTML entities, control characters) is repaired before
   parsing. Links are normalized to https, with the fragment and `utm_*` parameters removed;
   links on other hosts are dropped.
2. Applies the scope rules. It skips:
   - product, comparison, announcement and company-update titles matching the built-in title
     regex (see `EXCLUDE_TITLE_RE` in `main.py`);
   - items older than `STEP_SECURITY_MAX_AGE_DAYS` (30 days).
3. Looks up which of the remaining links are already imported (External References by URL, then
   the Reports citing them) and drops those.
4. For an item with no date or title, reads the article page for them and applies the scope
   rules again. At most 50 such page reads happen per poll.
5. If anything is new, opens a work record. For each new item:
   - renders the live page through the `pdf-renderer` service, content `.blog-post-rich-text`
     (fallbacks `.blog-post-content_description`, `article.blog-post`), with the
     table-of-contents box, the "Back to Blog" breadcrumb and an empty CSS embed (these appear
     only in the fallback containers) removed;
   - takes the feed summary as the description, or the page's own meta description when the
     feed has none;
   - when a classifier service is configured, sends it the full article text (the feed's full
     text if it has it, else the page text) and uses the returned report type;
   - creates the External Reference and the Report with the PDF attached, then waits
     `STEP_SECURITY_REQUEST_DELAY` seconds.
6. Stops early at `STEP_SECURITY_MAX_REPORTS`, if set, or when the renderer is unavailable.
7. Closes the work with the counts, then sleeps `STEP_SECURITY_POLL_INTERVAL` seconds (3600 by
   default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the page title, or the URL, when the feed has none) |
| Published | The article's date from the feed, or from the page (UTC) |
| Description | The feed summary as plain text (a WordPress "The post ... appeared first on ..." line removed), or the page's meta description. At most 2,000 characters. |
| Author | Organization "StepSecurity" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL, source "StepSecurity" |
| File | `step_security-rendered-<slug>.pdf`, at most 25 MB |
| Report type | From the classifier service when `CRUCIBLE_COLLECTOR_URL` is set; otherwise, or on any classifier error, `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

No labels, entities, observables, relationships or sightings are created.

## Errors and retries

| Situation | What happens |
|---|---|
| One of several feeds fails | The other feeds are used; the failure is logged. |
| Every feed fails, or the feed cannot be parsed | The poll is skipped and nothing is written. |
| The External Reference lookup fails | The whole poll is skipped, so nothing can be duplicated. |
| The citing-Report lookup fails | Every matching reference counts as imported (never duplicate). |
| PDF renderer down, busy, timed out, 5xx or returns a non-PDF | Retried `STEP_SECURITY_RENDER_RETRIES` times with a doubling backoff (capped at 30 seconds). If it persists, the poll stops; the remaining items wait for the next poll, with no attempt counted against them. |
| The site fails for an item (navigation failure, HTTP 429 or 5xx from the site, a bot challenge) | Nothing is written; the item is retried on later polls, up to 5 polls in a row, then given up. |
| Page reached but no usable article (renderer 403/422), or a PDF over 25 MB | The Report is created without a PDF and a warning is logged. |
| A page read for a missing date or title fails | Treated as a site failure: retried on later polls. |
| No usable date, even from the page | The item is skipped for the life of the process. |
| Classifier error or timeout | The Report gets `open-source-reporting`; a warning is logged. |
| Any other error on one item | Logged and counted as a retryable failure; the poll goes on. |
| None of the feed items was already imported | A warning says posts may have scrolled off the feed between polls. |
| The TLP marking cannot be found at start | The connector refuses to start. |
| The report type cannot be registered at start | A warning only. |

The permanent-skip list and the retry counters are kept in memory, so a restart clears them.

## Settings

Environment variables override `config.yml` (section `step_security`). An empty variable falls
back to the default.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `StepSecurity`, `step_security` | Connector name and scope |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `STEP_SECURITY_FEED_URL` | `https://www.stepsecurity.io/blog/rss.xml` | One or more feed URLs, comma-separated |
| `STEP_SECURITY_POLL_INTERVAL` | `3600` | Seconds between polls |
| `STEP_SECURITY_REQUEST_DELAY` | `3` | Seconds between articles and page reads; also the start of the render backoff |
| `STEP_SECURITY_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `STEP_SECURITY_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `STEP_SECURITY_RENDER_RETRIES` | `3` | Render attempts while the renderer is unavailable |
| `STEP_SECURITY_PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `STEP_SECURITY_CONFIDENCE` | `50` | |
| `STEP_SECURITY_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `STEP_SECURITY_TLP` | `TLP:CLEAR` | |
| `STEP_SECURITY_AUTHOR_NAME` | `StepSecurity` | Author Organization |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only, no call made |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`; the connector does not start without
   it. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose -f step_security/docker-compose.yml up -d --build`.
4. Start with `STEP_SECURITY_MAX_REPORTS=3` and check the results (see Analyst checks). Then
   set it to `0`.
5. No state volume is needed: dedup is read from OpenCTI.

## Expected volume

- **Feed size:** 100 posts. In a sample they covered about seven months (roughly three a week),
  so a typical poll writes nothing or one Report.
- **First run:** only posts from the last 30 days, minus product posts.
- **First run:** only items from the last 30 days that are still in the feed.
- **Idle polls:** two small lookups at most, and no work record.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > StepSecurity.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* a "StepSecurity feed poll" work only for polls that found something new,
     completed without errors. Idle polls leave no work.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, the author and marking resolved and the report-type source; per busy
     poll, a line "Feed returned N items, M new: X created, ...".
   - *Problems:* repeated feed errors, "pdf-renderer unavailable", or the scrolled-off warning.

### The data is right

4. **Fresh articles arrive.** Open a recent in-scope item on the site that is at least one poll
   interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "StepSecurity", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article as on the site, with a title and byline header and without
     navigation, sign-up boxes or related-story blocks.
   - A Report without a PDF means the renderer found no usable article; the log says why.
7. **Product posts skipped.** Find an "Introducing ..." or "... vs. ..." post in the feed.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next poll finds nothing new for items already imported and opens no work.
   - Searching one article title still returns exactly one Report.
10. **Same URL elsewhere.** If another connector imported the same article URL, check it.
    - *Expect:* no second Report from this connector.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container restarts in a loop | `microservices/` not mounted, or the TLP marking is missing |
| No works for a long time while the site has new posts | Feed URL changed or blocked, or every item is out of scope |
| Works end in error with "pdf-renderer unavailable" | Renderer down or unreachable on the Docker network |
| Reports without PDFs | The page layout changed and the content selectors no longer match |
| "posts may have scrolled off the feed" warnings | The poll interval is too long for the feed's size |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |
| Renders fail with a bot challenge | The site's bot protection is blocking the renderer |

## Known limitations

- No archive backfill: items older than 30 days at first run are never imported.
- Only the feed is read. Items that never appear in it are missed.
- The title regex is a hand-made list. A new product post with an unusual title is imported,
  and a research post whose title looks like an announcement is dropped.
- The site is behind a bot-protection service. If its challenge blocks the renderer, the post
  is retried on later polls and given up after 5.
- A Report created without a PDF (no usable article) is not revisited later.
- The classifier call is made inline, so a slow classifier slows each new article by up to
  `CRUCIBLE_CLASSIFY_TIMEOUT`.
- There is no dry-run mode; use `MAX_REPORTS=3` for a bounded first run.
- Article pages are read with a browser User-Agent.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

The tests use a saved copy of the site's feed (`tests/feed_sample.xml`). They cover:

- RSS and Atom parsing, date formats, several feeds merged, and one or all feeds failing;
- link normalization, XML repair and control-character removal;
- the generic scope rules (category allow, deny and keep, URL and title rules, maximum age),
  and that out-of-scope items never reach the dedup lookup;
- this site's own scope rules against real titles and the saved feed sample;
- the site switches (file name from a numeric id, feed author on the byline, an empty page
  treated as a retry);
- written and relative dates, reading a date or title from the page, and the per-poll cap on
  page reads;
- the template's other discovery modes (sitemap, listing page, JSON, redirect links), which
  this connector does not use;
- dedup by External Reference URL: two batched queries, orphan references retried, references
  from other connectors counted, and both lookup failures;
- rendering: selectors and byline, retries, no usable article, a non-PDF answer;
- the description: the WordPress trailer and the page meta description;
- writing one item: a single create with the PDF inline, undated items skipped, renderer down,
  site failures, oversized PDFs and empty titles;
- startup: a missing marking is fatal, a vocabulary failure is only a warning;
- classification: feed text preferred, page text as fallback, no call without the classifier,
  and the article text never stored on the Report;
- the poll: idle polls write nothing, the report cap, one bad item does not stop the poll, the
  retry cap, and a renderer outage never gives up on items.
