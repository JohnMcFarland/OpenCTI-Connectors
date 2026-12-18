# BleepingComputer connector

Imports new news articles from [BleepingComputer](https://www.bleepingcomputer.com), a technology and cybersecurity news site, into OpenCTI. Each article becomes one Report with a PDF of the live article page attached.

- Source: the site-wide RSS feed (`/feed/`). Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls every 30 minutes by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- A self-contained connector, not built on the shared connector kit. It uses the shared `microservices/` package for the PDF client and the report-type classifier.

## Expected utility

- **Coverage:**
  - ransomware and data breaches;
  - vulnerabilities, exploits and vendor patches;
  - malware campaigns and threat-actor activity;
  - general technology news (Windows, software, services).

  It is fast, news-style reporting: an event is often covered within hours.
- **Analyst use:** keeps a searchable, dated record of what this source published and when. This is useful for:
  - background on actors, programs and policy debates;
  - timelines ("when was this first reported?");
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** pages change, move or disappear. The attached PDF is the article as it stood when imported, so a citation can still be checked later.
- **What it is not:** No indicators or structured threat data, even when an article lists IOCs. It is open-source reporting for reading, search and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not interpret the article or add labels, entities or relationships. Feed categories are not collection requirements, so they are never turned into labels.
- **Feed for discovery, live page for the PDF.** The feed has a one-paragraph summary ending in "[...]" and no full text, so the live article page is rendered for the PDF.
- **New posts only.** There is no archive backfill. There is no age limit by default because the feed only holds recent stories; set `BLEEPINGCOMPUTER_MAX_AGE_DAYS` to add one.
- **The graph is the state.** An article counts as imported when an External Reference with its URL exists and some Report cites it. There is no state file, so nothing is lost when the container is rebuilt. An article already imported by another connector under the same URL is not duplicated, and a reference left behind by a failed Report create does not block a retry. New Reports also get a deterministic id from the article URL.
- **Light on the platform.** Dedup costs at most two batched exact-match queries per poll, not one read per item. A poll with nothing new opens no work and writes nothing. Each new article is one create call with the PDF attached inline and `update=False`, so existing Reports are never rewritten. The full text lives only in the PDF; the description is capped at 2,000 characters.
- **Only the publisher's links.** Only links on `www.bleepingcomputer.com` and `bleepingcomputer.com` are accepted from the feed, so a malformed or hijacked item cannot make the renderer fetch an arbitrary URL. Links are upgraded to https and stripped of fragments and `utm_*` parameters.
- **A dated Report or none.** The published date is the article's own date. An item with no usable date is skipped, never stamped with the import time.
- **Failures by kind.** A renderer outage is not the article's fault: the poll stops and every remaining item waits for the next poll, with no count against it. A failure of the site itself is transient and retried for up to 5 polls. A page that loads but has no usable article still gets a Report, without a PDF.
- **Polite.** The site's robots.txt asks for a 1-second crawl delay; the default 3 seconds between articles stays above it.
- **Byline.** The feed names the article's author, so the PDF byline shows the author, the publisher and the date.
- **Browser User-Agent for the render.** The site's bot protection challenges the renderer's default User-Agent, so the connector passes its own browser User-Agent to the renderer, the same one its own page requests use.
- **Shared template.** The code is the same template used by several feed connectors, with a block of per-site settings at the top of `main.py`. It also holds sitemap, listing-page and JSON discovery modes; this connector uses the feed mode only.

## What it does

On every poll the connector:

1. Fetches the feed (`https://www.bleepingcomputer.com/feed/`; several feeds may be given, comma-separated) and parses it as RSS 2.0 or Atom. Malformed XML (bare `&`, HTML entities, control characters, invalid UTF-8) is repaired before parsing.
2. Keeps only links on the allowed hosts, normalized as described above, without duplicates.
3. Skips the following:
   - items already imported (by the External Reference check), and items given up on earlier in this process.
4. Stops here when nothing is new: no work is opened. Otherwise it opens one work for the poll.
5. For an item without a date or title in the feed, loads the article page to read them (at most 50 such pages per poll) and checks the scope again. An item with no usable date is skipped for the life of the process.
6. Sends the article URL to the shared `pdf-renderer` service (`POST /render/url`). The renderer extracts `.article_section`, removes sponsored in-article blocks, related-article carousels, share buttons, the author bio card, previous/next story links, the comment form and counter, and ad slots, defangs links, and adds the feed title and a byline.
7. Makes at most one plain request for the article page, and only when needed: the feed has no summary (the page's meta description is used), or a classifier is configured and the feed has no full text (the page's article text is sent to it).
8. Asks the classifier for the report type when `CRUCIBLE_COLLECTOR_URL` is set, creates the External Reference and the Report with the PDF attached, then waits `BLEEPINGCOMPUTER_REQUEST_DELAY` seconds (3 by default).
9. Closes the work with the counts, then sleeps `BLEEPINGCOMPUTER_POLL_INTERVAL` seconds (1800 by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the URL when the feed has none) |
| Published | The article's date from the feed (UTC), or from the article page when the feed has none |
| Description | The feed summary as plain text, without a trailing "[...]" and without the WordPress "The post ... appeared first on ..." line. The page's meta description stands in when the feed has no summary. At most 2,000 characters. |
| Author | Organization "BleepingComputer" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name "BleepingComputer") |
| File | `bleepingcomputer-rendered-<slug>.pdf`, at most 25 MB. Absent when the renderer found no usable article. |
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
| PDF renderer down, busy, timed out or 5xx | Retried `BLEEPINGCOMPUTER_RENDER_RETRIES` times with doubling backoff. Then the poll stops; remaining items wait for the next poll and are not counted as failures. |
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
| `CONNECTOR_NAME` | `BleepingComputer` | |
| `CONNECTOR_SCOPE` | `bleepingcomputer` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `BLEEPINGCOMPUTER_FEED_URL` | `https://www.bleepingcomputer.com/feed/` | Feed URL(s), comma-separated |
| `BLEEPINGCOMPUTER_POLL_INTERVAL` | `1800` | Seconds between polls |
| `BLEEPINGCOMPUTER_REQUEST_DELAY` | `3` | Seconds after each new Report, between page probes, and the base of the render backoff (capped at 30) |
| `BLEEPINGCOMPUTER_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `BLEEPINGCOMPUTER_MAX_AGE_DAYS` | `0` | Skip items older than this; 0 = no limit |
| `BLEEPINGCOMPUTER_RENDER_RETRIES` | `3` | Render attempts during a renderer outage |
| `BLEEPINGCOMPUTER_PDF_RENDER_TIMEOUT` | `120` | Seconds per render, enforced by the renderer |
| `BLEEPINGCOMPUTER_CONFIDENCE` | `50` | |
| `BLEEPINGCOMPUTER_REPORT_TYPE` | `open-source-reporting` | Type used without a classifier answer |
| `BLEEPINGCOMPUTER_TLP` | `TLP:CLEAR` | |
| `BLEEPINGCOMPUTER_AUTHOR_NAME` | `BleepingComputer` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

There is no dry-run setting.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. `docker-compose.yml` mounts it read-only at `/microservices`. The mount is required: the connector does not start without the PDF client. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Start with `BLEEPINGCOMPUTER_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it to `0`.
4. Build and start: `docker compose up -d --build`.

## Expected volume

- **Feed size:** when the connector was built the feed held the latest ~15 stories, covering roughly 1 to 3 days. That is about 5 to 15 new Reports a day.
- **First run:** whatever the feed holds (about 15 items). There is no age limit by default because the feed itself only holds recent stories.
- **Load on the site:** one feed request every 30 minutes, one PDF render per new article, and at most one plain page request per new article.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > BleepingComputer.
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
   - *Expect:* the title matches, the published date is the article's date, the author is "BleepingComputer", the marking is TLP:CLEAR and the external reference is the article URL.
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

- No archive backfill: only what is in the feed at first run is imported.
- Only the configured feed is read. Articles that never appear in it are missed.
- Items given up on (no date, or 5 failed polls) are remembered only in memory. A restart forgets them, so they are tried again.
- A Report created without a PDF counts as imported. The PDF is not added later, even when the renderer works again.
- The classifier is asked once, at write time. If it fails, the Report keeps the default type; there is no retry queue.
- When the citing-Report lookup fails, an article whose earlier Report create failed can be skipped for that poll.
- The content selectors and hide list match the site's current markup. A redesign can produce Reports without a PDF, or PDFs with page chrome.
- There is no dry-run mode.
- The feed is short. If it turns over faster than the 30-minute poll on a busy day, stories can be missed; the log then warns (see Analyst checks).
- Non-security technology news is imported too. There are no scope filters.
- The site sits behind bot protection. If the challenge blocks the renderer, items fail as transient and are given up after 5 polls.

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
