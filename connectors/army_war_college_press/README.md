# US Army War College Press connector

Imports new publications from the [US Army War College Press](https://press.armywarcollege.edu) into OpenCTI: monographs, *Parameters* articles, book reviews and articles and editorials. Each item becomes one Report with a PDF of its landing page attached.

- Source: the repository's recent-items feed, `/recent.rss` (a bepress Digital Commons site). Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- A single-file connector (`main.py`). It uses two parts of the shared `microservices/` folder: the `pdf-renderer` client and the report-type classifier helper.

## Expected utility

- **Coverage:** US Army strategic studies: landpower, deterrence, China and Russia military thought (including translations of Chinese doctrine writing), security cooperation and defense policy, plus the quarterly *Parameters* journal.
- **Analyst use:** keeps a searchable, dated record of what the source published and when. This is useful for:
  - background and citations on US military strategic thinking;
  - tracking new monographs and journal articles on specific adversaries or regions;
  - sourcing finished products with a citable article URL and a preserved copy of the page.
- **Why a PDF:** pages change or disappear. The attached PDF is the page as it stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source reporting for reading, search and citation. Entity extraction, if wanted, is left to enrichment downstream. Issue wrappers (contributor guidelines, the book-review index, editor's notes, issue covers) are filtered out.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not interpret the article or add labels, entities or relationships of its own. Feed categories are never turned into labels.
- **The article's own date.** `published` is the date from the feed, or from the article page when the feed has none. An item with no usable date is skipped, never stamped with the ingestion time.
- **Recent only.** Items older than 30 days are ignored, and older posts are never backfilled, so a first run or a restart never floods the platform.
- **Deduplicate by URL, in the graph.** There is no state file. An article counts as imported when an External Reference with its URL exists and some Report cites it. This also catches an article imported earlier by another connector under the same URL. A reference left behind by a failed write does not count, so that article is retried. New Reports also get a deterministic id, `uuid5(NAMESPACE_URL, article URL)`.
- **Cheap on the platform.** Deduplication is at most two batched, exact-match queries per poll. A poll with nothing new opens no work item and writes nothing. Each new article is one `report.create` with the PDF attached inline (`update=False`), so existing Reports are never rewritten. Author, marking and report-type vocabulary are resolved once at startup.
- **The full text lives in the PDF.** The Report description is a plain-text summary capped at 2,000 characters. The article text is sent to the classifier but never stored on the Report.
- **Live page, rendered elsewhere.** The shared `pdf-renderer` service loads the live article with site-specific selectors and strips page furniture, so this container runs no browser.
- **Allowed hosts only.** Only `https` links on `press.armywarcollege.edu` are accepted from the feed, so a malformed or hijacked item cannot make the renderer fetch another site. `http` links are upgraded and `utm_*` parameters are removed.
- **Outages are not the article's fault.** A renderer outage stops the poll and is never counted against an item. A failure of the source site is retried on later polls. Only a page with no usable article gets a Report without a PDF.
- **Numbered file names.** Item URLs end in a numeric id after a collection path (`/monographs/991`), so the PDF is named after that id instead of a slug.

## What it does

On every poll the connector:

1. Fetches the feed (RSS 2.0 or Atom). Broken XML is repaired once (stray `&`, HTML entities, control characters) before it gives up.
2. Drops items that are out of scope:
   - titles of issue wrappers, matching `^(Contributor Guidelines|Book Reviews|From the Editor in Chief|Parameters (Spring|Summer|Autumn|Winter) \d{4})$`;
   - items published more than `ARMY_WAR_COLLEGE_PRESS_MAX_AGE_DAYS` days ago (30 by default).
3. Checks the remaining links against the graph and keeps only new ones.
4. For each new item, up to `ARMY_WAR_COLLEGE_PRESS_MAX_REPORTS` (0 = no limit):
   - if the item has no usable date or title, reads them from the article page and applies the scope rules again (at most 50 such page reads per poll);
   - asks `pdf-renderer` to render the live page. Content selectors, first match wins: `#alpha` (title, authors, abstract, DOI, citation), then `#sub`, then `#main`. Also removed: `.crumbs` (breadcrumbs), `#beta_7-3` (download and share box) and `#display-pdf` (embedded PDF viewer).
   - when the feed has no summary, or when the classifier is configured and the feed has no full text, makes one plain GET of the article page for its meta description and its text;
   - asks the classifier for a report type, when one is configured;
   - creates the Report with the PDF attached, then waits `ARMY_WAR_COLLEGE_PRESS_REQUEST_DELAY` seconds.
5. Closes the work item with a summary (created, skipped, failed), then sleeps `ARMY_WAR_COLLEGE_PRESS_POLL_INTERVAL` seconds.

If none of the items in a poll had been imported before (and the feed does not reach back past the age limit), the connector warns that posts may have scrolled off the feed between polls.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the URL when the title is empty) |
| Published | The article's publication date (UTC) |
| Description | The feed summary, without WordPress "appeared first on" lines or truncation marks. The page's meta description when the feed has none. At most 2,000 characters. |
| Author | Organization "US Army War College Press" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL, source name = the author name |
| File | `army_war_college_press-rendered-army_war_college_press-<id>.pdf`, where `<id>` is the numeric id at the end of the URL. PDFs over 25 MB are not attached. |
| PDF byline | Publisher and date; the feed's `dc:creator` (author names) is printed on the PDF byline. |
| Report type | The classifier's answer when a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`); otherwise, or on any classifier error, `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

No labels, entities, observables, relationships or sightings are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable or unparseable | The poll is skipped; nothing is written. |
| Graph lookup for existing references fails | The whole poll is skipped, so nothing can be duplicated. |
| Lookup of the citing Reports fails | Every matching reference counts as imported (never duplicate). |
| pdf-renderer down, busy, timed out, 5xx or non-PDF answer | Retried `ARMY_WAR_COLLEGE_PRESS_RENDER_RETRIES` times with backoff (starting at the request delay, capped at 30 seconds). Then the poll stops; remaining items wait for the next poll. Never counted against the item. |
| The site failed (navigation failure, HTTP 408/425/429/5xx from the site, bot challenge) | Nothing is written; the item is retried on later polls while it is in the feed, up to 5 polls, then given up. |
| Page reached but no usable article, URL blocked, or PDF over 25 MB | The Report is created without a PDF and a warning is logged. It is not rendered again later. |
| No usable date in the feed or on the page | The item is skipped for the life of the process. |
| Article page read fails (needed for a date or title) | Retried on the next poll. |
| Classifier error or timeout | The Report gets `open-source-reporting`; a warning names the item. |
| OpenCTI write error | Counted as a failure for that item and retried on later polls (up to 5). |
| TLP marking not found at startup | The connector refuses to start. |

A work item with any failure, or stopped by a renderer outage, is closed in error.

## Settings

Environment variables override `config.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `US Army War College Press`, `army_war_college_press` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `ARMY_WAR_COLLEGE_PRESS_FEED_URL` | `https://press.armywarcollege.edu/recent.rss` | Feed URL; several can be given, comma-separated |
| `ARMY_WAR_COLLEGE_PRESS_POLL_INTERVAL` | `3600` | Seconds between polls |
| `ARMY_WAR_COLLEGE_PRESS_REQUEST_DELAY` | `3` | Seconds between articles and between page reads; also the base of the render backoff |
| `ARMY_WAR_COLLEGE_PRESS_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `ARMY_WAR_COLLEGE_PRESS_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `ARMY_WAR_COLLEGE_PRESS_RENDER_RETRIES` | `3` | Render attempts before the poll stops |
| `ARMY_WAR_COLLEGE_PRESS_PDF_RENDER_TIMEOUT` | `120` | Seconds per render, enforced by the renderer |
| `ARMY_WAR_COLLEGE_PRESS_CONFIDENCE` | `50` | |
| `ARMY_WAR_COLLEGE_PRESS_REPORT_TYPE` | `open-source-reporting` | Type used without a classifier answer |
| `ARMY_WAR_COLLEGE_PRESS_TLP` | `TLP:CLEAR` | Marking on the Report and the file |
| `ARMY_WAR_COLLEGE_PRESS_AUTHOR_NAME` | `US Army War College Press` | Author Organization |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only, no call made |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

The same keys can be set in `config.yml` under `army_war_college_press:` (for example `poll_interval`).

## Deploying

1. Put the folder next to the shared `microservices/` folder. The compose file mounts it read-only at `/microservices`; the connector does not start without it.
2. The `pdf-renderer` service must be reachable on the same Docker network (`PDF_RENDERER_URL`).
3. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
4. Start with `ARMY_WAR_COLLEGE_PRESS_MAX_REPORTS=3`, run `docker compose up -d --build`, and check the results (see Analyst checks). Then set it to `0`.

## Expected volume

- **Feed size:** 20 items. When the connector was written that covered about 73 days.
- **Bursty:** a whole *Parameters* issue or a set of book reviews can land on one day, so one poll may write 10 or more Reports and then nothing for weeks.
- **First run:** items from the last 30 days.
- **Load on OpenCTI:** at most two lookups per poll, plus one create per new article.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > US Army War College Press.
   - *Expect:* active, with "last seen" recent.
2. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup, the resolved author and marking and the report-type mode (classifier or standalone); on polls with new items, "Feed returned N items, M new: ...".
   - *Problems:* repeated "Failed to fetch feed", "Dedup lookup failed" or "pdf-renderer unavailable".
3. **Works.** Open the connector's works.
   - *Expect:* a work only for polls that found something new, completed without errors. No works for days can be normal for a slow source.

### The data is right

4. **Fresh items arrive.** Take the newest in-scope post on the site that is at least one poll old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the post's date, the author is the source Organization, the marking is TLP:CLEAR and the external reference is the clean article URL (no tracking parameters).
6. **PDF.** Open the attached file.
   - *Expect:* the article text, readable, without navigation, share bars or related-post blocks.
   - A Report with no file means the renderer found no usable article; the log has a "No PDF for" warning.
7. **Scope rules.** Find a post in the feed that a scope rule should drop.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than `open-source-reporting`, unless the classifier failed (the log then has a "classify failed" warning).

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the first poll creates no Reports for articles already imported, and searching one title still returns exactly one Report.
10. **Same URL from another connector.** If another connector already imported an article under the same URL:
    - *Expect:* this connector skips it.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container restarting, "Fatal" in the log | `microservices/` not mounted, or the TLP marking not found |
| No new Reports while the site has new posts | Feed URL or format changed; or every new post is out of scope or older than the age limit |
| Works in error, "pdf-renderer unavailable" | Renderer down or overloaded; items are retried next poll |
| Reports without a PDF | The site's page layout changed (content selectors), or the site served a challenge page that looked empty |
| "posts may have scrolled off the feed" warning | The poll interval is too long for the feed's turnover |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |

## Known limitations

- No backfill: posts older than 30 days at first run, or that drop off the feed while the connector is down, are never imported.
- Skip and retry counts are kept in memory only. A restart forgets them, so an item that was given up is tried again.
- A Report created without a PDF (no usable article) is never rendered again, because it now counts as imported.
- The connector's own text extraction (used for the classifier, and only when the feed has no full text) understands only simple selectors. For a compound selector such as `a > b` or `a b` it reads the first part only, which can include some page furniture. The PDF is not affected: the renderer applies the full selector.
- The classifier call is made inline during the poll. A slow classifier slows the poll (up to `CRUCIBLE_CLASSIFY_TIMEOUT` per article).
- There is no dry-run mode.
- Landing pages hold only the abstract and citation (22-300 words). The full text is a separate PDF on the site, which the connector does not download.
- The site sits behind a CDN with bot protection. A bot challenge is retried for up to 5 polls (see Errors and retries); a persistent block means no PDFs.
- For *Parameters* articles the numeric id is the article number inside an issue, so file names from different issues can repeat. The Report ids stay unique (they come from the full URL).

## Tests

```
python -m pytest -q test_main.py      # offline; no network, no OpenCTI
```

Run it from the connector folder with `microservices/` next to it. The tests cover:

- RSS and Atom parsing, several feeds merged, and one or all feeds failing;
- link clean-up (tracking parameters, http upgrade, fragments, allowed hosts) and XML repair;
- the scope rules, including this site's own rules checked against real titles and a saved feed sample (`tests/feed_sample.xml`);
- the per-site switches (numeric file names, author byline, empty page as a transient failure);
- date parsing (RFC 2822, ISO 8601, written and relative dates) and reading a date or title from the article page;
- the other discovery modes kept in the shared template (sitemap, HTML listing, JSON, redirect links), which this connector does not use;
- deduplication by External Reference URL, including orphan references and lookup failures;
- rendering, retries and the failure split (renderer down, site down, no usable article, oversized PDF);
- the description, the classifier text and that the article text is never stored on the Report;
- startup (marking required, vocabulary optional) and full polls (idle poll, cap, transient give-up, renderer outage, a feed that moves between polls).
