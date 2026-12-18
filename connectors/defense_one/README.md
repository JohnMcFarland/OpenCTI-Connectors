# Defense One connector

Imports new articles from [Defense One](https://www.defenseone.com), a US defense and national
security news outlet, into OpenCTI. Each article becomes one Report with a PDF of the article
attached.

- Source: the Defense One RSS feed (`/rss/all/`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** US defense policy, procurement, military technology, the Pentagon budget,
  cyber and space as defense domains, and national-security personnel moves. Most of it is
  reported from Washington.
- **Analyst use:** keeps a searchable, dated record of what the defense press reported and
  when. This is useful for:
  - background on programs, contracts and policy changes;
  - timelines ("when was this first reported?");
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** articles change or disappear behind paywalls and redesigns. The attached PDF
  is the article as it stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source
  reporting for reading, search and citation. Entity extraction, if wanted, is left to
  enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not interpret the article or add labels, entities or relationships of its own.
- **Read the feed, not the website.** The feed carries the full article text, so the
  connector normally makes one request per day, not one per article. It falls back to the
  article page only when a feed item is too short to be the full article.
- **Fix the source quirk locally.** The publisher escapes the CDATA wrapper in its feed, which
  makes feed parsers drop the text. The connector removes that wrapper before parsing rather
  than scraping pages.
- **Recent only.** A freshness gate (7 days) keeps the connector to new reporting. There is
  no archive backfill, so a first run or a restart never floods the platform.
- **Idempotent.** The Report id is derived from the article URL. An article already in
  OpenCTI is skipped before any PDF is made, so re-runs neither duplicate nor re-render.
- **Polite.** It honours the site's robots.txt crawl delay (1 second between items) and
  sends one feed request per poll.
- **Kit first.** The shared kit handles everything common to Report connectors: writing,
  PDFs, report type, freshness, caps, the run loop and dry runs. This connector holds only
  what is specific to Defense One, so fixes in the kit reach every kit connector at once.

## What it does

On every poll the connector:

1. Fetches the RSS feed (about 23 newest items, no pagination) and repairs the escaped CDATA.
2. Skips the following:
   - sponsor and event sections (by URL path);
   - promotional posts matching `DEFENSE_ONE_PROMO_EXCLUDE` (sponsored content, webinars,
     "register now");
   - items with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - items already in OpenCTI.
3. For each remaining item, it cleans the article HTML (ads, share buttons, related stories,
   empty video embeds) and sends it to the shared `pdf-renderer` service for a PDF.
   If the feed text is under 200 characters, the renderer loads the live article page
   instead.
4. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds
   before the next item.
5. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The article title |
| Published | The article's publish date (UTC) |
| Description | `By <author>. <feed summary> [<categories>]`. The opening of the article stands in when the feed has no summary. At most 2,000 characters. |
| Author | Organization "Defense One" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL |
| File | `defense-one-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable, HTTP error or unparseable | The poll is skipped; the next poll tries again. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Invalid `DEFENSE_ONE_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `1` | Seconds between articles (robots.txt crawl delay) |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Defense One` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `DEFENSE_ONE_BASE_URL` | `https://www.defenseone.com` | |
| `DEFENSE_ONE_RSS_URL` | `https://www.defenseone.com/rss/all/` | |
| `DEFENSE_ONE_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on title and URL slug; `off` turns it off |

Older versions read `DEFENSE_ONE_POLL_INTERVAL`, `_REQUEST_DELAY`, `_MAX_REPORTS`, `_CONFIDENCE`,
`_REPORT_TYPE`, `_TLP` and `_AUTHOR_NAME`. These are ignored now; use the kit names.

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

- **Each poll:** at most the feed's ~23 items. Usually only the articles published since the
  previous poll are new, so a typical run writes a handful of Reports.
- **First run:** only articles from the last 7 days.
- **Load on the site:** one feed request per poll, plus a page request only for the rare thin
  feed item.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Defense One.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* a cycle line with the item count and promotion and thin-body counts.
   - *Problems:* repeated "Failed to fetch feed" or renderer errors.

### The data is right

4. **Fresh articles arrive.** Open the newest article on defenseone.com that is at least one
   poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "Defense One", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, readable, without ads, share bars or related-story
     blocks.
   - A summary-only PDF means the thin-feed fallback failed.
7. **Promotions skipped.** Find a sponsored or webinar post in the feed.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within a few minutes
     of import.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for articles already imported.
   - Searching one article title still returns exactly one Report.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a day | Container stopped or crashing at start (check the log, e.g. a bad promo regex) |
| Works complete, but no new Reports while the site has new articles | Feed format changed, or the freshness gate is skipping items with unparseable dates |
| Reports without a PDF, or with summary-only PDFs | pdf-renderer unreachable, or the article page layout changed (`LIVE_SELECTORS`) |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- Only the main feed is read. Articles that never appear in it are missed.
- If the feed's ~23 items cover less time than one poll interval on a busy news day,
  articles can drop off the feed between polls. Shortening `CONNECTOR_POLL_INTERVAL` avoids
  this.
- Article images depend on the renderer reaching the publisher's image hosts.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live feed, writes nothing
```

The tests cover:

- feed repair (escaped CDATA);
- article fields and the description format;
- body cleaning;
- the skip rules and the promotion setting;
- a failed feed fetch;
- a run with full and thin feed items (the thin-body switch to the live page).
