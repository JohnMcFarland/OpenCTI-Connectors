# U.S. News & World Report connector

Imports new articles from [U.S. News & World Report](https://www.usnews.com), a US news and
analysis publisher, into OpenCTI. It reads the site's section RSS feeds. Each article becomes
one Report with a PDF of the live article page attached.

- Source: the section RSS feeds at `https://www.usnews.com/rss/<section>`, public, no account
  needed. Default sections: money, health, education and opinion.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** US economic, health, education and opinion reporting by default. News and
  travel feeds can be switched on.
- **Analyst use:** keeps a searchable, dated record of what U.S. News reported and when. This
  is useful for:
  - economic and social background on US conditions;
  - opinion and commentary on US policy;
  - timelines and citable sourcing for finished products.
- **Why a PDF:** pages change or go behind redesigns. The attached PDF is the article as it
  stood when imported.
- **What it is not:** no indicators and no structured threat data. It is open-source reporting
  for reading, search and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships.
- **Feeds for discovery, the live page for the PDF.** The feeds carry only a description, not
  the article, so the shared `pdf-renderer` service loads and prints the live article page.
- **A browser only where it is needed.** The site's CDN blocks non-browser clients: a plain
  request hangs with no answer. The connector tries a plain request first (10-second timeout).
  For feeds that fail, it starts one headless Chromium per poll, opens the home page and reads
  each feed with a same-origin `fetch()` from that page. The browser is used only for the
  feeds.
- **Re-read everything, dedup by id.** Each feed is a rolling window with no pagination. Every
  poll re-reads all configured feeds; the Report id check skips what is already in OpenCTI.
  The first feed that lists a link wins, so an article in two sections is written once.
- **Recent only.** The kit's freshness gate (7 days) keeps the connector to new reporting, so a
  first run or a restart never floods the platform.
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only the
  feed-specific parts.

## What it does

On every poll the connector:

1. Reads each feed in `USNEWS_FEEDS`: a plain request first, then the browser for the feeds
   that failed.
2. Parses each item: link, title, description, `pubDate` and author (the name in
   `<author>email (Name)</author>`, or `<dc:creator>`). Items without a link are dropped, and
   items are deduplicated by link across feeds.
3. Skips the following:
   - items with no date (or a year before 1990) or older than `CONNECTOR_MAX_AGE_DAYS` (7);
   - items already in OpenCTI.
4. For each remaining item, sends the article URL to the `pdf-renderer` service, which loads
   the live page with its generic article extraction and adds the author to the byline.
5. Writes the Report with the PDF attached and queues it for classification, then waits
   `CONNECTOR_REQUEST_DELAY` seconds.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 24 hours for this connector.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title (the link when empty) |
| Published | The feed `pubDate`, in UTC |
| Description | `By <author>. <feed description>` when the item names an author, else the description. At most 2,000 characters. |
| Author | Organization "US News" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL, "Source article on usnews.com" |
| File | `usnews-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type, reading the description. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Plain feed request fails or times out | That feed is read with the browser instead. |
| Browser cannot open the home page | A warning; the same-origin fetches are still tried. |
| One feed fails in the browser, or returns bad XML | Logged; the other feeds are still processed. |
| The browser cannot start | Logged; only feeds read by the plain request are processed. |
| No feed could be read | The poll is skipped; the next poll tries again. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the page (HTTP 403/422) | That article is logged and skipped; the next poll tries it again while it is fresh. |
| An OpenCTI error while writing | The run ends and its work is closed in error; the next poll retries. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| `USNEWS_FEEDS` names no known feed | The connector refuses to start and lists the valid names. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `US News`, `usnews` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `86400` (kit default `3600`) | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `US News` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `USNEWS_FEEDS` | `money,health,education,opinion` | Comma list of feeds; available: `money`, `news`, `health`, `education`, `opinion`, `travel` |
| `USNEWS_NAV_TIMEOUT` | `60000` | Milliseconds for the browser to open the home page |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project.
   `docker-compose.yml` mounts it read-only at `/microservices` and mounts `./state` for the
   classify queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. The image is built on the Playwright Python image (`v1.49.0-jammy`) with a matching
   Chromium. Keep the pip `playwright` version equal to the image tag.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 2 GB, for the browser.

## Expected volume

- **Each poll:** one request per configured feed (four by default), through the browser when
  the plain request is blocked. Each feed is a rolling window of recent items.
- **New Reports:** the items from the last 7 days not yet in OpenCTI, across all configured
  feeds.
- **Load on the site:** the feeds, plus one renderer page load per new article.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > US News.
   - *Expect:* active, with "last seen" within a day.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "US News poll" work per day, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Fetched N items; feeds: money=..., health=..." and a "Run complete" line.
   - *Problems:* "Browser feed fetch failed", "No feed could be read" or renderer errors.

### The data is right

4. **Fresh articles arrive.** Take a recent article from one of the configured sections.
   Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "US News", the description starts with "By <author>." when the feed names one, and the
     marking is TLP:CLEAR.
6. **PDF.** Open the attached file.
   - *Expect:* the article text with a byline, not a block page or a cookie banner.
7. **One section only.** Find an article listed in two configured feeds.
   - *Expect:* one Report.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for articles already imported.
9. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start | `USNEWS_FEEDS` holds no valid name, or the TLP marking not found |
| "No feed could be read" every day | The CDN now blocks the browser path too |
| Reports skipped as "refused by renderer" | The renderer is blocked when it loads the article page |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- **Daily polls on rolling feeds.** If a section publishes more items in a day than its feed
  holds, the extra items are missed.
- **The classifier sees only the description.** The feeds carry no article text.
- **The site may block the renderer.** If the CDN refuses the renderer's page load, the article
  is skipped on every poll until it goes stale.
- **A browser in the container.** The feed fallback needs Chromium, so the image is large and
  needs 2 GB of memory.
- No archive backfill: articles older than 7 days at first run are never imported.

## Tests

```
python -m pytest -q test_main.py      # offline; no browser or network needed
python main.py --dry-run              # reads the live feeds, writes nothing
```

The tests cover:

- removing HTML from titles and descriptions;
- the author formats;
- date parsing;
- feed parsing;
- the feed list and the description format;
- the default settings and a bad feed list;
- the browser fallback and deduplication across feeds;
- no feed read;
- building the article;
- one run end to end, with OpenCTI and the renderer mocked.
