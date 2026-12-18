# The Local connector

Imports new crime and immigration articles from [The Local](https://www.thelocal.com), an
English-language news publisher with editions in nine European countries, into OpenCTI. Each
article becomes one Report with a PDF of the article attached.

- Source: The Local's per-edition tag RSS feeds (`https://feeds.thelocal.com/rss/<edition>/<tag>`)
  and the article pages, public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** crime and immigration news from Sweden, Germany, France, Denmark, Italy, Spain,
  Austria, Switzerland and Norway (editions `se`, `de`, `fr`, `dk`, `it`, `es`, `at`, `ch`,
  `no`): gang violence, police operations, court cases, asylum and residence rules, deportation
  and border policy, in English.
- **Analyst use:** keeps a searchable, dated record of what was reported and when. This is
  useful for:
  - following crime and migration trends across several European countries in one language;
  - timelines ("when was this first reported?");
  - sourcing finished products with a citable article URL and a preserved copy of the text.
- **Why a PDF:** articles change, move behind the membership wall, or disappear. The attached
  PDF is the article as it stood when imported.
- **What it is not:** no indicators and no structured data. It is open-source reporting for
  reading, search and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships of its own.
- **The tag feeds are the scope rule.** The publisher already tags crime and immigration
  stories, so the connector reads only those tag feeds. No keyword filter of its own is needed,
  and an article listed under several tags or editions is read once.
- **The page gives the facts.** The feeds are short. One request for the article page gives
  the title (`og:title`), the dek (`og:description`), the published time
  (`article:published_time`), the author and the body. The page's published time wins over the
  feed date.
- **Bounded polls.** Only items whose feed date is inside the freshness window are loaded, so
  a poll never walks the whole history.
- **Members articles: only with a body.** The site marks membership articles as "locked". Their
  body is normally served in full and is imported. One whose page has under 200 characters of
  body is skipped as "members-only, no usable body" and counted in the log, because a PDF of
  a teaser has no value.
- **Skip promotions.** Newsletters ("Inside Sweden" and the like), word-of-the-day and puzzle
  posts, podcasts, membership and partner content are skipped by a title and slug rule.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only what is specific to The Local.

## What it does

On every poll the connector:

1. Reads every edition x tag feed (`THE_LOCAL_EDITIONS` x `THE_LOCAL_TAGS`), spaced by the
   request delay, and merges the items by URL, keeping the first edition and every tag.
2. For each item that is not a promotion and whose feed date is fresh, loads the article page
   and reads its title, dek, published time, author, content tier and body
   (`.article-single__content`, with the newsletter form and ad slots removed).
3. Skips the following:
   - promotion posts matching `THE_LOCAL_PROMO_EXCLUDE`;
   - items with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - items whose page could not be loaded (tried again next poll);
   - pages with under 200 characters of body ("members-only, no usable body" when the page is
     locked, else "no usable body");
   - items already in OpenCTI.
4. Sends the body HTML to the shared `pdf-renderer` service (`POST /render/html`), with the
   author in the byline.
5. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 6 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title, else the feed title |
| Published | The page's `article:published_time` in UTC, else the feed date |
| Description | `The Local (<edition>). Tags: <tags>. By <author>. <dek>`. The feed summary or the start of the body stands in when the page has no dek. At most 2,000 characters. |
| Author | Organization "The Local" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL as given in the feed |
| File | `the-local-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Every feed unreachable or unparseable | The poll is skipped; the next poll tries again. |
| Some feeds fail | The others are used; the log counts the failed feeds. |
| An article page cannot be loaded | That item is skipped this poll and tried again next poll while it is fresh. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is skipped this poll and tried again next poll. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Invalid `THE_LOCAL_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| The TLP marking cannot be found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between feed and page requests and between articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate (environment only) |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `The Local` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `THE_LOCAL_FEED_BASE` | `https://feeds.thelocal.com/rss` | Feed root; a feed is `<base>/<edition>/<tag>` |
| `THE_LOCAL_EDITIONS` | `se,de,fr,dk,it,es,at,ch,no` | Edition codes, comma-separated; empty = the default |
| `THE_LOCAL_TAGS` | `crime,immigration` | Tag feeds read per edition; empty = the default |
| `THE_LOCAL_PROMO_EXCLUDE` | empty (built-in rule) | Case-insensitive regex on title and URL slug; empty = the built-in rule, `off` turns it off |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`, and the `pdf-renderer` service must be
   on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. The compose file mounts `./state` at `/state` for the classify queue.
4. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** 18 feeds by default (9 editions x 2 tags), each listing its latest 20 items,
  so at most 360 listed items before merging. Only items from the last 7 days have their page
  loaded; only items not yet in OpenCTI are written.
- **First run:** only articles from the last 7 days.
- **Load on the site:** 18 feed requests plus one page request per fresh item, every poll,
  spaced by the request delay.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > The Local.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "The Local poll" work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* a cycle line such as `9 editions x 2 tags (0 feeds failed), N pages loaded, M
     members articles, K without usable body`, then a `Run complete` line.
   - *Problems:* many failed feeds, or every page failing to load.

### The data is right

4. **Fresh articles arrive.** Open a crime or immigration article on any edition that is at
   least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "The Local", the marking is TLP:CLEAR, the external reference is the article URL, and the
     description starts with the edition and tags.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text with the author in the byline, without newsletter forms
     or ad slots.
7. **Promotions skipped.** Find an "Inside Sweden" newsletter or a word-of-the-day post.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within a few minutes
     of import.

### Nothing is duplicated

9. **One article, two tags.** Find an article tagged both crime and immigration.
   - *Expect:* exactly one Report, with both tags in its description.
10. **Re-run.** Restart the container.
    - *Expect:* the next work writes no Reports for articles already imported.
11. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a poll interval | Container stopped or crashing at start (check the log, e.g. a bad promo regex) |
| Works complete but "0 pages loaded" | Feed dates unparseable, or every item stale |
| Many "no usable body" skips | The page layout changed and `.article-single__content` no longer matches |
| Many "members-only, no usable body" skips | The site stopped serving members articles in full |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- Only the tag feeds are read. A crime or immigration story the publisher did not tag is
  missed.
- Each feed shows only 20 items. On a busy day, items can drop off a feed between polls.
- No archive backfill: articles older than 7 days at first run are never imported.
- Each poll loads the page of every fresh item, including ones already imported, because the
  Report id check runs after the page load.
- The article URL is used as listed in the feed, with no canonicalization. If the feed ever
  adds tracking parameters, the same article would get a second Report.
- An article listed in two editions keeps only the first edition in its description.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live feeds, writes nothing
```

The tests cover:

- the default settings;
- discovery: tags merged by URL, and pages loaded only for fresh items;
- all feeds failing versus one feed failing;
- page parsing (title, dek, date, author, tier, body);
- the skip reasons;
- the article build and description;
- one article end to end.

The end-to-end test imports helpers from `microservices/test_report_connector.py`, which is not in the published `microservices/` folder. On a clean checkout that one test fails with an import error; the others pass.
