# Cato Institute connector

Imports new immigration pieces from the [Cato Institute](https://www.cato.org), a US
libertarian public policy research organization, into OpenCTI. Each piece becomes one Report
with a PDF of the article attached.

- Source: the site's public RSS feeds: the "Cato at Liberty" blog
  (`https://www.cato.org/rss/blog`) and recent op-eds (`https://www.cato.org/rss/recent-opeds`).
  No account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** Cato's immigration work: blog posts and op-eds on immigration levels, border
  enforcement, asylum and refugees, deportation, visas (H-1B and others), green cards,
  naturalization, immigrant crime and fiscal studies, and agency actions (ICE, CBP).
- **Analyst use:** keeps a searchable, dated record of what Cato published and when. This is
  useful for:
  - the policy arguments and data a major think tank puts forward on immigration;
  - checking a statistic quoted elsewhere against the original piece;
  - sourcing finished products with a citable URL and a preserved copy of the text.
- **Why a PDF:** web pages change. The attached PDF is the piece as it stood when imported.
- **What it is not:** advocacy and analysis from one organization with a stated viewpoint, not
  neutral reporting. No structured data, indicators or entities.

## Design philosophy

- **One piece, one Report.** The Report is a container for the source document. It does not
  interpret the piece or add labels, entities or relationships of its own.
- **Feeds only, never pages.** The site's HTML pages, including the immigration topic page, sit
  behind a bot-protection service that refuses automated clients; the feeds do not. Each feed
  item carries the full article HTML (`content:encoded`), so article pages are never loaded.
- **Scope on the connector side.** The feeds carry no topic terms, so the immigration scope is
  a keyword rule. An item is kept when its title or summary matches, or when its body matches
  at least 5 times. A piece about immigration names it many times; a passing mention does not.
- **Skip promotions.** Podcast episodes, events, webinars, book forums, jobs, internships and
  fundraising notices are skipped by a title and URL rule.
- **Fail loudly on a challenge.** A bot-protection page served in place of a feed counts as a
  failed fetch, not as an empty feed.
- **Canonical URLs.** Query strings and fragments are dropped from links, so the same piece
  from both feeds, or with tracking parameters, is one Report.
- **Identify honestly.** Feed requests use an identifying User-Agent, not a browser string.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only what is specific to Cato.

## What it does

On every poll the connector:

1. Reads each feed in `CATO_INSTITUTE_FEED_URLS`, spaced by the request delay. A network error,
   a non-200 answer or a bot-protection page counts as a failed feed.
2. Merges the items by canonical URL and keeps those inside the immigration scope.
3. Skips the following:
   - promotion posts matching `CATO_INSTITUTE_PROMO_EXCLUDE` (title or URL path);
   - items with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - items already in OpenCTI.
4. Sends the feed's article HTML to the shared `pdf-renderer` service (`POST /render/html`),
   with the author in the byline. If the article has under 200 characters of text, the PDF is
   made from the summary with the note "Article body not available from source."
5. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds.
6. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 6 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title |
| Published | The feed `pubDate` |
| Description | The feed summary as plain text, at most 2,000 characters |
| Author | Organization "Cato Institute" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The canonical article URL |
| File | `cato-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, canonical URL)`: one Report per piece, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Every feed fails (network, HTTP error, bot-protection page) | The poll is skipped; the next poll tries again. |
| One feed fails | The other feed is used. |
| PDF renderer down or busy | The run stops at that piece and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That piece is skipped this poll and tried again next poll. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Invalid scope or promotion regex | The connector refuses to start and says why. |
| The TLP marking cannot be found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `21600` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between feed requests and between pieces |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate (environment only) |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Cato Institute` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `CATO_INSTITUTE_FEED_URLS` | the blog and op-eds feeds | RSS feeds, comma-separated |
| `CATO_INSTITUTE_SCOPE_REGEX` | see `config.yml` | Immigration keyword rule (case-insensitive); `off` keeps every item |
| `CATO_INSTITUTE_SCOPE_MIN_BODY_HITS` | `5` | Body matches that put an item in scope without a title or summary match |
| `CATO_INSTITUTE_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on title and URL path; `off` turns it off |
| `CATO_INSTITUTE_USER_AGENT` | an identifying OpenCTI connector string | HTTP User-Agent for feed requests |

An empty setting falls back to its built-in default.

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

- **Each poll:** two feeds, which hold about 10 days of items, cut to the immigration scope
  and the last 7 days. Usually only a few pieces are new.
- **First run:** only immigration pieces from the last 7 days.
- **Load on the site:** two feed requests per poll; no page requests.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Cato Institute.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "Cato Institute poll" work per poll interval, completed with 0
     errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, `Feed reachable at ...: N items`. Each poll: `2/2 feeds read, N
     distinct items, M in immigration scope`, then a `Run complete` line.
   - *Problems:* `answered with a bot-protection page`, or `0/2 feeds read`.

### The data is right

4. **Fresh pieces arrive.** Open the newest immigration blog post on cato.org that is at least
   one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the post's date, the author is
     "Cato Institute", the marking is TLP:CLEAR and the external reference is the article URL
     with no query string.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text with the author in the byline.
7. **Scope.** Pick a recent blog post on another subject (trade, tax).
   - *Expect:* no Report for it.
8. **Promotions skipped.** Find a podcast episode or event post in the feed.
   - *Expect:* no Report for it.
9. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, within a few minutes
     of import.

### Nothing is duplicated

10. **Re-run.** Restart the container.
    - *Expect:* the next work writes no Reports for pieces already imported.
11. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a poll interval | Container stopped or crashing at start (check the log, e.g. a bad regex) |
| Every poll skipped with a bot-protection message | The protection service now challenges the feeds too |
| Immigration posts on the site but no Reports | Scope rule missed the wording, or the post is only on a page without a feed |
| Off-topic Reports | Scope rule too broad (for example "border" in a trade piece in the title) |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- Only the two feeds are read. Studies, policy analyses and pages that never appear in them
  are missed, because the HTML pages refuse automated clients.
- The scope is a keyword rule. It can miss a piece that uses other words, and can let in an
  off-topic piece that names a term in its title ("border", "visa").
- The feeds hold about 10 days. An outage longer than that loses items.
- No archive backfill: pieces older than 7 days at first run are never imported.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live feeds, writes nothing
```

The tests cover:

- feed parsing;
- the scope filter (title, summary and body-count matches);
- the promotion filter;
- detection of a bot-protection page;
- the fetch: scope and de-duplication across feeds;
- the article build;
- the skip reasons;
- one piece end to end.

The end-to-end test imports helpers from `microservices/test_report_connector.py`, which is not in the published `microservices/` folder. On a clean checkout that one test fails with an import error; the others pass.
