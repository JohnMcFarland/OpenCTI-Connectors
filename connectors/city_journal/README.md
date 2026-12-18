# City Journal connector

Imports new immigration, crime and public-safety articles from
[City Journal](https://www.city-journal.org), the urban-policy magazine of the Manhattan
Institute, into OpenCTI. Each article becomes one Report with a PDF of the article attached.

- Source: the site RSS feed (`/rss.xml`) plus one plain GET of each kept article page.
  Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 4 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** City Journal commentary and reporting on immigration, border and asylum
  policy, crime, policing, prosecution, prisons, gangs, cartels, drugs and public disorder.
  Most of it concerns US cities and US federal policy.
- **Analyst use:**
  - a dated record of what a prominent policy magazine argued about migration and crime,
    and when;
  - background and counter-arguments for products on crime trends, policing and
    immigration enforcement;
  - citable article URLs with a preserved copy of the text.
- **Why a PDF:** articles change or move. The attached PDF is the article as it stood when
  imported, so a citation can still be checked later.
- **What it is not:** opinion and policy writing, not incident data or indicators. The
  connector does not judge the arguments and adds no structured threat data. Entity
  extraction, if wanted, is left to enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does
  not interpret the article or add labels, entities or relationships.
- **Topic scope, not the whole magazine.** City Journal covers housing, education, culture
  and more. Only items whose category or title matches the scope regex are kept, so the
  platform gets the crime and migration subset that matters for this collection.
- **Feed for discovery, page for the body.** The feed carries title, summary, date, author
  and categories but not the article text, and the site's WordPress API is not public. The
  connector therefore reads the feed and makes one GET per kept article page.
- **Skip publisher self-promotion.** Newsletter digests, podcasts, videos, webinars and
  fundraising or job notices are not reporting, so a second regex drops them.
- **Fail closed on a bad pattern.** An invalid scope or promotion regex stops the connector
  at start, rather than silently importing everything or nothing.
- **Recent only.** The kit's freshness gate (7 days) keeps the connector to new reporting.
  There is no archive backfill, so a first run never floods the platform.
- **Idempotent.** The Report id is derived from the article URL. An article already in
  OpenCTI is skipped before any PDF is made.
- **Identifying client.** Requests carry a descriptive User-Agent, not a browser string.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only what is specific to City Journal.

## What it does

On every poll the connector:

1. Fetches the RSS feed. A network error, a non-200 status or a response whose content type
   is not XML or RSS counts as a failed fetch, and the poll is skipped.
2. Keeps items whose title or one of whose categories matches `CITY_JOURNAL_SCOPE_REGEX`.
3. For each kept item that is fresh and not a promotion, GETs the article page,
   `CONNECTOR_REQUEST_DELAY` seconds apart. The body is the `#article-content` container
   (fallbacks: `div.m_gutenberg`, `article`) with sign-up blocks, forms, scripts, buttons,
   the byline block and sharing widgets removed.
4. Skips the following:
   - promotions matching `CITY_JOURNAL_PROMO_EXCLUDE` (title, URL path or category);
   - items whose page could not be loaded;
   - items with no URL, no date, or older than `CONNECTOR_MAX_AGE_DAYS`;
   - items already in OpenCTI.
5. Sends the cleaned body HTML to the shared `pdf-renderer` service. If the body holds under
   200 characters of text, the PDF is made from the title and summary with the note
   "Article body not available from source."
6. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds.
7. Sleeps `CONNECTOR_POLL_INTERVAL` seconds (4 hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed item title (the URL if the title is empty) |
| Published | The RSS `pubDate` |
| Description | The feed summary, at most 2,000 characters |
| Author | Organization "City Journal" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (query string and fragment removed) |
| File | `city-journal-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article |

The PDF byline carries the feed author when there is one. No labels, entities, observables
or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Feed unreachable, non-200 or not a feed | The poll is skipped; the next poll tries again. |
| Article page error or non-200 | That article is skipped and retried on the next poll while it is still fresh and in the feed. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Jobs wait in `/state/classify-queue`, which survives restarts, and are retried 5 minutes later (30 minutes after a classifier fallback). |
| Invalid scope or promotion regex | The connector refuses to start and says why. |

## Settings

Environment variables override `config.yml`. An empty variable falls back to the default.
The kit settings have the same names in every kit connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `14400` | Seconds between polls (the kit default is 3600) |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between page loads and between written articles |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `City Journal` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `CITY_JOURNAL_BASE_URL` | `https://www.city-journal.org` | Site root |
| `CITY_JOURNAL_FEED_URL` | empty = `{base_url}/rss.xml` | Feed URL |
| `CITY_JOURNAL_SCOPE_REGEX` | immigration, crime, policing and related terms (see `config.yml`) | Case-insensitive regex on title and categories; `off` keeps every article |
| `CITY_JOURNAL_PROMO_EXCLUDE` | newsletter, multimedia, podcast, video, fundraising and job terms (see `config.yml`) | Case-insensitive regex on title, URL path and categories; `off` turns it off |
| `CITY_JOURNAL_USER_AGENT` | an identifying connector User-Agent | User-Agent for feed and page requests |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   `pdf-renderer` service must be on the same Docker network. The compose file mounts
   `../microservices` read-only and `./state` for the classify queue.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** at most the feed's items, of which only the in-scope, fresh, non-promotion
  ones are loaded and written. Usually only articles published since the previous poll are
  new, so a typical run writes a few Reports or none.
- **First run:** only in-scope articles from the last 7 days that are still in the feed.
- **Load on the site:** one feed request per poll, plus one page request per kept fresh item.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > City Journal.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* a line with the feed item count, the in-scope count and the pages loaded, then
     a "Run complete" line.
   - *Problems:* repeated feed errors, "article page unavailable" or renderer errors.

### The data is right

4. **Fresh articles arrive.** Pick a recent city-journal.org article on crime or immigration
   that is at least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is
     "City Journal", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text, without the newsletter sign-up box or the closing
     author bio.
   - A PDF with only the summary and "Article body not available from source" means the page
     layout changed.
7. **Scope.** Pick a recent article on an unrelated topic (for example housing or
   education) whose title and categories do not match the scope terms.
   - *Expect:* no Report for it.
8. **Promotions skipped.** Find a newsletter digest or podcast item in the feed.
   - *Expect:* no Report for it.
9. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

10. **Re-run.** Restart the container.
    - *Expect:* the next work counts earlier articles as "already present" and writes no
      new Reports for them.
11. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new works for more than a poll interval | Container stopped, or it refused to start on a bad regex (check the log) |
| Works complete, but nothing in scope | Scope regex too narrow, or the feed dropped its categories |
| PDFs show only the summary | Article page layout changed (`CONTENT_SELECTORS`), or the page blocks plain clients |
| Many "article page unavailable" skips | The site is blocking or rate-limiting page requests |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- Only the main feed is read. Articles that never appear in it are missed.
- Scope is keyword-based. An off-topic piece that mentions "crime" in its title is kept,
  and an on-topic piece with a neutral title and no matching category is missed.
- Pages of fresh in-scope items are loaded before the duplicate check, so items already
  imported are fetched again on every poll while they stay fresh and in the feed.
- If the feed turns over faster than the poll interval, articles can drop off between polls.
  Shortening `CONNECTOR_POLL_INTERVAL` avoids this.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live feed and pages, writes nothing
```

The tests cover:

- feed parsing (link, title, summary, date, author, categories);
- the topic scope filter;
- the promotion filter;
- body extraction with the sign-up block and author bio removed;
- page loading only for fresh, non-promotion items;
- article building and the skip reasons;
- one item end to end.
