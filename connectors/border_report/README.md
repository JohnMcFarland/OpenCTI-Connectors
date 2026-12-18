# Border Report connector

Imports new articles from [Border Report](https://www.borderreport.com), a news site covering
the US-Mexico border region, into OpenCTI. Each article becomes one Report with a PDF of the
article attached.

- Source: the site's WordPress REST API (`/wp-json/wp/v2/posts`). Public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 3 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** all articles on the site: border crime, smuggling, cartels, migration and
  border policy on both sides of the US-Mexico border. The site also republishes some
  national wire and sister-station stories, so a share of Reports is off the border topic.
- **Analyst use:** a dated record of local border reporting, for:
  - early, ground-level reporting on smuggling, cartel violence and border incidents;
  - migration and border-policy context;
  - sourcing finished products with a citable URL and a preserved copy of the text.
- **Why a PDF:** local news pages change or disappear. The attached PDF is the article as it
  stood when imported.
- **What it is not:** no indicators and no structured data. Sponsored content, the publisher's
  own promotions and video-only posts are left out. Entity extraction, if wanted, is left to
  enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It adds no
  labels, entities or relationships.
- **Use the API, not the pages.** The REST API carries the full article HTML, so article pages
  are never loaded. Only the fields the connector uses are requested.
- **Read only the window.** Each poll asks only for posts published inside the freshness
  window, oldest first, in pages of 100. Older posts could never be written, so no cursor is
  kept; the Report id check makes re-reading the window safe.
- **Everything is in scope.** The whole site is border coverage, so there is no topic filter.
  Only non-articles are dropped: sponsored posts (the site's own sponsored flag), promotions
  matched by a title and slug rule, and video-only posts.
- **Fail closed on a bad rule.** An invalid promotion regex stops the connector at start
  rather than letting promotions through.
- **Recent only.** A freshness gate (7 days) keeps the connector to new reporting. There is no
  archive backfill.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI
  is skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, the cap, the run
  loop and dry runs. This connector holds only what is specific to Border Report.

## What it does

On every poll the connector:

1. Reads every post published in the last `CONNECTOR_MAX_AGE_DAYS` days from the REST API,
   oldest first, 100 per request, at most 10 requests, `CONNECTOR_REQUEST_DELAY` seconds
   apart.
2. Skips the following:
   - sponsored posts (`nexstar_sponsored_effective`);
   - promotions matching `BORDER_REPORT_PROMO_EXCLUDE` on the title or the slug (sponsored,
     sweepstakes, contest rules, newsletters, "download the app", hiring and job fairs,
     livestreams, podcasts, paid content);
   - video-only posts (an embedded video player and under 200 characters of text);
   - posts with no date or older than `CONNECTOR_MAX_AGE_DAYS`;
   - posts already in OpenCTI.
3. Cleans the post HTML (related-story promo links, the video player, slideshow controls,
   scripts, empty wrappers) and sends it to the `pdf-renderer` service. A body under 200
   characters becomes a short PDF of the description with the note "Article body not
   available from source".
4. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds.
5. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 3 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title |
| Published | The post's `date_gmt`, UTC |
| Description | `By <authors>.` then the subheadline (else the excerpt, else the opening of the article). At most 2,000 characters. |
| Author | Organization "Border Report" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The post URL ("Source article on borderreport.com") |
| File | `border-report-<slug>.pdf`; the PDF byline names the post's authors |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, post URL)`: one Report per article |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| First API page fails or returns something other than a list | The poll is skipped; the next poll tries again. |
| A later API page fails | The posts already read are used. |
| PDF renderer down or busy | The run stops at that post and writes nothing for it; the next poll retries it while it is in the window. |
| Renderer refuses the content (HTTP 403/422) | That post is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| Invalid `BORDER_REPORT_PROMO_EXCLUDE` regex | The connector refuses to start and says why. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `10800` | Seconds between polls (the kit default is 3600; `config.yml` sets 10800) |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between API pages and between written posts |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate and API window; 0 or an invalid value means 7 |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Border Report` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `BORDER_REPORT_BASE_URL` | `https://www.borderreport.com` | Site root |
| `BORDER_REPORT_PROMO_EXCLUDE` | empty | Case-insensitive regex on title and slug; empty = the built-in rule, `off` = no rule |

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

- **Each poll:** one API request per 100 posts in the 7-day window, at most 10 (1,000 posts).
  At startup the connector also reads the whole window once as a reachability check.
- **Reports per poll:** the posts published since the previous poll, minus the skipped ones.
- **First run:** only posts from the last 7 days.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Border Report.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work every 3 hours, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup "API reachable ... posts in window"; per run the window length and
     the promotion and video-only counts.
   - *Problems:* "Failed to read", "returned a non-list body", renderer errors.

### The data is right

4. **Fresh articles arrive.** Take the newest article on borderreport.com that is at least one
   poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the post's date, the description
     starts with "By <authors>.", the author is "Border Report", the marking is TLP:CLEAR and
     the external reference is the post URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full article text without related-story links or video player controls.
7. **Sponsored and video-only skipped.** Find a sponsored post or a video-only post from the
   last week.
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
| No new works for more than 3 hours | Container stopped or crashing at start (check the log, e.g. a bad promo regex) |
| Works complete, no new Reports while the site has new articles | API blocked or changed (check the log), or every new post matched a skip rule |
| Summary-only PDFs | The post body was mostly an embed or the API stopped returning `content` |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- No topic filter: republished national stories become Reports too.
- At most 1,000 posts are read per poll, oldest first. If the window ever held more, the
  newest posts would be the ones left out.
- The promotion rule is a pattern on title and slug. A news story whose title contains, for
  example, "newsletter" or "podcast" is skipped too.
- The skip rules rely on site-specific REST fields (`nexstar_sponsored_effective`,
  `subheadline`, `byline`). If the site drops them, sponsored posts are no longer recognized
  and descriptions fall back to the excerpt.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the REST API, writes nothing
```

The tests cover:

- the text and date helpers;
- API paging and a failed page;
- body cleaning (promo links and the video player removed);
- the promotion, sponsored and video-only rules;
- the article fields and the description;
- one item end to end.
